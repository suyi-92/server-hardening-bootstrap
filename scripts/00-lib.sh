#!/usr/bin/env bash
set -Eeuo pipefail

SHB_PROJECT_DIR="${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
SHB_CONFIG_FILE="${SHB_CONFIG_FILE:-$SHB_PROJECT_DIR/config.env}"
SHB_DRY_RUN="${SHB_DRY_RUN:-false}"
SHB_YES="${SHB_YES:-false}"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
export SHB_PROJECT_DIR SHB_CONFIG_FILE SHB_DRY_RUN SHB_YES SHB_VERBOSE
SCRIPT_DIR="$SHB_PROJECT_DIR/scripts"
LOG_FILE="/var/log/server-hardening-bootstrap.log"
BACKUP_ROOT="/root/server-hardening-bootstrap-backups"
PHASE_NAME="${PHASE_NAME:-manual}"
BACKUP_DIR="${BACKUP_DIR:-}"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  LOG_FILE="/tmp/server-hardening-bootstrap.log"
  BACKUP_ROOT="/tmp/server-hardening-bootstrap-backups"
fi

trap 'rc=$?; echo "[ERROR] line=${LINENO} cmd=${BASH_COMMAND} rc=${rc}" >&2; exit $rc' ERR

_ts() { date '+%F %T'; }
log() { local line; line="[$(_ts)] $*"; printf '%s\n' "$line" >>"$LOG_FILE"; [[ "$SHB_VERBOSE" == "true" ]] && printf '%s\n' "$line" >&2 || true; }
info() { log "INFO: $*"; }
warn() { local line; line="[$(_ts)] WARN: $*"; printf '%s\n' "$line" >>"$LOG_FILE"; printf '%s\n' "$line" >&2; }
die() { local line; line="[$(_ts)] ERROR: $*"; printf '%s\n' "$line" >>"$LOG_FILE"; printf '%s\n' "$line" >&2; exit 1; }
is_dry_run() { [[ "$SHB_DRY_RUN" == "true" ]]; }
require_root() { [[ $EUID -eq 0 ]] || die "必须以 root 运行：sudo bash bootstrap.sh --phase preflight"; }

run() {
  if is_dry_run; then
    log "DRY-RUN: $*"
  else
    log "+ $*"
    if [[ "$SHB_VERBOSE" == "true" ]]; then "$@" 2>&1 | tee -a "$LOG_FILE"; else "$@" >>"$LOG_FILE" 2>&1; fi
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  require_root
  export DEBIAN_FRONTEND=noninteractive
  if is_dry_run; then
    log "DRY-RUN: apt-get update && apt-get install -y $*"
  else
    apt-get update -y >>"$LOG_FILE" 2>&1 || die "apt-get update 失败；完整日志见 $LOG_FILE"
    apt-get install -y "$@" >>"$LOG_FILE" 2>&1 || die "apt-get install 失败：$*；完整日志见 $LOG_FILE"
  fi
}

validate_bool() {
  local name="$1" value="${!1}"
  case "$value" in true|false) ;; *) die "$name 必须是 true 或 false，当前：$value" ;; esac
}

validate_port() {
  local name="$1" value="${!1}"
  [[ "$value" =~ ^[0-9]+$ ]] || die "$name 必须是数字端口，当前：$value"
  (( value >= 1 && value <= 65535 )) || die "$name 超出端口范围 1-65535：$value"
}

load_config() {
  [[ -f "$SHB_CONFIG_FILE" ]] || die "找不到配置文件：$SHB_CONFIG_FILE；请先 cp config.example.env config.env"
  set -a
  # shellcheck disable=SC1090
  source "$SHB_CONFIG_FILE"
  set +a
  : "${SERVER_ALIAS:=my-vps}"
  : "${SERVER_IP:=}"
  : "${SERVER_IP_IPV4:=}"
  : "${SERVER_IP_IPV6:=}"
  if [[ -n "$SERVER_IP" ]]; then
    if [[ "$SERVER_IP" == *:* && -z "$SERVER_IP_IPV6" ]]; then
      SERVER_IP_IPV6="$SERVER_IP"
    elif [[ "$SERVER_IP" != *:* && -z "$SERVER_IP_IPV4" ]]; then
      SERVER_IP_IPV4="$SERVER_IP"
    fi
  fi
  : "${SSH_PORT:=22}"
  : "${ADMIN_PUBKEY:=}"
  : "${ADMIN_PUBKEYS:=}"
  if [[ -n "$ADMIN_PUBKEYS" ]]; then ADMIN_PUBKEY="${ADMIN_PUBKEY:+$ADMIN_PUBKEY$'\n'}$ADMIN_PUBKEYS"; fi
  : "${ENABLE_UFW:=true}"
  : "${ENABLE_FAIL2BAN:=true}"
  : "${ENABLE_IPV6_UFW:=true}"
  : "${EXTRA_OPEN_TCP_PORTS:=}"
  : "${SHB_STATE_DIR:=/etc/server-hardening-bootstrap}"
  validate_port SSH_PORT
  validate_bool ENABLE_UFW
  validate_bool ENABLE_FAIL2BAN
  validate_bool ENABLE_IPV6_UFW
  python3 "$SCRIPT_DIR/shb_logic.py" print-extra-ports --ssh-port "$SSH_PORT" --extra "$EXTRA_OPEN_TCP_PORTS" >/dev/null
  export SERVER_ALIAS SERVER_IP SERVER_IP_IPV4 SERVER_IP_IPV6 SSH_PORT ADMIN_PUBKEY ADMIN_PUBKEYS ENABLE_UFW ENABLE_FAIL2BAN ENABLE_IPV6_UFW EXTRA_OPEN_TCP_PORTS SHB_STATE_DIR
}

require_supported_os() {
  local os_release="${SHB_OS_RELEASE_FILE:-/etc/os-release}"
  [[ -r "$os_release" ]] || die "无法读取 $os_release"
  # shellcheck disable=SC1090
  source "$os_release"
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04|debian:10|debian:10.*|debian:11|debian:11.*|debian:12|debian:12.*|debian:13|debian:13.*) info "系统受支持：${PRETTY_NAME:-$ID $VERSION_ID}" ;;
    *) die "当前系统不在默认支持范围：${PRETTY_NAME:-unknown}。本项目优先支持 Ubuntu 22.04/24.04 和 Debian 10-13，为防锁机已停止。" ;;
  esac
}

init_backup_dir() {
  [[ -n "$BACKUP_DIR" ]] && return 0
  local stamp
  stamp="$(date '+%Y%m%d-%H%M%S')"
  BACKUP_DIR="$BACKUP_ROOT/backup-${stamp}-${PHASE_NAME}"
  if is_dry_run; then
    log "DRY-RUN: mkdir -p $BACKUP_DIR"
  else
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_ROOT" "$BACKUP_DIR" 2>/dev/null || true
    printf 'phase=%s\ndate=%s\nconfig=%s\n' "$PHASE_NAME" "$(_ts)" "$SHB_CONFIG_FILE" >"$BACKUP_DIR/MANIFEST.txt"
  fi
  export BACKUP_DIR
}

backup_path() {
  local path="$1"
  [[ -e "$path" ]] || { info "备份跳过，不存在：$path"; return 0; }
  init_backup_dir
  local rel="${path#/}"
  local dest="$BACKUP_DIR/$rel"
  if is_dry_run; then
    log "DRY-RUN: cp -a $path $dest"
  else
    mkdir -p "$(dirname "$dest")"
    cp -a "$path" "$dest"
    log "已备份：$path -> $dest"
  fi
}

ssh_service_name() {
  local units
  units="$(systemctl list-unit-files 2>/dev/null || true)"
  if grep -q '^ssh\.service' <<<"$units"; then
    echo ssh
  elif grep -q '^sshd\.service' <<<"$units"; then
    echo sshd
  elif systemctl status ssh >/dev/null 2>&1; then
    echo ssh
  else
    echo sshd
  fi
}

sshd_bin() {
  if [[ -x /usr/sbin/sshd ]]; then
    echo /usr/sbin/sshd
  else
    command -v sshd || true
  fi
}

test_sshd_config() {
  local bin
  bin="$(sshd_bin)"
  [[ -n "$bin" ]] || die "找不到 sshd；请安装 openssh-server"
  run "$bin" -t
}

reload_ssh() {
  local svc
  svc="$(ssh_service_name)"
  if is_dry_run; then
    log "DRY-RUN: systemctl reload $svc || systemctl restart $svc"
  else
    systemctl reload "$svc" >>"$LOG_FILE" 2>&1 || systemctl restart "$svc" >>"$LOG_FILE" 2>&1
    systemctl is-active --quiet "$svc" && info "SSH 服务已重载：$svc" || warn "无法确认 SSH 服务状态：$svc"
  fi
}

ensure_sshd_dropin_include() {
  local conf="${SHB_SSHD_CONFIG_FILE:-/etc/ssh/sshd_config}"
  local dropin_dir="${SHB_SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}"
  [[ -f "$conf" ]] || die "找不到 $conf"
  if is_dry_run; then
    log "DRY-RUN: mkdir -p $dropin_dir"
  else
    mkdir -p "$dropin_dir"
  fi
  local include_line first_match
  include_line="$(grep -nE "^[[:space:]]*Include[[:space:]]+$dropin_dir/\\*\\.conf\\b" "$conf" | head -n1 | cut -d: -f1 || true)"
  first_match="$(grep -nE '^[[:space:]]*Match\b' "$conf" | head -n1 | cut -d: -f1 || true)"
  if [[ -n "$include_line" ]]; then
    if [[ -n "$first_match" && "$include_line" -gt "$first_match" ]]; then
      die "$conf 的 Include 出现在 Match 块之后，不适合自动写入早期 drop-in。请先手动整理 sshd_config。"
    fi
    info "已检测到 sshd drop-in Include：line $include_line"
    return 0
  fi
  warn "$conf 未发现 $dropin_dir/*.conf Include，将在文件开头安全插入。"
  backup_path "$conf"
  if is_dry_run; then
    log "DRY-RUN: prepend Include to $conf"
  else
    local tmp
    tmp="$(mktemp)"
    printf 'Include %s/*.conf\n' "$dropin_dir" >"$tmp"
    cat "$conf" >>"$tmp"
    cat "$tmp" >"$conf"
    rm -f "$tmp"
  fi
}

write_root_file() {
  local path="$1" mode="$2" tmp
  tmp="$(mktemp)"
  cat >"$tmp"
  if is_dry_run; then
    log "DRY-RUN: install -m $mode $path"
    rm -f "$tmp"
  else
    mkdir -p "$(dirname "$path")"
    install -m "$mode" "$tmp" "$path"
    rm -f "$tmp"
  fi
}

user_home() {
  local user="${1:-root}" home
  if home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6)" && [[ -n "$home" ]]; then
    printf '%s\n' "$home"
  elif [[ "$user" == "root" ]]; then
    printf '/root\n'
  else
    printf '/home/%s\n' "$user"
  fi
}

authorized_keys_has_entries() {
  local path="$1"
  [[ -r "$path" ]] || return 1
  awk 'NF && $1 !~ /^#/ { found=1 } END { exit(found ? 0 : 1) }' "$path"
}

server_ipv4_hosts() {
  if [[ -n "${SERVER_IP_IPV4:-}" ]]; then
    printf '%s\n' "$SERVER_IP_IPV4"
  elif [[ -n "${SERVER_IP:-}" && "$SERVER_IP" != *:* ]]; then
    printf '%s\n' "$SERVER_IP"
  fi
}

server_ipv6_hosts() {
  if [[ -n "${SERVER_IP_IPV6:-}" ]]; then
    printf '%s\n' "$SERVER_IP_IPV6"
  elif [[ -n "${SERVER_IP:-}" && "$SERVER_IP" == *:* ]]; then
    printf '%s\n' "$SERVER_IP"
  fi
}

server_hosts() {
  local fallback="${1:-服务器IP}" printed="false" host
  while IFS= read -r host; do
    [[ -n "$host" ]] || continue
    printf '%s\n' "$host"
    printed="true"
  done < <(server_ipv4_hosts)
  while IFS= read -r host; do
    [[ -n "$host" ]] || continue
    printf '%s\n' "$host"
    printed="true"
  done < <(server_ipv6_hosts)
  [[ "$printed" == "true" ]] || printf '%s\n' "$fallback"
}

url_host() {
  local host="$1"
  if [[ "$host" == *:* && "$host" != \[*\] ]]; then
    printf '[%s]\n' "$host"
  else
    printf '%s\n' "$host"
  fi
}

extra_open_tcp_ports() {
  python3 "$SCRIPT_DIR/shb_logic.py" print-extra-ports --ssh-port "$SSH_PORT" --extra "$EXTRA_OPEN_TCP_PORTS"
}
