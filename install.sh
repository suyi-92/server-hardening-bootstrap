#!/usr/bin/env bash
set -Eeuo pipefail

clear_screen() {
  if [[ -t 1 ]]; then
    if command -v clear >/dev/null 2>&1; then
      clear 2>/dev/null || printf '\033[2J\033[H'
    else
      printf '\033[2J\033[H'
    fi
  fi
}

REPO_URL="${SHB_REPO_URL:-https://github.com/suyi-92/server-hardening-bootstrap.git}"
INSTALL_DIR="${SHB_INSTALL_DIR:-/opt/server-hardening-bootstrap}"
DEFAULT_BRANCH="${SHB_BRANCH:-main}"
RUN_PHASES="${SHB_RUN_PHASES:-true}"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
INSTALL_LOG_FILE="${SHB_INSTALL_LOG_FILE:-/tmp/server-hardening-bootstrap-install.log}"
export SHB_VERBOSE
INSTALLER_KEYS_FILE=""

BOLD=$'\033[1m'
DIM=$'\033[2m'
RED=$'\033[31m'
GREEN=$'\033[32m'
YELLOW=$'\033[33m'
BLUE=$'\033[34m'
CYAN=$'\033[36m'
RESET=$'\033[0m'

line() { printf '%b\n' "${DIM}────────────────────────────────────────────────────────────${RESET}"; }
info() { printf '%b\n' "${BLUE}INFO${RESET} $*" >&2; }
warn() { printf '%b\n' "${YELLOW}WARN${RESET} $*" >&2; }
die() { printf '%b\n' "${RED}ERROR${RESET} $*" >&2; exit 1; }

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    die "请使用 root 运行，例如：sudo bash install.sh"
  fi
}

setup_input_tty() {
  if [[ -n "${SHB_INPUT_TTY:-}" ]]; then
    INPUT_TTY="$SHB_INPUT_TTY"
  elif [[ -r /dev/tty ]]; then
    INPUT_TTY="/dev/tty"
  elif [[ -t 0 ]]; then
    INPUT_TTY="/dev/stdin"
  else
    die "需要交互式终端来填写配置。"
  fi
}

cleanup_installer_keys_file() {
  if [[ -n "${INSTALLER_KEYS_FILE:-}" ]]; then
    rm -f -- "$INSTALLER_KEYS_FILE"
    INSTALLER_KEYS_FILE=""
  fi
}

run_logged() {
  if [[ "$SHB_VERBOSE" == "true" ]]; then
    "$@"
  else
    "$@" >>"$INSTALL_LOG_FILE" 2>&1
  fi
}

banner() {
  clear_screen
  printf '%b\n' "${CYAN}${BOLD}"
  cat <<'EOF'
╭────────────────────────────────────────────────╮
│           Server Hardening Bootstrap           │
│              One-click installer               │
│        Staged SSH, fail2ban, and UFW           │
╰────────────────────────────────────────────────╯
EOF
  printf '%b' "${RESET}"
}

read_default() {
  local prompt="$1" default_value="$2" value
  if [[ -n "$default_value" ]]; then
    if [[ "$INPUT_TTY" == "/dev/tty" ]]; then
      IFS= read -e -i "$default_value" -r -p "${prompt}: " value <"$INPUT_TTY" || true
    else
      printf '%b' "${BOLD}${prompt}${RESET} ${DIM}[默认: ${default_value}]${RESET}: " >"$INPUT_TTY"
      IFS= read -r value <"$INPUT_TTY" || true
      value="${value:-$default_value}"
    fi
  else
    printf '%b' "${BOLD}${prompt}${RESET}: " >"$INPUT_TTY"
    IFS= read -r value <"$INPUT_TTY" || true
  fi
  printf '%s\n' "$value"
}

read_yes_no() {
  local prompt="$1" default_value="${2:-yes}" value suffix
  case "${default_value,,}" in
    y|yes|true|1)
      default_value="yes"
      suffix="Y/n"
      ;;
    n|no|false|0)
      default_value="no"
      suffix="y/N"
      ;;
    *)
      die "read_yes_no 默认值必须是 yes 或 no，当前：$default_value"
      ;;
  esac
  while true; do
    printf '%b' "${BOLD}${prompt}${RESET} ${DIM}[${suffix}]${RESET}: " >"$INPUT_TTY"
    IFS= read -r value <"$INPUT_TTY" || true
    if [[ -z "$value" ]]; then
      [[ "$default_value" == "yes" ]]
      return
    fi
    case "${value,,}" in
      y|yes) return 0 ;;
      n|no) return 1 ;;
      *) warn "请输入 yes 或 no。" ;;
    esac
  done
}

read_bool_value() {
  local prompt="$1" default_value="$2" value
  while true; do
    value="$(read_default "$prompt" "$default_value")"
    case "$value" in
      true|false) printf '%s\n' "$value"; return 0 ;;
      y|Y|yes|YES|Yes) printf 'true\n'; return 0 ;;
      n|N|no|NO|No) printf 'false\n'; return 0 ;;
      *) warn "$prompt 必须是 true 或 false。" ;;
    esac
  done
}

shell_quote() {
  printf '%q' "$1"
}

url_host() {
  local host="$1"
  if [[ "$host" == *:* && "$host" != \[*\] ]]; then
    printf '[%s]\n' "$host"
  else
    printf '%s\n' "$host"
  fi
}

default_authorized_keys() {
  awk 'NF && $1 !~ /^#/ && $1 ~ /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)$/ { print }' /root/.ssh/authorized_keys 2>/dev/null || true
}

public_ipv4() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print; exit }')"
  fi
  printf '%s\n' "$ip"
}

ensure_project() {
  local self_dir install_dir_abs self_dir_abs
  self_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P || true)"
  install_dir_abs="$INSTALL_DIR"
  if [[ -d "$INSTALL_DIR" ]]; then
    install_dir_abs="$(cd -- "$INSTALL_DIR" 2>/dev/null && pwd -P || printf '%s' "$INSTALL_DIR")"
  fi

  if [[ -n "$self_dir" && -f "$self_dir/bootstrap.sh" && -f "$self_dir/config.example.env" ]]; then
    self_dir_abs="$self_dir"
    if [[ "$self_dir_abs" == "$install_dir_abs" ]]; then
      printf '%s\n' "$install_dir_abs"
      return 0
    fi

    if [[ -e "$INSTALL_DIR" && ! -d "$INSTALL_DIR" ]]; then
      die "INSTALL_DIR 已存在但不是目录：$INSTALL_DIR"
    fi

    if [[ -d "$INSTALL_DIR" && ! -d "$INSTALL_DIR/.git" && ! -f "$INSTALL_DIR/bootstrap.sh" ]]; then
      if find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 | read -r _; then
        die "INSTALL_DIR 已存在且不是 git 仓库，也不像 server-hardening-bootstrap 目录；为避免覆盖现有内容，请改用空目录或现有项目目录。"
      fi
    fi

    mkdir -p "$INSTALL_DIR"
    info "检测到本地仓库模式，同步项目到：$INSTALL_DIR"
    tar -C "$self_dir_abs" --exclude=.git --exclude=config.env -cf - . | tar -C "$INSTALL_DIR" -xf -
    printf '%s\n' "$install_dir_abs"
    return 0
  fi

  info "当前是一键远程执行模式，将项目安装到：$INSTALL_DIR"
  if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    info "安装 git/curl 基础依赖。"
    local apt_log="/tmp/server-hardening-bootstrap-install-apt.log"
    apt-get update -y >"$apt_log" 2>&1 || { tail -n 40 "$apt_log" >&2 || true; die "apt-get update 失败。"; }
    DEBIAN_FRONTEND=noninteractive apt-get install -y git curl ca-certificates >>"$apt_log" 2>&1 || {
      tail -n 60 "$apt_log" >&2 || true
      die "安装 git/curl 失败。"
    }
  fi

  if [[ -d "$INSTALL_DIR/.git" ]]; then
    info "检测到已有项目目录，拉取最新代码。"
    run_logged git -C "$INSTALL_DIR" fetch --all --prune
    run_logged git -C "$INSTALL_DIR" checkout "$DEFAULT_BRANCH"
    run_logged git -C "$INSTALL_DIR" pull --ff-only
  else
    if [[ -e "$INSTALL_DIR" && ! -d "$INSTALL_DIR" ]]; then
      die "INSTALL_DIR 已存在但不是目录：$INSTALL_DIR"
    fi
    if [[ -d "$INSTALL_DIR" && ! -d "$INSTALL_DIR/.git" ]]; then
      if [[ -f "$INSTALL_DIR/bootstrap.sh" && -f "$INSTALL_DIR/config.example.env" ]]; then
        warn "INSTALL_DIR 已存在且不是 git 仓库；为避免覆盖现有配置，将继续使用现有目录，不自动更新代码。"
        printf '%s\n' "$INSTALL_DIR"
        return 0
      fi
      if find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 | read -r _; then
        die "INSTALL_DIR 已存在且不是 git 仓库；为避免覆盖现有内容，请先清理目录或改用空目录。"
      fi
    fi
    mkdir -p "$(dirname "$INSTALL_DIR")"
    run_logged git clone --branch "$DEFAULT_BRANCH" "$REPO_URL" "$INSTALL_DIR"
  fi
  printf '%s\n' "$INSTALL_DIR"
}

collect_admin_pubkeys() {
  local keys_file="$1" default_keys="$2" index=1 key
  : >"$keys_file"

  line
  printf '%b\n' "${CYAN}${BOLD}root SSH 公钥${RESET}"
  printf '%b\n' "${DIM}这些公钥会写入 root 的 authorized_keys；至少需要一条。${RESET}"
  if [[ -n "$default_keys" ]]; then
    printf '%b\n' "${DIM}检测到当前 root authorized_keys，可直接复用已有内容。${RESET}"
    if read_yes_no "是否复用当前 root authorized_keys 里的公钥？" yes; then
      printf '%s\n' "$default_keys" >"$keys_file"
      return 0
    fi
  fi

  while true; do
    key="$(read_default "ADMIN_PUBKEY #${index}" "")"
    if [[ -n "$key" ]]; then
      printf '%s\n' "$key" >>"$keys_file"
    elif (( index > 1 )); then
      break
    else
      die "ADMIN_PUBKEY 不能为空；请至少粘贴一个本地 SSH 公钥。"
    fi
    index=$((index + 1))
  done

  [[ -s "$keys_file" ]] || die "ADMIN_PUBKEY 不能为空；请至少粘贴一个本地 SSH 公钥。"
}

write_config() {
  local project_dir="$1" server_alias="$2" server_ip_ipv4="$3" server_ip_ipv6="$4" ssh_port="$5" admin_pubkey="$6" enable_ufw="$7" enable_fail2ban="$8" enable_ipv6_ufw="$9" extra_open_tcp_ports="${10}"
  local server_ip="$server_ip_ipv4"
  [[ -n "$server_ip" ]] || server_ip="$server_ip_ipv6"

  cat >"$project_dir/config.env" <<EOF
# Generated by install.sh. Sensitive values; do not publish.
SERVER_ALIAS=$(shell_quote "$server_alias")
SERVER_IP=$(shell_quote "$server_ip")
SERVER_IP_IPV4=$(shell_quote "$server_ip_ipv4")
SERVER_IP_IPV6=$(shell_quote "$server_ip_ipv6")
SSH_PORT=$(shell_quote "$ssh_port")
ADMIN_PUBKEY=$(shell_quote "$admin_pubkey")
ADMIN_PUBKEYS=""
ENABLE_UFW=$(shell_quote "$enable_ufw")
ENABLE_FAIL2BAN=$(shell_quote "$enable_fail2ban")
ENABLE_IPV6_UFW=$(shell_quote "$enable_ipv6_ufw")
EXTRA_OPEN_TCP_PORTS=$(shell_quote "$extra_open_tcp_ports")
SHB_STATE_DIR="/etc/server-hardening-bootstrap"
EOF
  chmod 600 "$project_dir/config.env"
}

print_login_commands() {
  local server_ip_ipv4="$1" server_ip_ipv6="$2" ssh_port="$3"
  local printed="false" host
  if [[ -n "$server_ip_ipv4" ]]; then
    host="$(url_host "$server_ip_ipv4")"
    printf 'IPv4:\n'
    printf '  ssh -p %q -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@%s\n' "$ssh_port" "$host"
    printed="true"
  fi
  if [[ -n "$server_ip_ipv6" ]]; then
    host="$(url_host "$server_ip_ipv6")"
    if [[ "$printed" == "true" ]]; then
      printf '\n'
    fi
    printf 'IPv6:\n'
    printf '  ssh -p %q -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@%s\n' "$ssh_port" "$host"
    printed="true"
  fi
  if [[ "$printed" != "true" ]]; then
    printf '  ssh -p %q -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@<SERVER_IP>\n' "$ssh_port"
  fi
}

run_install_flow() {
  local project_dir="$1" server_ip_ipv4="$2" server_ip_ipv6="$3" ssh_port="$4"
  cd "$project_dir"

  line
  printf '%b\n' "${GREEN}${BOLD}配置文件已生成：${RESET}"
  printf '  %s\n' "$project_dir/config.env"

  if [[ "$RUN_PHASES" != "true" ]]; then
    warn "SHB_RUN_PHASES=$RUN_PHASES，仅生成配置，不执行部署阶段。"
    return 0
  fi

  line
  printf '%b\n' "${CYAN}${BOLD}开始分阶段部署${RESET}"
  bash bootstrap.sh --phase preflight
  bash bootstrap.sh --phase ssh-phase1

  line
  printf '%b\n\n' "${YELLOW}${BOLD}安全确认：不要关闭当前 SSH 窗口。${RESET}"
  printf '请另开一个终端，确认下面命令可以通过 root 公钥登录：\n\n'
  print_login_commands "$server_ip_ipv4" "$server_ip_ipv6" "$ssh_port"
  printf '\n  whoami\n\n'
  printf '确认输出为 root 后，再回到这里继续。\n'

  if read_yes_no "我已在另一个终端确认 root 公钥登录正常，继续 SSH final 加固？" yes; then
    CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final
  else
    warn "已暂停在 ssh-phase1。之后可手动执行：sudo CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final"
    return 0
  fi

  bash bootstrap.sh --phase fail2ban
  bash bootstrap.sh --phase firewall
  bash bootstrap.sh --phase validate

  line
  printf '%b\n' "${GREEN}${BOLD}部署完成。${RESET}"
}

main() {
  banner
  require_root
  setup_input_tty

  local project_dir default_ip keys_file default_keys
  local server_alias server_ip_ipv4 server_ip_ipv6 ssh_port enable_fail2ban enable_ufw enable_ipv6_ufw extra_open_tcp_ports admin_pubkey

  project_dir="$(ensure_project)"
  default_ip="$(public_ipv4)"
  INSTALLER_KEYS_FILE="$(mktemp)"
  keys_file="$INSTALLER_KEYS_FILE"
  trap cleanup_installer_keys_file EXIT
  default_keys="$(default_authorized_keys)"

  line
  printf '%b\n' "${CYAN}${BOLD}基础信息${RESET}"
  server_alias="$(read_default "SERVER_ALIAS" "$(hostname 2>/dev/null || printf 'my-vps')")"
  server_ip_ipv4="$(read_default "SERVER_IP_IPV4" "$default_ip")"
  server_ip_ipv6="$(read_default "SERVER_IP_IPV6" "")"
  ssh_port="$(read_default "SSH_PORT" "22")"
  enable_fail2ban="$(read_bool_value "ENABLE_FAIL2BAN" "true")"
  enable_ufw="$(read_bool_value "ENABLE_UFW" "true")"
  enable_ipv6_ufw="$(read_bool_value "ENABLE_IPV6_UFW" "true")"
  extra_open_tcp_ports="$(read_default "EXTRA_OPEN_TCP_PORTS" "")"

  [[ -n "$server_alias" ]] || die "SERVER_ALIAS 不能为空。"
  [[ -n "$server_ip_ipv4" || -n "$server_ip_ipv6" ]] || die "SERVER_IP_IPV4 和 SERVER_IP_IPV6 至少填写一个。"
  [[ "$ssh_port" =~ ^[0-9]+$ ]] || die "SSH_PORT 必须是数字端口。"

  collect_admin_pubkeys "$keys_file" "$default_keys"
  admin_pubkey="$(cat "$keys_file")"

  write_config "$project_dir" "$server_alias" "$server_ip_ipv4" "$server_ip_ipv6" "$ssh_port" "$admin_pubkey" "$enable_ufw" "$enable_fail2ban" "$enable_ipv6_ufw" "$extra_open_tcp_ports"
  run_install_flow "$project_dir" "$server_ip_ipv4" "$server_ip_ipv6" "$ssh_port"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
