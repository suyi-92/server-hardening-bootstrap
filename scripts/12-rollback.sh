#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="rollback"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config

[[ "${CONFIRM_ROLLBACK:-}" == "yes" ]] || die "回滚是危险操作。请设置 CONFIRM_ROLLBACK=yes 后重新执行。"

remove_file_safe() {
  local path="$1"
  if is_dry_run; then
    log "DRY-RUN: rm -f $path"
  else
    rm -f -- "$path"
  fi
}

copy_safe() {
  local src="$1" dest="$2"
  if is_dry_run; then
    log "DRY-RUN: cp -a $src $dest"
  else
    mkdir -p "$(dirname "$dest")"
    cp -a "$src" "$dest"
  fi
}

remove_dir_safe() {
  local path="$1"
  if is_dry_run; then
    log "DRY-RUN: rm -rf $path"
  else
    rm -rf -- "$path"
  fi
}

disable_ufw_safe() {
  if is_dry_run; then
    log "DRY-RUN: ufw disable"
  elif command -v ufw >/dev/null 2>&1; then
    ufw disable >>"$LOG_FILE" 2>&1 || true
  else
    info "未找到 ufw，跳过 disable。"
  fi
}

reload_ufw_safe() {
  if is_dry_run; then
    log "DRY-RUN: ufw reload"
  elif command -v ufw >/dev/null 2>&1; then
    ufw reload >>"$LOG_FILE" 2>&1 || warn "ufw reload 失败，请手动检查 UFW 状态。"
  else
    info "未找到 ufw，跳过 reload。"
  fi
}

ufw_is_active() {
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'
}

restore_sshd_main_config_safe() {
  if is_dry_run; then
    log "DRY-RUN: python3 $SCRIPT_DIR/shb_logic.py restore-sshd-main-config --path /etc/ssh/sshd_config"
  else
    python3 "$SCRIPT_DIR/shb_logic.py" restore-sshd-main-config --path /etc/ssh/sshd_config
  fi
}

print_effective_rollback_ssh_ports() {
  local args=()

  if [[ "${RESTORE_FULL_SSH_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" && -f "$ROLLBACK_DIR/etc/ssh/sshd_config" ]]; then
    args=(python3 "$SCRIPT_DIR/shb_logic.py" print-sshd-ports --path "$ROLLBACK_DIR/etc/ssh/sshd_config")
    [[ -d "$ROLLBACK_DIR/etc/ssh/sshd_config.d" ]] && args+=(--dropin-dir "$ROLLBACK_DIR/etc/ssh/sshd_config.d")
    "${args[@]}"
    return
  fi

  if is_dry_run; then
    args=(
      python3 "$SCRIPT_DIR/shb_logic.py"
      print-sshd-ports
      --path /etc/ssh/sshd_config
      --restore-managed-main
      --skip-dropin 00-server-hardening-bootstrap-hardening.conf
      --skip-dropin 00-server-hardening-bootstrap-phase1.conf
    )
    [[ -d /etc/ssh/sshd_config.d ]] && args+=(--dropin-dir /etc/ssh/sshd_config.d)
    "${args[@]}"
    return
  fi

  "$(sshd_bin)" -T -C "user=root,host=localhost,addr=127.0.0.1" \
    | awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { if (!seen[$2]++) print $2 }'
}

allow_effective_rollback_ssh_ports_safe() {
  local port

  ufw_is_active || return 0

  while IFS= read -r port; do
    [[ -n "$port" ]] || continue
    run ufw allow "${port}/tcp" comment "server-hardening-bootstrap rollback SSH ${port}"
  done < <(print_effective_rollback_ssh_ports)
}

latest_backup() {
  if [[ -n "${ROLLBACK_BACKUP_DIR:-}" ]]; then
    [[ -d "$ROLLBACK_BACKUP_DIR" ]] || die "ROLLBACK_BACKUP_DIR 不存在：$ROLLBACK_BACKUP_DIR"
    printf '%s\n' "$ROLLBACK_BACKUP_DIR"
    return
  fi
  find "$BACKUP_ROOT" -maxdepth 1 -type d -name 'backup-*' 2>/dev/null | sort | tail -n 1
}

ROLLBACK_DIR="$(latest_backup || true)"
backup_path /etc/ssh/sshd_config || true
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d || true
backup_path /etc/ufw || true
backup_path /etc/default/ufw || true

restore_sshd_main_config_safe
remove_file_safe /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf
remove_file_safe /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-phase1.conf

if [[ "${RESTORE_FULL_SSH_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" ]]; then
  [[ -f "$ROLLBACK_DIR/etc/ssh/sshd_config" ]] && copy_safe "$ROLLBACK_DIR/etc/ssh/sshd_config" /etc/ssh/sshd_config
  if [[ -d "$ROLLBACK_DIR/etc/ssh/sshd_config.d" ]]; then
    remove_dir_safe /etc/ssh/sshd_config.d
    copy_safe "$ROLLBACK_DIR/etc/ssh/sshd_config.d" /etc/ssh/sshd_config.d
  fi
fi

test_sshd_config
allow_effective_rollback_ssh_ports_safe
reload_ssh

if [[ "${RESTORE_UFW_FROM_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" ]]; then
  restored_ufw="false"
  if [[ -d "$ROLLBACK_DIR/etc/ufw" ]]; then
    remove_dir_safe /etc/ufw
    copy_safe "$ROLLBACK_DIR/etc/ufw" /etc/ufw
    restored_ufw="true"
  fi
  [[ -f "$ROLLBACK_DIR/etc/default/ufw" ]] && copy_safe "$ROLLBACK_DIR/etc/default/ufw" /etc/default/ufw && restored_ufw="true"
  if [[ "$restored_ufw" == "true" ]]; then
    reload_ufw_safe
  fi
fi

if [[ "${ROLLBACK_DISABLE_UFW:-no}" == "yes" ]]; then
  disable_ufw_safe
fi
