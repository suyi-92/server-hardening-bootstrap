#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="rollback"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config

[[ "${CONFIRM_ROLLBACK:-}" == "yes" ]] || die "回滚是危险操作。请设置 CONFIRM_ROLLBACK=yes 后重新执行。"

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

rm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-phase1.conf

if [[ "${RESTORE_FULL_SSH_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" ]]; then
  [[ -f "$ROLLBACK_DIR/etc/ssh/sshd_config" ]] && cp -a "$ROLLBACK_DIR/etc/ssh/sshd_config" /etc/ssh/sshd_config
  if [[ -d "$ROLLBACK_DIR/etc/ssh/sshd_config.d" ]]; then
    rm -rf /etc/ssh/sshd_config.d
    cp -a "$ROLLBACK_DIR/etc/ssh/sshd_config.d" /etc/ssh/sshd_config.d
  fi
fi

test_sshd_config
reload_ssh

if [[ "${RESTORE_UFW_FROM_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" && -d "$ROLLBACK_DIR/etc/ufw" ]]; then
  rm -rf /etc/ufw
  cp -a "$ROLLBACK_DIR/etc/ufw" /etc/ufw
fi

if [[ "${ROLLBACK_DISABLE_UFW:-no}" == "yes" ]]; then
  ufw disable 2>&1 | tee -a "$LOG_FILE" || true
fi
