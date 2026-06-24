#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="$PROJECT_DIR/scripts"
export SHB_PROJECT_DIR="$PROJECT_DIR"

PHASE=""
SHB_CONFIG_FILE="$PROJECT_DIR/config.env"
SHB_DRY_RUN="false"
SHB_YES="false"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
export SHB_CONFIG_FILE SHB_DRY_RUN SHB_YES SHB_VERBOSE

usage() {
  cat <<'EOF'
Usage: sudo bash bootstrap.sh --phase <phase> [--config config.env] [--dry-run] [--yes] [--verbose]

Phases:
  preflight       检查系统、配置、SSH 基础条件和端口
  ssh-phase1      准备 root 公钥登录，不禁 root/密码
  ssh-final       二阶段 SSH 最终加固；必须 CONFIRM_ROOT_KEY_LOGIN=yes
  fail2ban        安装并配置 fail2ban sshd jail
  firewall        安装/配置 UFW，只开放 SSH 和 EXTRA_OPEN_TCP_PORTS
  validate        验证 SSH、fail2ban 和 UFW 状态
  rollback        回滚本项目 SSH 加固；可选处理 UFW
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --phase) PHASE="${2:-}"; shift 2 ;;
    --config) SHB_CONFIG_FILE="${2:-}"; export SHB_CONFIG_FILE; shift 2 ;;
    --dry-run) SHB_DRY_RUN="true"; export SHB_DRY_RUN; shift ;;
    --yes|-y) SHB_YES="true"; export SHB_YES; shift ;;
    --verbose) SHB_VERBOSE="true"; export SHB_VERBOSE; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

[[ -n "$PHASE" ]] || { usage >&2; exit 2; }

run_phase() {
  local script="$1"
  shift || true
  bash "$SCRIPT_DIR/$script" "$@"
}

case "$PHASE" in
  preflight) run_phase 01-preflight.sh ;;
  ssh-phase1)
    run_phase 02-setup-root-ssh.sh
    run_phase 03-ssh-hardening-phase1.sh
    ;;
  ssh-final) run_phase 04-ssh-hardening-final.sh ;;
  fail2ban) run_phase 05-install-fail2ban.sh ;;
  firewall) run_phase 09-apply-firewall.sh ;;
  validate) run_phase 10-validate.sh ;;
  rollback) run_phase 12-rollback.sh ;;
  *) echo "Unknown phase: $PHASE" >&2; usage >&2; exit 2 ;;
esac
