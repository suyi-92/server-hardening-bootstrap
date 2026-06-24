#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="ufw"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_UFW" != "true" ]]; then
  info "ENABLE_UFW=false，跳过 UFW 安装。"
  exit 0
fi

backup_path /etc/ufw || true
apt_install ufw

if [[ "$ENABLE_IPV6_UFW" == "true" && -f /etc/default/ufw ]]; then
  backup_path /etc/default/ufw
  if is_dry_run; then
    log "DRY-RUN: python3 $SCRIPT_DIR/shb_logic.py enable-ufw-ipv6-default --path /etc/default/ufw"
  else
    python3 "$SCRIPT_DIR/shb_logic.py" enable-ufw-ipv6-default --path /etc/default/ufw
  fi
elif [[ "$ENABLE_IPV6_UFW" != "true" ]]; then
  warn "ENABLE_IPV6_UFW=false，保留发行版当前 IPv6 UFW 设置；请手动确认 IPv6 暴露面。"
fi

run ufw allow "${SSH_PORT}/tcp" comment "server-hardening-bootstrap SSH ${SSH_PORT}"
