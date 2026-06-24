#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="firewall"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_UFW" != "true" ]]; then
  info "ENABLE_UFW=false，跳过防火墙配置。"
  exit 0
fi

bash "$SCRIPT_DIR/06-install-ufw.sh"

mapfile -t EXTRA_PORTS < <(extra_open_tcp_ports)
DESIRED_PORTS=("$SSH_PORT" "${EXTRA_PORTS[@]}")

cleanup_project_ufw_rules() {
  local desired_file status_file stale_file
  desired_file="$(mktemp)"
  status_file="$(mktemp)"
  stale_file="$(mktemp)"
  for port in "${DESIRED_PORTS[@]}"; do printf '%s/tcp\n' "$port" >>"$desired_file"; done
  ufw status numbered >"$status_file" 2>/dev/null || { rm -f "$desired_file" "$status_file" "$stale_file"; return 0; }
  python3 - "$desired_file" "$status_file" >"$stale_file" <<'PY'
import re
import sys
from pathlib import Path

desired = {line.strip() for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()}
stale = []
for line in Path(sys.argv[2]).read_text(errors="replace").splitlines():
    if "server-hardening-bootstrap" not in line:
        continue
    number = re.search(r"^\[\s*(\d+)\]", line)
    port = re.search(r"\]\s+(\d+)/(tcp|udp)", line)
    if number and port and f"{port.group(1)}/{port.group(2)}" not in desired:
        stale.append(int(number.group(1)))
for item in sorted(set(stale), reverse=True):
    print(item)
PY
  while IFS= read -r number; do
    [[ -n "$number" ]] || continue
    run ufw --force delete "$number"
  done <"$stale_file"
  rm -f "$desired_file" "$status_file" "$stale_file"
}

cleanup_project_ufw_rules
for port in "${DESIRED_PORTS[@]}"; do
  run ufw allow "${port}/tcp" comment "server-hardening-bootstrap TCP ${port}"
done
run ufw --force enable
ufw status verbose >>"$LOG_FILE" 2>&1 || true
