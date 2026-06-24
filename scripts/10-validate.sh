#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="validate"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config

info "检查 sshd 配置语法。"
test_sshd_config

if ! is_dry_run; then
  effective="$("$(sshd_bin)" -T -C "user=root,host=localhost,addr=127.0.0.1")"
  grep -Eqi '^permitrootlogin (prohibit-password|without-password)$' <<<"$effective" || die "PermitRootLogin prohibit-password 未生效。"
  grep -qi '^pubkeyauthentication yes$' <<<"$effective" || die "PubkeyAuthentication yes 未生效。"
  grep -qi '^passwordauthentication no$' <<<"$effective" || die "PasswordAuthentication no 未生效。"
  allowusers_line="$(grep -i '^allowusers ' <<<"$effective" || true)"
  [[ " $allowusers_line " =~ [[:space:]]root[[:space:]] ]] || die "AllowUsers 未包含 root。"
fi

if [[ "$ENABLE_FAIL2BAN" == "true" && ! is_dry_run ]]; then
  fail2ban-client -t >>"$LOG_FILE" 2>&1
  systemctl is-active --quiet fail2ban || die "fail2ban 未运行"
  fail2ban-client status sshd >>"$LOG_FILE" 2>&1 || true
fi

if [[ "$ENABLE_UFW" == "true" && ! is_dry_run ]]; then
  ufw status verbose >>"$LOG_FILE" 2>&1
fi

cat <<EOF

验证完成。请从本地电脑另开窗口测试：
$(for host in $(server_hosts); do
  printf '  ssh -p %s -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@%s\n' "$SSH_PORT" "$host"
  printf '  ssh -p %s -o PubkeyAuthentication=no -o PreferredAuthentications=password root@%s\n' "$SSH_PORT" "$host"
done)
EOF
