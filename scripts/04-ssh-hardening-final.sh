#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="ssh-final"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

[[ "${CONFIRM_ROOT_KEY_LOGIN:-}" == "yes" ]] || die "拒绝执行最终 SSH 加固：请先另开窗口确认 root 可用 SSH key 登录，然后用 CONFIRM_ROOT_KEY_LOGIN=yes 重新执行。"
authorized_keys_has_entries /root/.ssh/authorized_keys || die "root 未安装有效 authorized_keys，不能禁用密码登录。"

sshd_test_err=""
cleanup_sshd_test_err() {
  [[ -n "$sshd_test_err" ]] && rm -f -- "$sshd_test_err"
}
trap cleanup_sshd_test_err EXIT

backup_path /etc/ssh/sshd_config
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d
ensure_sshd_dropin_include

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  run ufw allow "${SSH_PORT}/tcp" comment "server-hardening-bootstrap SSH ${SSH_PORT}"
fi

if is_dry_run; then
  log "DRY-RUN: python3 $SCRIPT_DIR/shb_logic.py normalize-sshd-main-config --path /etc/ssh/sshd_config"
else
  python3 "$SCRIPT_DIR/shb_logic.py" normalize-sshd-main-config --path /etc/ssh/sshd_config
fi

render_final() {
  local directive="$1"
  python3 "$SCRIPT_DIR/shb_logic.py" render-sshd --ssh-port "$SSH_PORT" --kbd-directive "$directive" \
    | write_root_file /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf 0644
}

render_final "KbdInteractiveAuthentication no"
if ! is_dry_run; then
  sshd_test_err="$(mktemp "${TMPDIR:-/tmp}/server-hardening-bootstrap-sshd-test.XXXXXX")"
  if ! "$(sshd_bin)" -t >"$sshd_test_err" 2>&1; then
    if grep -qi 'KbdInteractiveAuthentication' "$sshd_test_err"; then
      warn "当前 OpenSSH 不支持 KbdInteractiveAuthentication，自动改用 ChallengeResponseAuthentication。"
      render_final "ChallengeResponseAuthentication no"
    else
      cat "$sshd_test_err" >&2
      die "sshd -t 未通过，已停止 reload。"
    fi
  fi
fi

test_sshd_config

if ! is_dry_run; then
  effective="$("$(sshd_bin)" -T -C "user=root,host=localhost,addr=127.0.0.1")"
  grep -Eqi '^permitrootlogin (prohibit-password|without-password)$' <<<"$effective" || die "PermitRootLogin prohibit-password 未生效。"
  grep -qi '^pubkeyauthentication yes$' <<<"$effective" || die "PubkeyAuthentication yes 未生效。"
  grep -qi '^passwordauthentication no$' <<<"$effective" || die "PasswordAuthentication no 未生效。"
  allowusers_line="$(grep -i '^allowusers ' <<<"$effective" || true)"
  [[ " $allowusers_line " =~ [[:space:]]root[[:space:]] ]] || die "AllowUsers 未包含 root。"
fi

reload_ssh

cat <<EOF

SSH 最终加固已应用。请不要关闭当前窗口，立刻另开终端测试：
$(for host in $(server_hosts); do
  printf '  ssh -p %s -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@%s\n' "$SSH_PORT" "$host"
  printf '  ssh -p %s -o PubkeyAuthentication=no -o PreferredAuthentications=password root@%s\n' "$SSH_PORT" "$host"
done)

预期：
  1. root key 登录成功。
  2. root 密码登录失败。
EOF
