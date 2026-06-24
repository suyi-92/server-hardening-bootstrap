#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="preflight"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

info "开始 preflight。日志：$LOG_FILE"
apt_install ca-certificates curl openssl python3 sudo openssh-server iproute2
have systemctl || die "找不到 systemctl；本项目仅支持 systemd 环境。"
backup_path /etc/ssh/sshd_config
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d
ensure_sshd_dropin_include
test_sshd_config

if [[ -z "$ADMIN_PUBKEY" ]] && ! authorized_keys_has_entries /root/.ssh/authorized_keys; then
  die "ADMIN_PUBKEY/ADMIN_PUBKEYS 为空，且 /root/.ssh/authorized_keys 不存在或没有有效公钥。请在 config.env 填入至少一个本地公钥。"
fi

cat <<EOF

Preflight 通过。建议下一步：
  sudo bash bootstrap.sh --phase ssh-phase1

ssh-phase1 只会准备 root 公钥登录，不会禁用 root/密码。
EOF
