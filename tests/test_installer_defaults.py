from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class InstallerDefaultsTest(unittest.TestCase):
    def test_installer_uses_safe_defaults(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")

        self.assertIn('INSTALL_DIR="${SHB_INSTALL_DIR:-/opt/server-hardening-bootstrap}"', script)
        self.assertIn('enable_fail2ban="$(read_bool_value "ENABLE_FAIL2BAN" "true")"', script)
        self.assertIn('enable_ufw="$(read_bool_value "ENABLE_UFW" "true")"', script)
        self.assertIn('enable_ipv6_ufw="$(read_bool_value "ENABLE_IPV6_UFW" "true")"', script)
        self.assertIn('extra_open_tcp_ports="$(read_default "EXTRA_OPEN_TCP_PORTS" "")"', script)

    def test_ensure_project_uses_install_dir_for_local_checkout_mode(self) -> None:
        script = (ROOT / "install.sh").read_text(encoding="utf-8")

        self.assertIn('if [[ -n "$self_dir" && -f "$self_dir/bootstrap.sh" && -f "$self_dir/config.example.env" ]]; then', script)
        self.assertIn('info "检测到本地仓库模式，同步项目到：$INSTALL_DIR"', script)
        self.assertIn('tar -C "$self_dir_abs" --exclude=.git --exclude=config.env -cf - . | tar -C "$INSTALL_DIR" -xf -', script)
        self.assertIn('printf \'%s\\n\' "$install_dir_abs"', script)
        self.assertNotIn('printf \'%s\\n\' "$self_dir"', script)

    def test_default_authorized_keys_only_reuses_supported_key_types(self) -> None:
        script = (ROOT / "install.sh").read_text(encoding="utf-8")

        self.assertIn("default_authorized_keys()", script)
        self.assertIn(
            "ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com",
            script,
        )
        self.assertNotIn("awk 'NF && $1 !~ /^#/ { print }' /root/.ssh/authorized_keys", script)

    def test_installer_exit_cleanup_does_not_reference_local_keys_file_in_trap(self) -> None:
        script = (ROOT / "install.sh").read_text(encoding="utf-8")

        self.assertIn('INSTALLER_KEYS_FILE=""', script)
        self.assertIn("cleanup_installer_keys_file()", script)
        self.assertIn("trap cleanup_installer_keys_file EXIT", script)
        self.assertNotIn('trap \'rm -f "$keys_file"\' EXIT', script)


if __name__ == "__main__":
    unittest.main()
