from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_logic():
    path = ROOT / "scripts" / "shb_logic.py"
    spec = importlib.util.spec_from_file_location("shb_logic", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class RenderingTest(unittest.TestCase):
    def test_sshd_hardening_contains_custom_port_and_key_only_auth(self):
        logic = load_logic()
        rendered = logic.render_sshd_hardening(2222)

        self.assertIn("Port 2222\n", rendered)
        self.assertIn("PermitRootLogin prohibit-password\n", rendered)
        self.assertIn("PasswordAuthentication no\n", rendered)
        self.assertIn("AuthenticationMethods publickey\n", rendered)
        self.assertIn("AllowUsers root\n", rendered)
        self.assertIn("AllowTcpForwarding no\n", rendered)

    def test_sshd_hardening_supports_challenge_response_fallback(self):
        logic = load_logic()
        rendered = logic.render_sshd_hardening(2200, "ChallengeResponseAuthentication no")

        self.assertIn("Port 2200\n", rendered)
        self.assertIn("ChallengeResponseAuthentication no\n", rendered)
        self.assertNotIn("KbdInteractiveAuthentication no\n", rendered)

    def test_fail2ban_jail_uses_custom_ssh_port(self):
        logic = load_logic()
        rendered = logic.render_fail2ban_jail(2022)

        self.assertNotIn("[DEFAULT]\n", rendered)
        self.assertIn("[sshd]\n", rendered)
        self.assertIn("enabled = true\n", rendered)
        self.assertIn("port = 2022\n", rendered)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1\n", rendered)
        self.assertIn("bantime = 1h\n", rendered)
        self.assertIn("findtime = 10m\n", rendered)
        self.assertIn("maxretry = 5\n", rendered)
        self.assertIn("backend = systemd\n", rendered)
        self.assertIn("bantime.increment = true\n", rendered)
        self.assertIn("usedns = no\n", rendered)

    def test_normalize_sshd_main_config_comments_global_port_only(self):
        logic = load_logic()
        original = """#Port 22
Port 22
ListenAddress 0.0.0.0
Match User backup
    Port 2201
"""
        normalized = logic.normalize_sshd_main_config_text(original)

        self.assertIn("# Managed by server-hardening-bootstrap: Port 22", normalized)
        self.assertIn("Match User backup\n    Port 2201\n", normalized)
        self.assertIn("#Port 22\n", normalized)

    def test_restore_sshd_main_config_uncomments_managed_port_lines(self):
        logic = load_logic()
        original = """# Managed by server-hardening-bootstrap: Port 2200
ListenAddress 0.0.0.0
# Managed by server-hardening-bootstrap:   Port 2022 # old
Match User backup
    Port 2201
"""

        restored = logic.restore_sshd_main_config_text(original)

        self.assertEqual(
            """Port 2200
ListenAddress 0.0.0.0
  Port 2022 # old
Match User backup
    Port 2201
""",
            restored,
        )

    def test_restore_sshd_main_config_preserves_missing_trailing_newline(self):
        logic = load_logic()

        restored = logic.restore_sshd_main_config_text(
            "# Managed by server-hardening-bootstrap: Port 2200"
        )

        self.assertEqual("Port 2200", restored)

    def test_restore_sshd_main_config_cli_rewrites_file(self):
        logic = load_logic()
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "sshd_config"
            path.write_text(
                "# Managed by server-hardening-bootstrap: Port 2200\n"
                "ListenAddress 0.0.0.0\n",
                encoding="utf-8",
                newline="\n",
            )

            rc = logic.main(["restore-sshd-main-config", "--path", str(path)])

            self.assertEqual(0, rc)
            self.assertEqual(
                "Port 2200\nListenAddress 0.0.0.0\n",
                path.read_text(encoding="utf-8"),
            )

    def test_enable_ufw_ipv6_default_replaces_existing_value(self):
        logic = load_logic()

        rendered = logic.enable_ufw_ipv6_default_text("DEFAULT_INPUT_POLICY=\"DROP\"\nIPV6=no\n")

        self.assertEqual('DEFAULT_INPUT_POLICY="DROP"\nIPV6=yes\n', rendered)

    def test_enable_ufw_ipv6_default_appends_when_missing(self):
        logic = load_logic()

        rendered = logic.enable_ufw_ipv6_default_text('DEFAULT_INPUT_POLICY="DROP"\n')

        self.assertEqual('DEFAULT_INPUT_POLICY="DROP"\n\nIPV6=yes\n', rendered)

    def test_enable_ufw_ipv6_default_cli_rewrites_file(self):
        logic = load_logic()
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "ufw"
            path.write_text('DEFAULT_INPUT_POLICY="DROP"\n', encoding="utf-8", newline="\n")

            rc = logic.main(["enable-ufw-ipv6-default", "--path", str(path)])

            self.assertEqual(0, rc)
            self.assertEqual(
                'DEFAULT_INPUT_POLICY="DROP"\n\nIPV6=yes\n',
                path.read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
