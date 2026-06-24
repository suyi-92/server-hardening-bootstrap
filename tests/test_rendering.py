from __future__ import annotations

import importlib.util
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

        self.assertIn("[sshd]\n", rendered)
        self.assertIn("port = 2022\n", rendered)
        self.assertIn("backend = systemd\n", rendered)
        self.assertIn("bantime.increment = true\n", rendered)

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


if __name__ == "__main__":
    unittest.main()
