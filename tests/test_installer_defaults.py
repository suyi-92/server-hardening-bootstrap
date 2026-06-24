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


if __name__ == "__main__":
    unittest.main()
