from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ShellSafetyTest(unittest.TestCase):
    def test_shared_helper_detects_meaningful_authorized_keys_entries(self) -> None:
        lib = (ROOT / "scripts" / "00-lib.sh").read_text(encoding="utf-8")

        self.assertIn("authorized_keys_has_entries()", lib)
        self.assertIn("awk 'NF && $1 !~ /^#/ { found=1 } END { exit(found ? 0 : 1) }' \"$path\"", lib)

    def test_preflight_and_ssh_final_use_authorized_keys_helper(self) -> None:
        preflight = (ROOT / "scripts" / "01-preflight.sh").read_text(encoding="utf-8")
        ssh_final = (ROOT / "scripts" / "04-ssh-hardening-final.sh").read_text(encoding="utf-8")

        self.assertIn("authorized_keys_has_entries /root/.ssh/authorized_keys", preflight)
        self.assertIn("authorized_keys_has_entries /root/.ssh/authorized_keys", ssh_final)
        self.assertNotIn("[[ -s /root/.ssh/authorized_keys ]]", ssh_final)

    def test_setup_root_ssh_validates_key_text_even_in_dry_run(self) -> None:
        script_body = (ROOT / "scripts" / "02-setup-root-ssh.sh").read_text(encoding="utf-8")
        validate_index = script_body.index('validate_pubkey_text "$tmp"')
        dry_run_index = script_body.index("if is_dry_run; then")

        self.assertLess(validate_index, dry_run_index)

    def test_ssh_final_uses_mktemp_and_exit_cleanup_for_sshd_stderr(self) -> None:
        script_body = (ROOT / "scripts" / "04-ssh-hardening-final.sh").read_text(encoding="utf-8")

        self.assertIn('trap cleanup_sshd_test_err EXIT', script_body)
        self.assertIn('mktemp "${TMPDIR:-/tmp}/server-hardening-bootstrap-sshd-test.XXXXXX"', script_body)
        self.assertNotIn("/tmp/server-hardening-bootstrap-sshd-test.err", script_body)


if __name__ == "__main__":
    unittest.main()
