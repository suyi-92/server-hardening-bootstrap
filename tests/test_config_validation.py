from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import textwrap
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


def run_ensure_sshd_dropin_include(sshd_config_template: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        tmp_path = Path(tmp)
        etc_ssh = tmp_path / "etc" / "ssh"
        etc_ssh.mkdir(parents=True)
        dropin_dir = etc_ssh / "sshd_config.d"
        sshd_config = etc_ssh / "sshd_config"
        sshd_config_text = sshd_config_template.format(dropin_dir=dropin_dir.relative_to(ROOT).as_posix())
        sshd_config.write_text(sshd_config_text, encoding="utf-8", newline="\n")
        rel_config = sshd_config.relative_to(ROOT).as_posix()
        rel_dropin = dropin_dir.relative_to(ROOT).as_posix()
        cmd = textwrap.dedent(
            f"""
            set -Eeuo pipefail
            export SHB_SSHD_CONFIG_FILE="{rel_config}"
            export SHB_SSHD_DROPIN_DIR="{rel_dropin}"
            source scripts/00-lib.sh
            ensure_sshd_dropin_include
            """
        )
        return subprocess.run(["bash", "-lc", cmd], cwd=ROOT, text=True, capture_output=True, encoding="utf-8")


class ConfigValidationTest(unittest.TestCase):
    def test_supported_os_matrix(self):
        logic = load_logic()
        for os_id, version in [
            ("ubuntu", "22.04"),
            ("ubuntu", "24.04"),
            ("debian", "10"),
            ("debian", "11"),
            ("debian", "12"),
            ("debian", "13"),
            ("debian", "12.5"),
        ]:
            with self.subTest(os_id=os_id, version=version):
                self.assertTrue(logic.is_supported_os(os_id, version))

    def test_unsupported_os_matrix(self):
        logic = load_logic()
        for os_id, version in [("ubuntu", "20.04"), ("debian", "9"), ("centos", "9")]:
            with self.subTest(os_id=os_id, version=version):
                self.assertFalse(logic.is_supported_os(os_id, version))

    def test_validate_port_accepts_range(self):
        logic = load_logic()
        self.assertEqual(22, logic.validate_port("SSH_PORT", "22"))
        self.assertEqual(65535, logic.validate_port("SSH_PORT", 65535))

    def test_validate_port_rejects_bad_values(self):
        logic = load_logic()
        for raw in ["", "0", "65536", "abc", "22/tcp"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    logic.validate_port("SSH_PORT", raw)

    def test_extra_open_tcp_ports_are_cleaned_and_sorted_by_input_order(self):
        logic = load_logic()
        self.assertEqual([80, 443, 8080], logic.parse_extra_open_tcp_ports("80,443,8080", 22))
        self.assertEqual([80, 443], logic.parse_extra_open_tcp_ports(" 80, 443 ,", "2222"))

    def test_extra_open_tcp_ports_reject_duplicate_and_ssh_port(self):
        logic = load_logic()
        for raw in ["80,80", "22", "80,22"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    logic.parse_extra_open_tcp_ports(raw, 22)

    def test_ensure_sshd_dropin_include_detects_indented_match_block(self):
        result = run_ensure_sshd_dropin_include(
            """
            # Managed elsewhere
                Match User root
                Include {dropin_dir}/*.conf
            """
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Include 出现在 Match 块之后", result.stderr)


if __name__ == "__main__":
    unittest.main()
