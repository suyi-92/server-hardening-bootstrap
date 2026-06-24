from __future__ import annotations

import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def run_require_supported_os(os_release: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        os_release_path = Path(tmp) / "os-release"
        os_release_path.write_text(textwrap.dedent(os_release).strip() + "\n", encoding="utf-8", newline="\n")
        rel = os_release_path.relative_to(ROOT).as_posix()
        cmd = textwrap.dedent(
            f"""
            set -Eeuo pipefail
            export SHB_OS_RELEASE_FILE="{rel}"
            source scripts/00-lib.sh
            require_supported_os
            """
        )
        return subprocess.run(["bash", "-lc", cmd], cwd=ROOT, text=True, capture_output=True, encoding="utf-8")


class SupportedOsTest(unittest.TestCase):
    def test_supported_systems_pass(self):
        for os_id, version in [("ubuntu", "22.04"), ("ubuntu", "24.04"), ("debian", "10"), ("debian", "11"), ("debian", "12"), ("debian", "13")]:
            with self.subTest(os_id=os_id, version=version):
                result = run_require_supported_os(f'ID={os_id}\nVERSION_ID="{version}"\nPRETTY_NAME="{os_id} {version}"')
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_unsupported_system_fails(self):
        result = run_require_supported_os('ID=debian\nVERSION_ID="9"\nPRETTY_NAME="Debian 9"')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("不在默认支持范围", result.stderr)


if __name__ == "__main__":
    unittest.main()
