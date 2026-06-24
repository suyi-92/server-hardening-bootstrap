# Server Hardening Bootstrap Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a standalone, staged Debian/Ubuntu server hardening bootstrap project with SSH key-only login, configurable SSH port, UFW, fail2ban, validation, rollback, and an interactive installer.

**Architecture:** Keep runtime system mutations in small Bash phase scripts, and put deterministic parsing/rendering logic in one Python helper so it is easy to unit test on Windows. The phase flow mirrors `reality-landing-bootstrap` and `reality-relay-bootstrap`: preflight, SSH phase1, SSH final, fail2ban, firewall, validate, rollback.

**Tech Stack:** Bash, Python 3 standard library, `unittest`, OpenSSH, fail2ban, UFW, systemd.

## Global Constraints

- Supported OS: Ubuntu 22.04, Ubuntu 24.04, Debian 10, Debian 11, Debian 12, Debian 13.
- Runtime project directory: `/opt/server-hardening-bootstrap` for the interactive installer.
- Runtime state directory default: `/etc/server-hardening-bootstrap`.
- Backups directory: `/root/server-hardening-bootstrap-backups`.
- SSH final hardening must require `CONFIRM_ROOT_KEY_LOGIN=yes`.
- Rollback must require `CONFIRM_ROLLBACK=yes`.
- First version is root-only; do not add non-root admin or SFTP users.
- `EXTRA_OPEN_TCP_PORTS` is a comma-separated list of unique TCP ports and must not duplicate `SSH_PORT`.
- Project-managed UFW rules must use comments containing `server-hardening-bootstrap`.
- Do not install Xray, sing-box, Reality, subscriptions, proxy tooling, web servers, or cloud firewall integrations.

---

## File Structure

- `.gitignore`: ignore local config, logs, Python cache, backup artifacts.
- `config.example.env`: documented default configuration for manual installs.
- `bootstrap.sh`: argument parsing and phase router.
- `install.sh`: interactive one-click installer that writes `config.env` and runs phases safely.
- `scripts/shb_logic.py`: deterministic Python helpers for OS support, port validation, config rendering, and sshd main-config normalization.
- `scripts/00-lib.sh`: Bash shared library for config loading, logging, backups, package installation, sshd helpers, and command execution.
- `scripts/01-preflight.sh`: safe checks before any dangerous change.
- `scripts/02-setup-root-ssh.sh`: install root `authorized_keys`.
- `scripts/03-ssh-hardening-phase1.sh`: enable public key auth without disabling password login.
- `scripts/04-ssh-hardening-final.sh`: pre-allow new SSH port, normalize active `Port` directives, write final SSH hardening, validate, reload.
- `scripts/05-install-fail2ban.sh`: install fail2ban and render sshd jail for `SSH_PORT`.
- `scripts/06-install-ufw.sh`: install UFW, optionally ensure IPv6 support, pre-allow SSH.
- `scripts/09-apply-firewall.sh`: reconcile project UFW rules for SSH and extra TCP ports, then enable UFW.
- `scripts/10-validate.sh`: local validation for sshd, fail2ban, and UFW.
- `scripts/12-rollback.sh`: remove project-managed SSH drop-ins and optional SSH/UFW restore actions.
- `README.md`: quick usage, standard flow, safety notes.
- `docs/install-flow.md`: detailed install and phase walkthrough.
- `docs/recovery.md`: rollback and lockout recovery notes.
- `tests/test_config_validation.py`: deterministic OS and port tests.
- `tests/test_rendering.py`: rendered SSH/fail2ban config and sshd port normalization tests.
- `tests/test_supported_os.py`: Bash `require_supported_os` compatibility test.
- `tests/test_installer_defaults.py`: installer default safety test.

### Dependency Graph

`scripts/shb_logic.py` -> tests and Bash phase scripts  
`scripts/00-lib.sh` -> all Bash phase scripts  
`bootstrap.sh` -> phase scripts  
SSH phases -> fail2ban and firewall phases use final `SSH_PORT`  
fail2ban/UFW -> validate and rollback  
installer/docs -> all phase commands exist

---

### Task 1: Deterministic Logic And Unit Tests

**Files:**
- Create: `.gitignore`
- Create: `scripts/shb_logic.py`
- Create: `tests/__init__.py`
- Create: `tests/test_config_validation.py`
- Create: `tests/test_rendering.py`

**Interfaces:**
- Produces: `is_supported_os(os_id: str, version_id: str) -> bool`
- Produces: `validate_port(name: str, raw: str | int) -> int`
- Produces: `parse_extra_open_tcp_ports(raw: str, ssh_port: str | int) -> list[int]`
- Produces: `render_sshd_hardening(ssh_port: str | int, kbd_directive: str = "KbdInteractiveAuthentication no") -> str`
- Produces: `render_fail2ban_jail(ssh_port: str | int) -> str`
- Produces: `normalize_sshd_main_config_text(text: str) -> str`
- Produces CLI commands used by Bash: `render-sshd`, `render-fail2ban`, `print-extra-ports`, `normalize-sshd-main-config`.

- [ ] **Step 1: Write failing config validation tests**

Create `tests/test_config_validation.py`:

```python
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


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Write failing rendering tests**

Create `tests/test_rendering.py`:

```python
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
```

- [ ] **Step 3: Run tests and verify they fail because the module does not exist**

Run:

```bash
python -m unittest tests.test_config_validation tests.test_rendering
```

Expected: FAIL or ERROR mentioning `scripts/shb_logic.py` is missing.

- [ ] **Step 4: Add the deterministic helper module**

Create `scripts/shb_logic.py` with this implementation:

```python
#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Iterable


SUPPORTED_UBUNTU = {"22.04", "24.04"}
SUPPORTED_DEBIAN_MAJORS = {"10", "11", "12", "13"}


def is_supported_os(os_id: str, version_id: str) -> bool:
    os_id = (os_id or "").strip().lower()
    version_id = (version_id or "").strip().strip('"')
    if os_id == "ubuntu":
        return version_id in SUPPORTED_UBUNTU
    if os_id == "debian":
        return version_id.split(".", 1)[0] in SUPPORTED_DEBIAN_MAJORS
    return False


def validate_port(name: str, raw: str | int) -> int:
    value = str(raw).strip()
    if not value.isdigit():
        raise ValueError(f"{name} must be a numeric port, got: {raw}")
    port = int(value)
    if port < 1 or port > 65535:
        raise ValueError(f"{name} must be in range 1-65535, got: {raw}")
    return port


def parse_extra_open_tcp_ports(raw: str, ssh_port: str | int) -> list[int]:
    ssh = validate_port("SSH_PORT", ssh_port)
    ports: list[int] = []
    seen: set[int] = set()
    for part in (raw or "").split(","):
        item = part.strip()
        if not item:
            continue
        port = validate_port("EXTRA_OPEN_TCP_PORTS", item)
        if port == ssh:
            raise ValueError("EXTRA_OPEN_TCP_PORTS must not contain SSH_PORT")
        if port in seen:
            raise ValueError(f"EXTRA_OPEN_TCP_PORTS contains duplicate port: {port}")
        seen.add(port)
        ports.append(port)
    return ports


def render_sshd_hardening(
    ssh_port: str | int,
    kbd_directive: str = "KbdInteractiveAuthentication no",
) -> str:
    port = validate_port("SSH_PORT", ssh_port)
    if kbd_directive not in {
        "KbdInteractiveAuthentication no",
        "ChallengeResponseAuthentication no",
    }:
        raise ValueError(f"unsupported keyboard-interactive directive: {kbd_directive}")
    return f"""# Managed by server-hardening-bootstrap final hardening.
# Do not edit this file directly; change config.env and rerun ssh-final.
Port {port}
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
{kbd_directive}
AuthenticationMethods publickey
PermitEmptyPasswords no
AllowUsers root
MaxAuthTries 3
MaxSessions 2
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
PermitUserEnvironment no
ClientAliveInterval 300
ClientAliveCountMax 2
"""


def render_fail2ban_jail(ssh_port: str | int) -> str:
    port = validate_port("SSH_PORT", ssh_port)
    return f"""# Managed by server-hardening-bootstrap.
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
bantime = 1h
findtime = 10m
maxretry = 5
bantime.increment = true
backend = systemd
usedns = no

[sshd]
enabled = true
port = {port}
filter = sshd
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
"""


def normalize_sshd_main_config_text(text: str) -> str:
    lines = text.splitlines()
    output: list[str] = []
    in_match = False
    for line in lines:
        stripped = line.lstrip()
        if stripped.lower().startswith("match "):
            in_match = True
        if not in_match and stripped.lower().startswith("port ") and not stripped.startswith("#"):
            output.append(f"# Managed by server-hardening-bootstrap: {line}")
        else:
            output.append(line)
    trailing = "\n" if text.endswith("\n") else ""
    return "\n".join(output) + trailing


def _write_atomic(path: Path, content: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def _cmd_print_extra_ports(args: argparse.Namespace) -> int:
    for port in parse_extra_open_tcp_ports(args.extra, args.ssh_port):
        print(port)
    return 0


def _cmd_render_sshd(args: argparse.Namespace) -> int:
    print(render_sshd_hardening(args.ssh_port, args.kbd_directive), end="")
    return 0


def _cmd_render_fail2ban(args: argparse.Namespace) -> int:
    print(render_fail2ban_jail(args.ssh_port), end="")
    return 0


def _cmd_normalize_sshd_main_config(args: argparse.Namespace) -> int:
    path = Path(args.path)
    original = path.read_text(encoding="utf-8", errors="replace")
    _write_atomic(path, normalize_sshd_main_config_text(original))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="server-hardening-bootstrap helpers")
    sub = parser.add_subparsers(dest="command", required=True)

    print_ports = sub.add_parser("print-extra-ports")
    print_ports.add_argument("--ssh-port", required=True)
    print_ports.add_argument("--extra", default="")
    print_ports.set_defaults(func=_cmd_print_extra_ports)

    render_sshd = sub.add_parser("render-sshd")
    render_sshd.add_argument("--ssh-port", required=True)
    render_sshd.add_argument("--kbd-directive", default="KbdInteractiveAuthentication no")
    render_sshd.set_defaults(func=_cmd_render_sshd)

    render_fail2ban = sub.add_parser("render-fail2ban")
    render_fail2ban.add_argument("--ssh-port", required=True)
    render_fail2ban.set_defaults(func=_cmd_render_fail2ban)

    normalize_sshd = sub.add_parser("normalize-sshd-main-config")
    normalize_sshd.add_argument("--path", required=True)
    normalize_sshd.set_defaults(func=_cmd_normalize_sshd_main_config)

    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 5: Add ignore rules and test package marker**

Create `.gitignore`:

```gitignore
.worktrees
.worktrees/
config.env
*.log
*.bak
__pycache__/
.pytest_cache/
server-hardening-bootstrap-backups/
```

Create `tests/__init__.py` as an empty file.

- [ ] **Step 6: Run tests and verify they pass**

Run:

```bash
python -m unittest tests.test_config_validation tests.test_rendering
```

Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add .gitignore scripts/shb_logic.py tests/__init__.py tests/test_config_validation.py tests/test_rendering.py
git commit -m "test: add hardening config logic coverage"
```

---

### Task 2: Bootstrap Entry And Shared Bash Library

**Files:**
- Create: `config.example.env`
- Create: `bootstrap.sh`
- Create: `scripts/00-lib.sh`
- Create: `tests/test_supported_os.py`

**Interfaces:**
- Consumes: `scripts/shb_logic.py` CLI commands.
- Produces Bash variables after `load_config`: `SERVER_ALIAS`, `SERVER_IP_IPV4`, `SERVER_IP_IPV6`, `SSH_PORT`, `ENABLE_UFW`, `ENABLE_FAIL2BAN`, `ENABLE_IPV6_UFW`, `EXTRA_OPEN_TCP_PORTS`, `SHB_STATE_DIR`.
- Produces Bash functions: `require_root`, `load_config`, `require_supported_os`, `apt_install`, `backup_path`, `ensure_sshd_dropin_include`, `test_sshd_config`, `reload_ssh`, `write_root_file`, `server_hosts`, `extra_open_tcp_ports`.

- [ ] **Step 1: Write failing Bash OS support test**

Create `tests/test_supported_os.py`:

```python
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
```

- [ ] **Step 2: Run test and verify it fails because `scripts/00-lib.sh` is missing**

Run:

```bash
python -m unittest tests.test_supported_os
```

Expected: FAIL with `scripts/00-lib.sh: No such file or directory`.

- [ ] **Step 3: Add config example**

Create `config.example.env`:

```bash
# server-hardening-bootstrap 示例配置
# 使用方法：cp config.example.env config.env && nano config.env

SERVER_ALIAS="my-vps"
SERVER_IP=""
SERVER_IP_IPV4=""
SERVER_IP_IPV6=""
SSH_PORT="22"

# root SSH 公钥；支持逐行多个。也可以把额外公钥放进 ADMIN_PUBKEYS。
ADMIN_PUBKEY=""
ADMIN_PUBKEYS=""

ENABLE_UFW="true"
ENABLE_FAIL2BAN="true"
ENABLE_IPV6_UFW="true"
EXTRA_OPEN_TCP_PORTS=""

SHB_STATE_DIR="/etc/server-hardening-bootstrap"
```

- [ ] **Step 4: Add phase router**

Create `bootstrap.sh`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="$PROJECT_DIR/scripts"
export SHB_PROJECT_DIR="$PROJECT_DIR"

PHASE=""
SHB_CONFIG_FILE="$PROJECT_DIR/config.env"
SHB_DRY_RUN="false"
SHB_YES="false"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
export SHB_CONFIG_FILE SHB_DRY_RUN SHB_YES SHB_VERBOSE

usage() {
  cat <<'EOF'
Usage: sudo bash bootstrap.sh --phase <phase> [--config config.env] [--dry-run] [--yes] [--verbose]

Phases:
  preflight       检查系统、配置、SSH 基础条件和端口
  ssh-phase1      准备 root 公钥登录，不禁 root/密码
  ssh-final       二阶段 SSH 最终加固；必须 CONFIRM_ROOT_KEY_LOGIN=yes
  fail2ban        安装并配置 fail2ban sshd jail
  firewall        安装/配置 UFW，只开放 SSH 和 EXTRA_OPEN_TCP_PORTS
  validate        验证 SSH、fail2ban 和 UFW 状态
  rollback        回滚本项目 SSH 加固；可选处理 UFW
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --phase) PHASE="${2:-}"; shift 2 ;;
    --config) SHB_CONFIG_FILE="${2:-}"; export SHB_CONFIG_FILE; shift 2 ;;
    --dry-run) SHB_DRY_RUN="true"; export SHB_DRY_RUN; shift ;;
    --yes|-y) SHB_YES="true"; export SHB_YES; shift ;;
    --verbose) SHB_VERBOSE="true"; export SHB_VERBOSE; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

[[ -n "$PHASE" ]] || { usage >&2; exit 2; }

run_phase() {
  local script="$1"
  shift || true
  bash "$SCRIPT_DIR/$script" "$@"
}

case "$PHASE" in
  preflight) run_phase 01-preflight.sh ;;
  ssh-phase1)
    run_phase 02-setup-root-ssh.sh
    run_phase 03-ssh-hardening-phase1.sh
    ;;
  ssh-final) run_phase 04-ssh-hardening-final.sh ;;
  fail2ban) run_phase 05-install-fail2ban.sh ;;
  firewall) run_phase 09-apply-firewall.sh ;;
  validate) run_phase 10-validate.sh ;;
  rollback) run_phase 12-rollback.sh ;;
  *) echo "Unknown phase: $PHASE" >&2; usage >&2; exit 2 ;;
esac
```

- [ ] **Step 5: Add shared Bash library**

Create `scripts/00-lib.sh` with the same public function names listed above. Use these required implementation details:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

SHB_PROJECT_DIR="${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
SHB_CONFIG_FILE="${SHB_CONFIG_FILE:-$SHB_PROJECT_DIR/config.env}"
SHB_DRY_RUN="${SHB_DRY_RUN:-false}"
SHB_YES="${SHB_YES:-false}"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
export SHB_PROJECT_DIR SHB_CONFIG_FILE SHB_DRY_RUN SHB_YES SHB_VERBOSE
SCRIPT_DIR="$SHB_PROJECT_DIR/scripts"
LOG_FILE="/var/log/server-hardening-bootstrap.log"
BACKUP_ROOT="/root/server-hardening-bootstrap-backups"
PHASE_NAME="${PHASE_NAME:-manual}"
BACKUP_DIR="${BACKUP_DIR:-}"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  LOG_FILE="/tmp/server-hardening-bootstrap.log"
  BACKUP_ROOT="/tmp/server-hardening-bootstrap-backups"
fi

trap 'rc=$?; echo "[ERROR] line=${LINENO} cmd=${BASH_COMMAND} rc=${rc}" >&2; exit $rc' ERR

_ts() { date '+%F %T'; }
log() { local line; line="[$(_ts)] $*"; printf '%s\n' "$line" >>"$LOG_FILE"; [[ "$SHB_VERBOSE" == "true" ]] && printf '%s\n' "$line" >&2 || true; }
info() { log "INFO: $*"; }
warn() { local line; line="[$(_ts)] WARN: $*"; printf '%s\n' "$line" >>"$LOG_FILE"; printf '%s\n' "$line" >&2; }
die() { local line; line="[$(_ts)] ERROR: $*"; printf '%s\n' "$line" >>"$LOG_FILE"; printf '%s\n' "$line" >&2; exit 1; }
is_dry_run() { [[ "$SHB_DRY_RUN" == "true" ]]; }
require_root() { [[ $EUID -eq 0 ]] || die "必须以 root 运行：sudo bash bootstrap.sh --phase preflight"; }

run() {
  if is_dry_run; then
    log "DRY-RUN: $*"
  else
    log "+ $*"
    if [[ "$SHB_VERBOSE" == "true" ]]; then "$@" 2>&1 | tee -a "$LOG_FILE"; else "$@" >>"$LOG_FILE" 2>&1; fi
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  require_root
  export DEBIAN_FRONTEND=noninteractive
  if is_dry_run; then
    log "DRY-RUN: apt-get update && apt-get install -y $*"
  else
    apt-get update -y >>"$LOG_FILE" 2>&1 || die "apt-get update 失败；完整日志见 $LOG_FILE"
    apt-get install -y "$@" >>"$LOG_FILE" 2>&1 || die "apt-get install 失败：$*；完整日志见 $LOG_FILE"
  fi
}

validate_bool() {
  local name="$1" value="${!1}"
  case "$value" in true|false) ;; *) die "$name 必须是 true 或 false，当前：$value" ;; esac
}

validate_port() {
  local name="$1" value="${!1}"
  [[ "$value" =~ ^[0-9]+$ ]] || die "$name 必须是数字端口，当前：$value"
  (( value >= 1 && value <= 65535 )) || die "$name 超出端口范围 1-65535：$value"
}

load_config() {
  [[ -f "$SHB_CONFIG_FILE" ]] || die "找不到配置文件：$SHB_CONFIG_FILE；请先 cp config.example.env config.env"
  set -a
  source "$SHB_CONFIG_FILE"
  set +a
  : "${SERVER_ALIAS:=my-vps}"
  : "${SERVER_IP:=}"
  : "${SERVER_IP_IPV4:=}"
  : "${SERVER_IP_IPV6:=}"
  if [[ -n "$SERVER_IP" ]]; then
    if [[ "$SERVER_IP" == *:* && -z "$SERVER_IP_IPV6" ]]; then SERVER_IP_IPV6="$SERVER_IP"; elif [[ "$SERVER_IP" != *:* && -z "$SERVER_IP_IPV4" ]]; then SERVER_IP_IPV4="$SERVER_IP"; fi
  fi
  : "${SSH_PORT:=22}"
  : "${ADMIN_PUBKEY:=}"
  : "${ADMIN_PUBKEYS:=}"
  if [[ -n "$ADMIN_PUBKEYS" ]]; then ADMIN_PUBKEY="${ADMIN_PUBKEY:+$ADMIN_PUBKEY$'\n'}$ADMIN_PUBKEYS"; fi
  : "${ENABLE_UFW:=true}"
  : "${ENABLE_FAIL2BAN:=true}"
  : "${ENABLE_IPV6_UFW:=true}"
  : "${EXTRA_OPEN_TCP_PORTS:=}"
  : "${SHB_STATE_DIR:=/etc/server-hardening-bootstrap}"
  validate_port SSH_PORT
  validate_bool ENABLE_UFW
  validate_bool ENABLE_FAIL2BAN
  validate_bool ENABLE_IPV6_UFW
  python3 "$SCRIPT_DIR/shb_logic.py" print-extra-ports --ssh-port "$SSH_PORT" --extra "$EXTRA_OPEN_TCP_PORTS" >/dev/null
  export SERVER_IP SERVER_IP_IPV4 SERVER_IP_IPV6 SSH_PORT ADMIN_PUBKEY ADMIN_PUBKEYS ENABLE_UFW ENABLE_FAIL2BAN ENABLE_IPV6_UFW EXTRA_OPEN_TCP_PORTS SHB_STATE_DIR
}

require_supported_os() {
  local os_release="${SHB_OS_RELEASE_FILE:-/etc/os-release}"
  [[ -r "$os_release" ]] || die "无法读取 $os_release"
  source "$os_release"
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04|debian:10|debian:10.*|debian:11|debian:11.*|debian:12|debian:12.*|debian:13|debian:13.*) info "系统受支持：${PRETTY_NAME:-$ID $VERSION_ID}" ;;
    *) die "当前系统不在默认支持范围：${PRETTY_NAME:-unknown}。本项目优先支持 Ubuntu 22.04/24.04 和 Debian 10-13，为防锁机已停止。" ;;
  esac
}
```

Also include the reference-project helper pattern for `init_backup_dir`, `backup_path`, `ssh_service_name`, `sshd_bin`, `test_sshd_config`, `reload_ssh`, `ensure_sshd_dropin_include`, `write_root_file`, `user_home`, `server_ipv4_hosts`, `server_ipv6_hosts`, `server_hosts`, `url_host`, and:

```bash
extra_open_tcp_ports() {
  python3 "$SCRIPT_DIR/shb_logic.py" print-extra-ports --ssh-port "$SSH_PORT" --extra "$EXTRA_OPEN_TCP_PORTS"
}
```

- [ ] **Step 6: Run tests and syntax checks**

Run:

```bash
python -m unittest tests.test_supported_os
bash -n bootstrap.sh scripts/00-lib.sh
```

Expected: PASS and no syntax output.

- [ ] **Step 7: Commit**

```bash
git add config.example.env bootstrap.sh scripts/00-lib.sh tests/test_supported_os.py
git commit -m "feat: add bootstrap entry and shared library"
```

---

### Task 3: SSH Preparation And Final Hardening Phases

**Files:**
- Create: `scripts/01-preflight.sh`
- Create: `scripts/02-setup-root-ssh.sh`
- Create: `scripts/03-ssh-hardening-phase1.sh`
- Create: `scripts/04-ssh-hardening-final.sh`

**Interfaces:**
- Consumes: `load_config`, `backup_path`, `ensure_sshd_dropin_include`, `test_sshd_config`, `reload_ssh`, `write_root_file`.
- Consumes: `scripts/shb_logic.py render-sshd` and `normalize-sshd-main-config`.
- Produces drop-ins:
  - `/etc/ssh/sshd_config.d/00-server-hardening-bootstrap-phase1.conf`
  - `/etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf`

- [ ] **Step 1: Add preflight**

Create `scripts/01-preflight.sh`:

```bash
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

if [[ -z "$ADMIN_PUBKEY" && ! -s /root/.ssh/authorized_keys ]]; then
  die "ADMIN_PUBKEY/ADMIN_PUBKEYS 为空，且 /root/.ssh/authorized_keys 不存在或为空。请在 config.env 填入至少一个本地公钥。"
fi

cat <<EOF

Preflight 通过。建议下一步：
  sudo bash bootstrap.sh --phase ssh-phase1

ssh-phase1 只会准备 root 公钥登录，不会禁用 root/密码。
EOF
```

- [ ] **Step 2: Add root authorized_keys setup**

Create `scripts/02-setup-root-ssh.sh` using the reference project's root key installation flow, with project names changed to `server-hardening-bootstrap`. The core functions must be:

```bash
get_pubkey_for_root() {
  if [[ -n "$ADMIN_PUBKEY" ]]; then
    printf '%s\n' "$ADMIN_PUBKEY"
  elif [[ -s /root/.ssh/authorized_keys ]]; then
    cat /root/.ssh/authorized_keys
  else
    return 1
  fi
}

validate_pubkey_text() {
  local key_file="$1"
  awk 'NF && $1 !~ /^#/ { if ($1 !~ /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)$/) exit 1 }' "$key_file"
}

install_authorized_keys() {
  local user="$1" key_text="$2" home
  home="$(user_home "$user")"
  install -d -m 700 -o "$user" -g "$user" "$home/.ssh"
  local tmp
  tmp="$(mktemp)"
  printf '%s\n' "$key_text" | awk 'NF && $1 !~ /^#/' > "$tmp"
  validate_pubkey_text "$tmp" || { rm -f "$tmp"; die "$user 的 SSH 公钥格式不正确"; }
  touch "$home/.ssh/authorized_keys"
  chown "$user:$user" "$home/.ssh/authorized_keys"
  chmod 600 "$home/.ssh/authorized_keys"
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    grep -qxF "$line" "$home/.ssh/authorized_keys" || printf '%s\n' "$line" >> "$home/.ssh/authorized_keys"
  done < "$tmp"
  rm -f "$tmp"
  chown -R "$user:$user" "$home/.ssh"
  chmod 700 "$home/.ssh"
  chmod 600 "$home/.ssh/authorized_keys"
  chmod go-w "$home" || true
}
```

- [ ] **Step 3: Add SSH phase1**

Create `scripts/03-ssh-hardening-phase1.sh`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="ssh-phase1"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config

backup_path /etc/ssh/sshd_config
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d
ensure_sshd_dropin_include

rm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf

write_root_file /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-phase1.conf 0644 <<'EOF'
# Managed by server-hardening-bootstrap phase1.
# Phase1 only enables public key authentication. It intentionally does NOT
# disable root login or password login. Final hardening is a separate phase.
PubkeyAuthentication yes
EOF

test_sshd_config
reload_ssh
```

Print the same external SSH test command style used in the reference projects, using `server_ipv4_hosts`, `server_ipv6_hosts`, and `SSH_PORT`.

- [ ] **Step 4: Add SSH final**

Create `scripts/04-ssh-hardening-final.sh` with this required order:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="ssh-final"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

[[ "${CONFIRM_ROOT_KEY_LOGIN:-}" == "yes" ]] || die "拒绝执行最终 SSH 加固：请先另开窗口确认 root 可用 SSH key 登录，然后用 CONFIRM_ROOT_KEY_LOGIN=yes 重新执行。"
[[ -s /root/.ssh/authorized_keys ]] || die "root 未安装 authorized_keys，不能禁用密码登录。"

backup_path /etc/ssh/sshd_config
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d
ensure_sshd_dropin_include

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  run ufw allow "${SSH_PORT}/tcp" comment "server-hardening-bootstrap SSH ${SSH_PORT}"
fi

python3 "$SCRIPT_DIR/shb_logic.py" normalize-sshd-main-config --path /etc/ssh/sshd_config

render_final() {
  local directive="$1"
  python3 "$SCRIPT_DIR/shb_logic.py" render-sshd --ssh-port "$SSH_PORT" --kbd-directive "$directive" \
    | write_root_file /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf 0644
}

render_final "KbdInteractiveAuthentication no"
if ! is_dry_run; then
  if ! "$(sshd_bin)" -t >/tmp/server-hardening-bootstrap-sshd-test.err 2>&1; then
    if grep -qi 'KbdInteractiveAuthentication' /tmp/server-hardening-bootstrap-sshd-test.err; then
      warn "当前 OpenSSH 不支持 KbdInteractiveAuthentication，自动改用 ChallengeResponseAuthentication。"
      render_final "ChallengeResponseAuthentication no"
    else
      cat /tmp/server-hardening-bootstrap-sshd-test.err >&2
      die "sshd -t 未通过，已停止 reload。"
    fi
  fi
fi

rm -f /tmp/server-hardening-bootstrap-sshd-test.err
test_sshd_config
```

Then verify effective settings with `sshd -T -C "user=root,host=localhost,addr=127.0.0.1"` and require `passwordauthentication no`, `pubkeyauthentication yes`, `permitrootlogin prohibit-password|without-password`, and `allowusers root` before `reload_ssh`.

- [ ] **Step 5: Run syntax and unit checks**

Run:

```bash
bash -n scripts/01-preflight.sh scripts/02-setup-root-ssh.sh scripts/03-ssh-hardening-phase1.sh scripts/04-ssh-hardening-final.sh
python -m unittest tests.test_rendering
```

Expected: PASS and no syntax output.

- [ ] **Step 6: Commit**

```bash
git add scripts/01-preflight.sh scripts/02-setup-root-ssh.sh scripts/03-ssh-hardening-phase1.sh scripts/04-ssh-hardening-final.sh
git commit -m "feat: add staged ssh hardening"
```

---

### Task 4: fail2ban And UFW Phases

**Files:**
- Create: `scripts/05-install-fail2ban.sh`
- Create: `scripts/06-install-ufw.sh`
- Create: `scripts/09-apply-firewall.sh`

**Interfaces:**
- Consumes: `render_fail2ban_jail()` through `scripts/shb_logic.py render-fail2ban`.
- Consumes: `extra_open_tcp_ports`.
- Produces: `/etc/fail2ban/jail.d/server-hardening-bootstrap-sshd.local`.
- Produces project-commented UFW rules for `SSH_PORT` and extra TCP ports.

- [ ] **Step 1: Add fail2ban phase**

Create `scripts/05-install-fail2ban.sh`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="fail2ban"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_FAIL2BAN" != "true" ]]; then
  info "ENABLE_FAIL2BAN=false，跳过 fail2ban。"
  exit 0
fi

backup_path /etc/fail2ban || true
apt_install fail2ban
mkdir -p /etc/fail2ban/jail.d
python3 "$SCRIPT_DIR/shb_logic.py" render-fail2ban --ssh-port "$SSH_PORT" \
  | write_root_file /etc/fail2ban/jail.d/server-hardening-bootstrap-sshd.local 0644

if ! is_dry_run; then
  fail2ban-client -t >>"$LOG_FILE" 2>&1
  systemctl enable fail2ban >>"$LOG_FILE" 2>&1
  systemctl restart fail2ban >>"$LOG_FILE" 2>&1
  systemctl is-active --quiet fail2ban || die "fail2ban 未运行；完整日志见 $LOG_FILE"
fi
```

- [ ] **Step 2: Add UFW install helper**

Create `scripts/06-install-ufw.sh`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="ufw"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_UFW" != "true" ]]; then
  info "ENABLE_UFW=false，跳过 UFW 安装。"
  exit 0
fi

backup_path /etc/ufw || true
apt_install ufw

if [[ "$ENABLE_IPV6_UFW" == "true" && -f /etc/default/ufw ]]; then
  backup_path /etc/default/ufw
  if ! is_dry_run; then
    sed -i -E 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
  fi
elif [[ "$ENABLE_IPV6_UFW" != "true" ]]; then
  warn "ENABLE_IPV6_UFW=false，保留发行版当前 IPv6 UFW 设置；请手动确认 IPv6 暴露面。"
fi

run ufw allow "${SSH_PORT}/tcp" comment "server-hardening-bootstrap SSH ${SSH_PORT}"
```

- [ ] **Step 3: Add firewall reconciliation phase**

Create `scripts/09-apply-firewall.sh` with these behaviors:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="firewall"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_UFW" != "true" ]]; then
  info "ENABLE_UFW=false，跳过防火墙配置。"
  exit 0
fi

bash "$SCRIPT_DIR/06-install-ufw.sh"

mapfile -t EXTRA_PORTS < <(extra_open_tcp_ports)
DESIRED_PORTS=("$SSH_PORT" "${EXTRA_PORTS[@]}")

cleanup_project_ufw_rules() {
  local desired_file status_file stale_file
  desired_file="$(mktemp)"
  status_file="$(mktemp)"
  stale_file="$(mktemp)"
  for port in "${DESIRED_PORTS[@]}"; do printf '%s/tcp\n' "$port" >>"$desired_file"; done
  ufw status numbered >"$status_file" 2>/dev/null || { rm -f "$desired_file" "$status_file" "$stale_file"; return 0; }
  python3 - "$desired_file" "$status_file" >"$stale_file" <<'PY'
import re
import sys
from pathlib import Path

desired = {line.strip() for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()}
stale = []
for line in Path(sys.argv[2]).read_text(errors="replace").splitlines():
    if "server-hardening-bootstrap" not in line:
        continue
    number = re.search(r"^\[\s*(\d+)\]", line)
    port = re.search(r"\]\s+(\d+)/(tcp|udp)", line)
    if number and port and f"{port.group(1)}/{port.group(2)}" not in desired:
        stale.append(int(number.group(1)))
for item in sorted(set(stale), reverse=True):
    print(item)
PY
  while IFS= read -r number; do
    [[ -n "$number" ]] || continue
    run ufw --force delete "$number"
  done <"$stale_file"
  rm -f "$desired_file" "$status_file" "$stale_file"
}

cleanup_project_ufw_rules
for port in "${DESIRED_PORTS[@]}"; do
  run ufw allow "${port}/tcp" comment "server-hardening-bootstrap TCP ${port}"
done
run ufw --force enable
ufw status verbose >>"$LOG_FILE" 2>&1 || true
```

- [ ] **Step 4: Run validation**

Run:

```bash
bash -n scripts/05-install-fail2ban.sh scripts/06-install-ufw.sh scripts/09-apply-firewall.sh
python -m unittest tests.test_config_validation tests.test_rendering
```

Expected: PASS and no syntax output.

- [ ] **Step 5: Commit**

```bash
git add scripts/05-install-fail2ban.sh scripts/06-install-ufw.sh scripts/09-apply-firewall.sh
git commit -m "feat: add fail2ban and ufw phases"
```

---

### Task 5: Validation And Rollback

**Files:**
- Create: `scripts/10-validate.sh`
- Create: `scripts/12-rollback.sh`
- Create: `docs/recovery.md`

**Interfaces:**
- Consumes: `load_config`, `test_sshd_config`, `reload_ssh`, `backup_path`.
- Produces: local validation output and rollback actions guarded by `CONFIRM_ROLLBACK=yes`.

- [ ] **Step 1: Add validate phase**

Create `scripts/10-validate.sh`:

```bash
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
  grep -qi '^allowusers .*root' <<<"$effective" || die "AllowUsers root 未生效。"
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
```

- [ ] **Step 2: Add rollback phase**

Create `scripts/12-rollback.sh`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
PHASE_NAME="rollback"
source "${SHB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config

[[ "${CONFIRM_ROLLBACK:-}" == "yes" ]] || die "回滚是危险操作。请设置 CONFIRM_ROLLBACK=yes 后重新执行。"

latest_backup() {
  if [[ -n "${ROLLBACK_BACKUP_DIR:-}" ]]; then
    [[ -d "$ROLLBACK_BACKUP_DIR" ]] || die "ROLLBACK_BACKUP_DIR 不存在：$ROLLBACK_BACKUP_DIR"
    printf '%s\n' "$ROLLBACK_BACKUP_DIR"
    return
  fi
  find "$BACKUP_ROOT" -maxdepth 1 -type d -name 'backup-*' 2>/dev/null | sort | tail -n 1
}

ROLLBACK_DIR="$(latest_backup || true)"
backup_path /etc/ssh/sshd_config || true
[[ -d /etc/ssh/sshd_config.d ]] && backup_path /etc/ssh/sshd_config.d || true
backup_path /etc/ufw || true

rm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-phase1.conf

if [[ "${RESTORE_FULL_SSH_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" ]]; then
  [[ -f "$ROLLBACK_DIR/etc/ssh/sshd_config" ]] && cp -a "$ROLLBACK_DIR/etc/ssh/sshd_config" /etc/ssh/sshd_config
  if [[ -d "$ROLLBACK_DIR/etc/ssh/sshd_config.d" ]]; then
    rm -rf /etc/ssh/sshd_config.d
    cp -a "$ROLLBACK_DIR/etc/ssh/sshd_config.d" /etc/ssh/sshd_config.d
  fi
fi

test_sshd_config
reload_ssh

if [[ "${RESTORE_UFW_FROM_BACKUP:-no}" == "yes" && -n "$ROLLBACK_DIR" && -d "$ROLLBACK_DIR/etc/ufw" ]]; then
  rm -rf /etc/ufw
  cp -a "$ROLLBACK_DIR/etc/ufw" /etc/ufw
fi

if [[ "${ROLLBACK_DISABLE_UFW:-no}" == "yes" ]]; then
  ufw disable 2>&1 | tee -a "$LOG_FILE" || true
fi
```

- [ ] **Step 3: Add recovery documentation**

Create `docs/recovery.md` with:

```markdown
# Recovery

Rollback requires an explicit confirmation:

```bash
sudo CONFIRM_ROLLBACK=yes bash bootstrap.sh --phase rollback
```

Optional restore modes:

```bash
sudo CONFIRM_ROLLBACK=yes RESTORE_FULL_SSH_BACKUP=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes RESTORE_UFW_FROM_BACKUP=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes ROLLBACK_DISABLE_UFW=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes ROLLBACK_BACKUP_DIR=/root/server-hardening-bootstrap-backups/backup-YYYYmmdd-HHMMSS-phase bash bootstrap.sh --phase rollback
```

If SSH is unreachable, use the VPS provider console, verify `/etc/ssh/sshd_config`,
remove the project drop-ins from `/etc/ssh/sshd_config.d/`, run `sshd -t`, and restart
the SSH service with `systemctl restart ssh || systemctl restart sshd`.
```

- [ ] **Step 4: Run validation**

Run:

```bash
bash -n scripts/10-validate.sh scripts/12-rollback.sh
```

Expected: no syntax output.

- [ ] **Step 5: Commit**

```bash
git add scripts/10-validate.sh scripts/12-rollback.sh docs/recovery.md
git commit -m "feat: add validation and rollback"
```

---

### Task 6: Interactive Installer And User Documentation

**Files:**
- Create: `install.sh`
- Create: `README.md`
- Create: `docs/install-flow.md`
- Create: `tests/test_installer_defaults.py`

**Interfaces:**
- Consumes: all phase names exposed by `bootstrap.sh`.
- Produces: `/opt/server-hardening-bootstrap/config.env` during remote installs.
- Produces installer defaults: fail2ban enabled, UFW enabled, IPv6 UFW enabled, no extra TCP ports.

- [ ] **Step 1: Write installer default test**

Create `tests/test_installer_defaults.py`:

```python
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
```

- [ ] **Step 2: Run test and verify it fails because installer is missing**

Run:

```bash
python -m unittest tests.test_installer_defaults
```

Expected: ERROR for missing `install.sh`.

- [ ] **Step 3: Add installer**

Create `install.sh` by adapting the reference installer with these exact project constants and prompts:

```bash
REPO_URL="${SHB_REPO_URL:-https://github.com/suyi-92/server-hardening-bootstrap.git}"
INSTALL_DIR="${SHB_INSTALL_DIR:-/opt/server-hardening-bootstrap}"
DEFAULT_BRANCH="${SHB_BRANCH:-main}"
RUN_PHASES="${SHB_RUN_PHASES:-true}"
SHB_VERBOSE="${SHB_VERBOSE:-false}"
INSTALL_LOG_FILE="${SHB_INSTALL_LOG_FILE:-/tmp/server-hardening-bootstrap-install.log}"
```

The installer must implement:

```bash
read_bool_value "ENABLE_FAIL2BAN" "true"
read_bool_value "ENABLE_UFW" "true"
read_bool_value "ENABLE_IPV6_UFW" "true"
read_default "EXTRA_OPEN_TCP_PORTS" ""
```

The generated `config.env` must include:

```bash
SERVER_ALIAS=<shell-quoted value>
SERVER_IP=<shell-quoted first non-empty IP>
SERVER_IP_IPV4=<shell-quoted value>
SERVER_IP_IPV6=<shell-quoted value>
SSH_PORT=<shell-quoted value>
ADMIN_PUBKEY=<shell-quoted multi-line public key block>
ADMIN_PUBKEYS=""
ENABLE_UFW=<shell-quoted true/false>
ENABLE_FAIL2BAN=<shell-quoted true/false>
ENABLE_IPV6_UFW=<shell-quoted true/false>
EXTRA_OPEN_TCP_PORTS=<shell-quoted comma list>
SHB_STATE_DIR="/etc/server-hardening-bootstrap"
```

After writing config, `run_install_flow` must execute:

```bash
bash bootstrap.sh --phase preflight
bash bootstrap.sh --phase ssh-phase1
CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final
bash bootstrap.sh --phase fail2ban
bash bootstrap.sh --phase firewall
bash bootstrap.sh --phase validate
```

The `CONFIRM_ROOT_KEY_LOGIN=yes` line must run only after the operator confirms the printed key-login command worked in a separate terminal.

- [ ] **Step 4: Add README**

Create `README.md`:

```markdown
# Server Hardening Bootstrap

`server-hardening-bootstrap` is a staged Debian/Ubuntu VPS hardening project. It prepares
root SSH public key login, disables SSH password login only after confirmation, can move
SSH to a custom port, installs fail2ban, enables UFW, validates the result, and provides
rollback.

Supported systems: Ubuntu 22.04, Ubuntu 24.04, Debian 10-13.

## Quick Start

```bash
cp config.example.env config.env
nano config.env

sudo bash bootstrap.sh --phase preflight
sudo bash bootstrap.sh --phase ssh-phase1

# After testing root key login in a new terminal:
sudo CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final

sudo bash bootstrap.sh --phase fail2ban
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

## One-Click Installer

```bash
bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/server-hardening-bootstrap/main/install.sh)
```

## Important Safety Rule

Do not close your current SSH session until `ssh-final` has completed and a new terminal
can log in with:

```bash
ssh -p <SSH_PORT> -o PreferredAuthentications=publickey -o PasswordAuthentication=no root@<SERVER_IP>
```
```

- [ ] **Step 5: Add install flow documentation**

Create `docs/install-flow.md` with the same commands as README plus explanations of each phase, `EXTRA_OPEN_TCP_PORTS`, and cloud-provider firewall reminders.

- [ ] **Step 6: Run tests and syntax checks**

Run:

```bash
python -m unittest tests.test_installer_defaults
bash -n install.sh
```

Expected: PASS and no syntax output.

- [ ] **Step 7: Commit**

```bash
git add install.sh README.md docs/install-flow.md tests/test_installer_defaults.py
git commit -m "feat: add interactive installer and docs"
```

---

### Task 7: Final Verification And Release Hygiene

**Files:**
- Modify: `README.md`
- Modify: `docs/install-flow.md`
- Modify: `docs/recovery.md`

**Interfaces:**
- Consumes: all prior tasks.
- Produces: a verified branch with complete docs and passing local tests.

- [ ] **Step 1: Run the full deterministic test suite**

Run:

```bash
python -m unittest discover -s tests -v
```

Expected: all tests PASS.

- [ ] **Step 2: Run shell syntax checks**

Run:

```bash
bash -n bootstrap.sh install.sh scripts/*.sh
```

Expected: no syntax output.

- [ ] **Step 3: Run dry-run phase smoke tests on a Linux host or WSL when available**

Run from a Linux environment with Bash and Python:

```bash
cp config.example.env config.env
printf 'ADMIN_PUBKEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnlyKeyForDryRun user@example"\n' >> config.env
sudo bash bootstrap.sh --phase preflight --dry-run
sudo bash bootstrap.sh --phase ssh-phase1 --dry-run
sudo CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final --dry-run
sudo bash bootstrap.sh --phase fail2ban --dry-run
sudo bash bootstrap.sh --phase firewall --dry-run
sudo bash bootstrap.sh --phase validate --dry-run
```

Expected: each phase exits 0 in dry-run mode. If WSL lacks systemd or root privileges, record that only unit tests and `bash -n` were run.

- [ ] **Step 4: Check no secrets or local config are tracked**

Run:

```bash
git status --short
git ls-files | grep -E '(^|/)config\.env$|authorized_keys|private|secret|token'
```

Expected: no tracked `config.env` or sensitive files.

- [ ] **Step 5: Commit final documentation polish if any files changed**

If docs changed during verification:

```bash
git add README.md docs/install-flow.md docs/recovery.md
git commit -m "docs: polish hardening bootstrap usage"
```

If no files changed, do not create an empty commit.

---

## Self-Review

Spec coverage:

- Project shape: covered by File Structure and Tasks 1-6.
- Configuration: covered by Task 2 `config.example.env` and Task 6 generated `config.env`.
- Staged flow: covered by Task 2 router and Tasks 3-5 phase scripts.
- SSH phase1/final: covered by Task 3, including key confirmation, port normalization, and UFW pre-allow.
- fail2ban: covered by Task 4 and rendering tests in Task 1.
- Firewall: covered by Task 4, including stale project rule cleanup and `ENABLE_IPV6_UFW`.
- Validation: covered by Task 5.
- Rollback: covered by Task 5 and `docs/recovery.md`.
- Interactive installer: covered by Task 6.
- Tests: covered by Tasks 1, 2, 6, and 7.
- Out-of-scope items are not included in any task.

Completion scan: no unfinished markers, no unfinished sections, no undefined task dependencies.

Type and name consistency:

- Python helpers use the same names in tests, Bash invocations, and task interfaces.
- Project prefix is consistently `SHB_` for environment variables and `server-hardening-bootstrap` for filesystem/comment names.
- Phase names match `bootstrap.sh` and installer flow.
