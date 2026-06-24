# Server Hardening Bootstrap Design

Date: 2026-06-24

## Purpose

`server-hardening-bootstrap` is a standalone VPS security bootstrap project modeled after
`reality-landing-bootstrap` and `reality-relay-bootstrap`, but without Xray, sing-box,
Reality, subscription, or proxy responsibilities.

The project initializes a fresh Debian or Ubuntu server with a staged, recoverable
hardening flow:

- install and validate OpenSSH prerequisites;
- install root SSH public keys;
- disable SSH password login only after key login is confirmed;
- optionally change the SSH port;
- install and configure fail2ban for sshd;
- install and configure UFW with a minimal allowlist;
- validate the resulting SSH, fail2ban, and UFW state;
- provide rollback for project-managed SSH and firewall changes.

The first version is root-only, matching the reference projects' current operational
model. Non-root admin users are intentionally out of scope.

## Project Shape

The project is an independent Git repository at `server-hardening-bootstrap/`.

Expected files:

```text
server-hardening-bootstrap/
  README.md
  install.sh
  bootstrap.sh
  config.example.env
  scripts/
    00-lib.sh
    01-preflight.sh
    02-setup-root-ssh.sh
    03-ssh-hardening-phase1.sh
    04-ssh-hardening-final.sh
    05-install-fail2ban.sh
    06-install-ufw.sh
    09-apply-firewall.sh
    10-validate.sh
    12-rollback.sh
  docs/
    install-flow.md
    recovery.md
    superpowers/specs/2026-06-24-server-hardening-bootstrap-design.md
  tests/
    test_config_validation.py
    test_rendering.py
```

The numbering deliberately mirrors the reference projects so future operators can reuse
the same mental model.

## Configuration

`config.example.env` exposes only base hardening settings:

```bash
SERVER_ALIAS="my-vps"
SERVER_IP=""
SERVER_IP_IPV4=""
SERVER_IP_IPV6=""
SSH_PORT="22"
ADMIN_PUBKEY=""
ADMIN_PUBKEYS=""
ENABLE_UFW="true"
ENABLE_FAIL2BAN="true"
EXTRA_OPEN_TCP_PORTS=""
ENABLE_IPV6_UFW="true"
SHB_STATE_DIR="/etc/server-hardening-bootstrap"
```

`SERVER_IP` remains as a compatibility convenience. When set, it is normalized into
`SERVER_IP_IPV4` or `SERVER_IP_IPV6` based on whether it contains a colon.

`EXTRA_OPEN_TCP_PORTS` is a comma-separated list such as `80,443,8080`. Empty means no
extra public ports beyond SSH. Each port must be numeric, unique, and in the range
`1..65535`; it must not duplicate `SSH_PORT`.

## Staged Flow

`bootstrap.sh` accepts `--phase`, `--config`, `--dry-run`, `--yes`, and `--verbose`.

Phases:

```text
preflight       Check OS, config, sshd include support, root key availability, ports.
ssh-phase1      Install root authorized_keys and enable public key auth only.
ssh-final       Require CONFIRM_ROOT_KEY_LOGIN=yes, then apply final SSH hardening.
fail2ban        Install fail2ban and write sshd jail using SSH_PORT.
firewall        Install UFW, allow SSH_PORT and EXTRA_OPEN_TCP_PORTS, enable UFW.
validate        Check sshd syntax/effective settings, fail2ban, and UFW status.
rollback        Remove managed SSH drop-ins; optionally restore backups or disable UFW.
```

The recommended run order is:

```bash
sudo bash bootstrap.sh --phase preflight
sudo bash bootstrap.sh --phase ssh-phase1
sudo CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final
sudo bash bootstrap.sh --phase fail2ban
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

## SSH Hardening

The SSH flow must preserve lockout safety.

Phase 1:

- installs root public keys from `ADMIN_PUBKEY` and `ADMIN_PUBKEYS`, or reuses
  `/root/.ssh/authorized_keys` when config keys are empty;
- ensures `/etc/ssh/sshd_config` includes `/etc/ssh/sshd_config.d/*.conf` before any
  `Match` block;
- writes a phase1 drop-in that enables `PubkeyAuthentication yes`;
- does not disable root login;
- does not disable password login;
- validates with `sshd -t` before reload.

Final phase:

- refuses to run unless `CONFIRM_ROOT_KEY_LOGIN=yes`;
- refuses to run if root has no non-empty `authorized_keys`;
- pre-allows `SSH_PORT/tcp` when UFW is already installed and active, before reloading
  sshd with a changed `Port`;
- writes the final drop-in;
- validates syntax and effective settings before reloading SSH;
- prints exact external test commands for the configured IPv4 and IPv6 addresses.

Final SSH settings:

```text
Port <SSH_PORT>
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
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
```

If the installed OpenSSH does not support `KbdInteractiveAuthentication`, the script
falls back to `ChallengeResponseAuthentication no`.

## fail2ban

When `ENABLE_FAIL2BAN=true`, the project installs fail2ban and writes
`/etc/fail2ban/jail.d/server-hardening-bootstrap-sshd.local`.

The jail uses:

- a project-local `[sshd]` section only, without a `[DEFAULT]` section;
- `backend = systemd`;
- `port = SSH_PORT`;
- `ignoreip = 127.0.0.1/8 ::1`;
- `maxretry = 5`;
- `findtime = 10m`;
- `bantime = 1h`;
- `usedns = no`;
- incremental ban time enabled.

The phase validates with `fail2ban-client -t`, enables the service, restarts it, and
checks that it is active.

## Firewall

When `ENABLE_UFW=true`, the firewall phase installs UFW and applies a minimal allowlist:

- `SSH_PORT/tcp`;
- each port in `EXTRA_OPEN_TCP_PORTS`.

When `ENABLE_IPV6_UFW=true`, the phase ensures `/etc/default/ufw` contains `IPV6=yes`
before enabling UFW, replacing an existing `IPV6=` line or appending one when missing.
When false, it leaves the distro's current IPv6 UFW setting unchanged and warns the
operator to verify IPv6 exposure manually.

Rules written by this project use a `server-hardening-bootstrap` comment so stale
project-managed rules can be identified and removed when ports change. Handwritten
rules without that comment are not modified.

The phase enables UFW with `ufw --force enable` after SSH has already been allowed. It
prints a reminder that cloud-provider firewalls or security groups must allow the same
ports.

## Validation

`validate` checks:

- `sshd -t`;
- effective `sshd -T` values for root;
- password login is disabled;
- root public key login is enabled;
- fail2ban config and service state when enabled;
- UFW verbose status when enabled.

Validation is local. The scripts print external `ssh` commands because only the operator
can confirm connectivity from their own workstation.

## Rollback

Rollback requires `CONFIRM_ROLLBACK=yes`.

Default rollback:

- removes project-managed SSH drop-ins;
- when UFW is already active, pre-allows the effective post-rollback SSH port or ports
  with a `server-hardening-bootstrap` rollback comment before reloading SSH;
- validates and reloads SSH;
- leaves UFW installed and enabled.

Optional environment variables:

```bash
RESTORE_FULL_SSH_BACKUP=yes
RESTORE_UFW_FROM_BACKUP=yes
ROLLBACK_DISABLE_UFW=yes
ROLLBACK_BACKUP_DIR=/root/server-hardening-bootstrap-backups/backup-...
```

All scripts back up changed SSH, fail2ban, and UFW paths under
`/root/server-hardening-bootstrap-backups/`.

## Interactive Installer

`install.sh` installs or updates the project at `/opt/server-hardening-bootstrap`, then
interactively writes `config.env`.

It asks for:

- server alias;
- IPv4 and IPv6;
- SSH port;
- one or more root public keys;
- whether to enable fail2ban;
- whether to enable UFW;
- optional extra TCP ports.

After writing config, it runs:

1. `preflight`;
2. `ssh-phase1`;
3. pauses for the operator to test root key login in a new terminal;
4. runs `ssh-final` only after explicit confirmation;
5. runs `fail2ban`, `firewall`, and `validate`.

## Tests

Python tests cover deterministic logic that can run on Windows:

- supported OS parsing;
- boolean and port validation;
- extra TCP port parsing and de-duplication;
- SSH drop-in rendering for custom `SSH_PORT`;
- fail2ban jail rendering for custom `SSH_PORT`.

Shell integration tests against live systemd, sshd, fail2ban, and UFW are out of scope
for this first version.

## Out Of Scope

- non-root admin users;
- SFTP-only users;
- changing cloud-provider security groups through APIs;
- installing web servers or proxy software;
- managing IPv6 kernel settings beyond UFW's existing capabilities;
- unattended final SSH hardening without an explicit key-login confirmation.
