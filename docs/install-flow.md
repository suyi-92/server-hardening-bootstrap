# Install Flow

`server-hardening-bootstrap` is designed to harden a server in small, auditable phases.
The installer writes `/opt/server-hardening-bootstrap/config.env` on remote installs and
then runs the same phase commands you can execute manually.

## Manual Phase Flow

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

## Phase Guide

`preflight`

Checks the operating system, validates config values, verifies SSH prerequisites, and
stops early if the machine does not look safe to modify.

`ssh-phase1`

Installs the root public key material and writes the phase-1 SSH changes that allow key
authentication without disabling password login yet. This is the safe staging point.

`ssh-final`

Runs only after you confirm key login works from a separate terminal. This phase disables
SSH password login, keeps root on public-key auth, applies the final SSH hardening, and
requires `CONFIRM_ROOT_KEY_LOGIN=yes`.

`fail2ban`

Installs and configures fail2ban for the configured SSH port when `ENABLE_FAIL2BAN=true`.

`firewall`

Installs and configures UFW when `ENABLE_UFW=true`, pre-allows the SSH port, applies
project-managed rules, and enables UFW. If `ENABLE_IPV6_UFW=true`, the installer keeps
IPv6 filtering enabled in UFW as part of the managed flow.

`validate`

Checks the final SSH configuration, verifies expected auth settings, and reports the login
commands you should test from your workstation.

## Installer Defaults

The interactive installer defaults to:

- `ENABLE_FAIL2BAN=true`
- `ENABLE_UFW=true`
- `ENABLE_IPV6_UFW=true`
- `EXTRA_OPEN_TCP_PORTS=""`

That means the default path enables SSH protection and firewalling without opening any
extra TCP services besides SSH.

## Extra Open TCP Ports

`EXTRA_OPEN_TCP_PORTS` is a comma-separated list of extra TCP ports to keep open through
UFW in addition to `SSH_PORT`. Leave it empty unless you already know which public services
must remain reachable, for example:

```bash
EXTRA_OPEN_TCP_PORTS="80,443"
```

Do not include the SSH port in this list. The bootstrap validation treats duplicates and
SSH-port reuse as errors.

## Cloud Firewall Reminder

If your VPS provider also has a security group, ACL, or cloud firewall, you must allow the
same SSH port there before running `ssh-final`. If you plan to expose extra services, add
the matching ports both in `EXTRA_OPEN_TCP_PORTS` and in the provider firewall rules.

## SSH Safety Rule

Keep the original SSH session open until all of the following are true:

1. `ssh-phase1` completed successfully.
2. A separate terminal can log in with your root public key.
3. `ssh-final` completed successfully.
4. The new terminal still works with password authentication disabled.

The installer pauses before `ssh-final` and prints the exact login command so the operator
must make that verification before the final hardening step proceeds.
