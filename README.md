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

Keep the original session open until this command succeeds in a separate terminal.
