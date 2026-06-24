# Recovery

Rollback requires an explicit confirmation:

```bash
sudo CONFIRM_ROLLBACK=yes bash bootstrap.sh --phase rollback
```

Preview mode is non-destructive:

```bash
sudo CONFIRM_ROLLBACK=yes bash bootstrap.sh --phase rollback --dry-run
```

Optional restore modes:

```bash
sudo CONFIRM_ROLLBACK=yes RESTORE_FULL_SSH_BACKUP=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes RESTORE_UFW_FROM_BACKUP=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes ROLLBACK_DISABLE_UFW=yes bash bootstrap.sh --phase rollback
sudo CONFIRM_ROLLBACK=yes ROLLBACK_BACKUP_DIR=/root/server-hardening-bootstrap-backups/backup-YYYYmmdd-HHMMSS-phase bash bootstrap.sh --phase rollback
```

Notes:

- The default rollback restores project-managed `Port ...` lines in `/etc/ssh/sshd_config`, syntax-checks the prepared SSH state, and pre-allows the effective rollback SSH port or ports in active UFW before reloading SSH.
- `RESTORE_UFW_FROM_BACKUP=yes` restores both `/etc/ufw` and `/etc/default/ufw`, then runs `ufw reload` when the `ufw` command is available.

If SSH is unreachable, use the VPS provider console, verify `/etc/ssh/sshd_config`,
remove the project drop-ins from `/etc/ssh/sshd_config.d/`, run `sshd -t`, and restart
the SSH service with `systemctl restart ssh || systemctl restart sshd`.
