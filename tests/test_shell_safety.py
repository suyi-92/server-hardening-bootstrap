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

    def test_fail2ban_directory_creation_uses_dry_run_helper(self) -> None:
        script_body = (ROOT / "scripts" / "05-install-fail2ban.sh").read_text(encoding="utf-8")

        self.assertIn("run mkdir -p /etc/fail2ban/jail.d", script_body)
        self.assertNotIn("\nmkdir -p /etc/fail2ban/jail.d\n", script_body)

    def test_firewall_scripts_share_ssh_comment_and_avoid_generic_ssh_rule(self) -> None:
        install_script = (ROOT / "scripts" / "06-install-ufw.sh").read_text(encoding="utf-8")
        firewall_script = (ROOT / "scripts" / "09-apply-firewall.sh").read_text(encoding="utf-8")

        self.assertIn('comment "server-hardening-bootstrap SSH ${SSH_PORT}"', install_script)
        self.assertIn('SSH_RULE_COMMENT="server-hardening-bootstrap SSH ${SSH_PORT}"', firewall_script)
        self.assertIn('if [[ "$port" == "$SSH_PORT" ]]; then', firewall_script)
        self.assertIn('expected_comment != actual_comment', firewall_script)
        self.assertNotIn('comment "server-hardening-bootstrap TCP ${SSH_PORT}"', firewall_script)

    def test_ufw_install_uses_helper_to_replace_or_append_ipv6_default(self) -> None:
        script_body = (ROOT / "scripts" / "06-install-ufw.sh").read_text(encoding="utf-8")

        self.assertIn('log "DRY-RUN: python3 $SCRIPT_DIR/shb_logic.py enable-ufw-ipv6-default --path /etc/default/ufw"', script_body)
        self.assertIn('python3 "$SCRIPT_DIR/shb_logic.py" enable-ufw-ipv6-default --path /etc/default/ufw', script_body)
        self.assertNotIn("sed -i -E 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw", script_body)

    def test_validate_uses_token_aware_allowusers_check(self) -> None:
        script_body = (ROOT / "scripts" / "10-validate.sh").read_text(encoding="utf-8")

        self.assertIn('allowusers_line="$(grep -i \'^allowusers \' <<<"$effective" || true)"', script_body)
        self.assertIn('[[ " $allowusers_line " =~ [[:space:]]root[[:space:]] ]]', script_body)
        self.assertNotIn("grep -qi '^allowusers .*root' <<<\"$effective\"", script_body)

    def test_rollback_restores_managed_port_before_dropin_removal(self) -> None:
        script_body = (ROOT / "scripts" / "12-rollback.sh").read_text(encoding="utf-8")

        restore_index = script_body.index(
            'python3 "$SCRIPT_DIR/shb_logic.py" restore-sshd-main-config --path /etc/ssh/sshd_config'
        )
        remove_index = script_body.index(
            'remove_file_safe /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf'
        )

        self.assertLess(restore_index, remove_index)

    def test_rollback_preallows_effective_ssh_ports_before_reload(self) -> None:
        script_body = (ROOT / "scripts" / "12-rollback.sh").read_text(encoding="utf-8")

        syntax_index = script_body.index("test_sshd_config")
        allow_index = script_body.rindex("\nallow_effective_rollback_ssh_ports_safe\n")
        reload_index = script_body.rindex("\nreload_ssh\n")

        self.assertIn("allow_effective_rollback_ssh_ports_safe()", script_body)
        self.assertIn("ufw status 2>/dev/null | grep -qi '^Status: active'", script_body)
        self.assertIn('run ufw allow "${port}/tcp" comment "server-hardening-bootstrap rollback SSH ${port}"', script_body)
        self.assertLess(syntax_index, allow_index)
        self.assertLess(allow_index, reload_index)

    def test_rollback_uses_dry_run_safe_helpers_for_destructive_operations(self) -> None:
        script_body = (ROOT / "scripts" / "12-rollback.sh").read_text(encoding="utf-8")

        for helper in [
            "remove_file_safe()",
            "copy_safe()",
            "remove_dir_safe()",
            "disable_ufw_safe()",
            "reload_ufw_safe()",
        ]:
            with self.subTest(helper=helper):
                self.assertIn(helper, script_body)

        self.assertNotIn("\nrm -f /etc/ssh/sshd_config.d/00-server-hardening-bootstrap-hardening.conf\n", script_body)
        self.assertNotIn("\nrm -rf /etc/ufw\n", script_body)
        self.assertNotIn('ufw disable 2>&1 | tee -a "$LOG_FILE" || true', script_body)

    def test_rollback_restores_default_ufw_and_reloads_after_restore(self) -> None:
        script_body = (ROOT / "scripts" / "12-rollback.sh").read_text(encoding="utf-8")
        recovery_doc = (ROOT / "docs" / "recovery.md").read_text(encoding="utf-8")

        self.assertIn("backup_path /etc/default/ufw || true", script_body)
        self.assertIn('[[ -f "$ROLLBACK_DIR/etc/default/ufw" ]] && copy_safe "$ROLLBACK_DIR/etc/default/ufw" /etc/default/ufw', script_body)
        self.assertIn("reload_ufw_safe", script_body)
        self.assertIn("/etc/default/ufw", recovery_doc)
        self.assertIn("ufw reload", recovery_doc)


if __name__ == "__main__":
    unittest.main()
