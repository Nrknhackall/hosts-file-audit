import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hosts_audit import audit, main


class HostsAuditTests(unittest.TestCase):
    def test_ipv4_ipv6_and_inline_comment(self):
        self.assertEqual(audit("127.0.0.1 localhost localhost.localdomain # loopback\n::1 ip6-localhost"), [])

    def test_invalid_ip_and_missing_hostname(self):
        findings = audit("999.1.1.1 bad.example\n192.0.2.1\n")
        self.assertEqual(len(findings), 2)

    def test_duplicate_hostname_case_insensitive(self):
        findings = audit("192.0.2.1 app.example\n198.51.100.2 APP.EXAMPLE\n")
        self.assertTrue(any("duplicate hostname" in item for item in findings))

    def test_invalid_hostname(self):
        self.assertTrue(any("invalid hostname" in item for item in audit("192.0.2.1 bad_name.example\n")))

    def test_only_one_terminal_root_dot_is_allowed(self):
        self.assertEqual(audit("192.0.2.1 app.example.\n"), [])
        self.assertTrue(any("invalid hostname: app.example.." in item for item in audit("192.0.2.1 app.example..\n")))

    def test_blank_comments(self):
        self.assertEqual(audit("# sample\n\n  # another\n"), [])

    def test_utf8_bom_before_first_address(self):
        self.assertEqual(audit("\ufeff127.0.0.1 localhost\n::1 localhost6\n"), [])

    def test_cli_reads_utf8_bom_prefixed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts"
            path.write_text("\ufeff127.0.0.1 localhost\n", encoding="utf-8")
            with patch("sys.stdout") as output:
                self.assertEqual(main([str(path)]), 0)
                self.assertIn("OK:", "".join(call.args[0] for call in output.write.call_args_list))

    def test_cli_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts"
            path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            with patch("sys.stdout") as output:
                self.assertEqual(main([str(path), "--json"]), 0)
                self.assertTrue(json.loads("".join(call.args[0] for call in output.write.call_args_list))["valid"])
            self.assertEqual(main([str(Path(tmp) / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
