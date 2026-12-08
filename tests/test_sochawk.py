#!/usr/bin/env python3
"""Tests for SocHawk (Python standard library unittest only).

Run:  bash tests/run_tests.sh
  or: python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import sochawk


def lines(text):
    """Split a log snippet into lines, like reading a file."""
    return text.strip("\n").splitlines()


def analyse_text(text):
    """Parse a log snippet and run every detection."""
    events, stats = sochawk.parse_log(lines(text))
    return sochawk.analyse(events, stats)


def finding_ids(result):
    """Finding IDs in the result, in severity order."""
    return [f["id"] for f in result["findings"]]


def counts(result):
    """(High, Medium, Low) finding counts."""
    summary = result["summary"]
    return (summary["findings_high"], summary["findings_medium"],
            summary["findings_low"])


def run_main(argv):
    """Run main() with stdout swallowed; return its exit code."""
    sochawk.reset_config()
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = sochawk.main(argv)
    return code, buffer.getvalue()


def run_main_json(argv):
    """Run main() with --json and parse its stdout."""
    code, text = run_main(argv)
    return code, json.loads(text)


class TestBruteForce(unittest.TestCase):
    def test_five_fails_in_window_is_high(self):
        text = """
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
2026-12-08T03:06:22 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
2026-12-08T03:08:44 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52345 ssh2
"""
        result = analyse_text(text)
        self.assertIn("BRUTE-FORCE-203.0.113.45", finding_ids(result))
        finding = next(f for f in result["findings"]
                       if f["id"] == "BRUTE-FORCE-203.0.113.45")
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["mitre"], ["T1110.001"])

    def test_four_fails_is_not_brute_force(self):
        text = """
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
2026-12-08T03:06:22 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
"""
        result = analyse_text(text)
        self.assertNotIn("BRUTE-FORCE-203.0.113.45", finding_ids(result))

    def test_slow_fails_are_not_brute_force(self):
        # 5 failures spread over 2 hours: no 10-minute window has 5.
        text = """
2026-12-08T09:00:00 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T09:30:00 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T10:00:00 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
2026-12-08T10:30:00 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
2026-12-08T11:00:00 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52345 ssh2
"""
        result = analyse_text(text)
        self.assertNotIn("BRUTE-FORCE-203.0.113.45", finding_ids(result))


class TestSuccessAfterFailures(unittest.TestCase):
    def _log(self, fails, accept_at="2026-12-08T03:09:31"):
        parts = []
        for i in range(fails):
            parts.append(
                "2026-12-08T03:0%d:11 kali sshd[3001]: Failed password for "
                "root from 203.0.113.45 port 5234%d ssh2" % (i + 1, i))
        parts.append(
            "%s kali sshd[3001]: Accepted password for root from "
            "203.0.113.45 port 52349 ssh2" % accept_at)
        return "\n".join(parts)

    def test_five_fails_then_success_is_high(self):
        result = analyse_text(self._log(5))
        finding = next(f for f in result["findings"]
                       if f["id"].startswith("SUCCESS-AFTER-FAILURES"))
        self.assertEqual(finding["severity"], "High")

    def test_three_fails_then_success_is_medium(self):
        result = analyse_text(self._log(3))
        finding = next(f for f in result["findings"]
                       if f["id"].startswith("SUCCESS-AFTER-FAILURES"))
        self.assertEqual(finding["severity"], "Medium")

    def test_two_fails_then_success_is_normal(self):
        result = analyse_text(self._log(2))
        self.assertEqual(
            [f for f in result["findings"]
             if f["id"].startswith("SUCCESS-AFTER-FAILURES")], [])


class TestOddHourAndUnknownUsers(unittest.TestCase):
    def test_odd_hour_login_is_medium(self):
        text = """
2026-12-08T02:47:19 kali sshd[1900]: Accepted password for zohaib from 192.168.56.1 port 51022 ssh2
"""
        result = analyse_text(text)
        self.assertIn("ODD-HOUR-LOGIN-zohaib-192.168.56.1",
                      finding_ids(result))

    def test_daytime_login_is_not_odd_hour(self):
        text = """
2026-12-08T09:02:11 kali sshd[2101]: Accepted password for zohaib from 192.168.56.1 port 52144 ssh2
"""
        result = analyse_text(text)
        self.assertEqual(result["findings"], [])

    def test_unknown_user_probing(self):
        text = """
2026-12-08T01:12:03 kali sshd[3100]: Invalid user admin from 198.51.100.23 port 41101
2026-12-08T01:12:03 kali sshd[3100]: Failed password for invalid user admin from 198.51.100.23 port 41101 ssh2
2026-12-08T01:13:44 kali sshd[3100]: Invalid user test from 198.51.100.23 port 41102
2026-12-08T01:13:44 kali sshd[3100]: Failed password for invalid user test from 198.51.100.23 port 41102 ssh2
2026-12-08T01:15:27 kali sshd[3100]: Invalid user oracle from 198.51.100.23 port 41103
2026-12-08T01:15:27 kali sshd[3100]: Failed password for invalid user oracle from 198.51.100.23 port 41103 ssh2
2026-12-08T01:16:58 kali sshd[3100]: Invalid user postgres from 198.51.100.23 port 41104
2026-12-08T01:16:58 kali sshd[3100]: Failed password for invalid user postgres from 198.51.100.23 port 41104 ssh2
2026-12-08T01:18:31 kali sshd[3100]: Invalid user guest from 198.51.100.23 port 41105
2026-12-08T01:18:31 kali sshd[3100]: Failed password for invalid user guest from 198.51.100.23 port 41105 ssh2
2026-12-08T01:20:12 kali sshd[3100]: Invalid user ubuntu from 198.51.100.23 port 41106
2026-12-08T01:20:12 kali sshd[3100]: Failed password for invalid user ubuntu from 198.51.100.23 port 41106 ssh2
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "UNKNOWN-USER-PROBING")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["evidence"]["attempts"], 6)


class TestSudoAndAccounts(unittest.TestCase):
    def test_three_sudo_failures_is_high(self):
        text = """
2026-12-08T12:32:47 kali sudo: zohaib : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/zohaib ; USER=root ; COMMAND=/bin/bash
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "SUDO-FAILURES-zohaib")
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["mitre"], ["T1548.003"])

    def test_one_sudo_failure_is_medium(self):
        text = """
2026-12-08T12:31:10 kali sudo: zohaib : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/zohaib ; USER=root ; COMMAND=/bin/cat /etc/shadow
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "SUDO-FAILURES-zohaib")
        self.assertEqual(finding["severity"], "Medium")

    def test_successful_sudo_is_not_a_finding(self):
        text = """
2026-12-08T09:20:00 kali sudo: zohaib : TTY=pts/0 ; PWD=/home/zohaib ; USER=root ; COMMAND=/bin/systemctl status sshd
"""
        result = analyse_text(text)
        self.assertEqual(result["findings"], [])

    def test_new_user_account(self):
        text = """
2026-12-08T12:40:00 kali useradd[3100]: new user: name=eviluser, UID=1001, GID=1001, home=/home/eviluser, shell=/bin/bash
"""
        result = analyse_text(text)
        self.assertIn("NEW-USER-eviluser", finding_ids(result))

    def test_password_change_medium(self):
        text = """
2026-12-08T12:45:11 kali passwd[3200]: password for 'root' changed by 'root'
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"].startswith("PASSWD-CHANGE"))
        self.assertEqual(finding["severity"], "Medium")


class TestServicesAndKeys(unittest.TestCase):
    def test_service_stop_is_high(self):
        text = """
2026-12-08T13:00:00 kali systemd[1]: Stopped OpenBSD Secure Shell server.
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"].startswith("SERVICE-STOP-sshd"))
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["mitre"], ["T1562.001"])

    def test_service_stop_then_start(self):
        text = """
2026-12-08T13:00:00 kali systemd[1]: Stopped OpenBSD Secure Shell server.
2026-12-08T13:05:00 kali systemd[1]: Started OpenBSD Secure Shell server.
"""
        result = analyse_text(text)
        self.assertTrue(any(f["id"].startswith("SERVICE-RESTART-sshd")
                            for f in result["findings"]))

    def test_everyday_service_is_ignored(self):
        text = """
2026-12-08T03:00:00 kali systemd[1]: Started Daily apt download activities.
"""
        result = analyse_text(text)
        self.assertEqual(result["findings"], [])

    def test_first_publickey_login(self):
        text = """
2026-12-08T09:02:11 kali sshd[2101]: Accepted password for zohaib from 192.168.56.1 port 52144 ssh2
2026-12-08T12:50:22 kali sshd[3300]: Accepted publickey for zohaib from 192.168.56.1 port 52350 ssh2
"""
        result = analyse_text(text)
        self.assertTrue(any(f["id"].startswith("FIRST-PUBLICKEY-zohaib")
                            for f in result["findings"]))

    def test_key_only_user_is_not_flagged(self):
        text = """
2026-12-08T12:50:22 kali sshd[3300]: Accepted publickey for zohaib from 192.168.56.1 port 52350 ssh2
"""
        result = analyse_text(text)
        self.assertEqual(result["findings"], [])


class TestPasswordSpraying(unittest.TestCase):
    def test_one_user_from_three_ips(self):
        text = """
2026-12-08T09:05:11 kali sshd[4001]: Failed password for admin from 203.0.113.77 port 41101 ssh2
2026-12-08T09:06:40 kali sshd[4001]: Failed password for admin from 203.0.113.77 port 41102 ssh2
2026-12-08T09:12:03 kali sshd[4002]: Failed password for admin from 198.51.100.50 port 41103 ssh2
2026-12-08T09:14:22 kali sshd[4002]: Failed password for admin from 198.51.100.50 port 41104 ssh2
2026-12-08T09:21:47 kali sshd[4003]: Failed password for admin from 192.0.2.88 port 41105 ssh2
2026-12-08T09:23:15 kali sshd[4003]: Failed password for admin from 192.0.2.88 port 41106 ssh2
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "SPRAY-USER-admin")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["mitre"], ["T1110.003"])
        self.assertEqual(len(finding["evidence"]["source_ips"]), 3)

    def test_one_user_from_two_ips_is_not_spray(self):
        text = """
2026-12-08T09:05:11 kali sshd[4001]: Failed password for admin from 203.0.113.77 port 41101 ssh2
2026-12-08T09:06:40 kali sshd[4001]: Failed password for admin from 203.0.113.77 port 41102 ssh2
2026-12-08T09:12:03 kali sshd[4002]: Failed password for admin from 198.51.100.50 port 41103 ssh2
2026-12-08T09:14:22 kali sshd[4002]: Failed password for admin from 198.51.100.50 port 41104 ssh2
"""
        result = analyse_text(text)
        self.assertEqual(
            [f for f in result["findings"]
             if f["id"].startswith("SPRAY-")], [])

    def test_one_ip_slowly_trying_many_users(self):
        parts = []
        users = ["root", "admin", "user", "test", "guest", "oracle",
                 "postgres", "backup"]
        for i, user in enumerate(users):
            parts.append(
                "2026-12-08T%02d:%02d:00 kali sshd[4102]: Failed password "
                "for %s from 203.0.113.60 port 4120%d ssh2"
                % (10 + i // 6, (i % 6) * 10, user, i))
        result = analyse_text("\n".join(parts))
        finding = next(f for f in result["findings"]
                       if f["id"] == "SPRAY-IP-203.0.113.60")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(len(finding["evidence"]["usernames"]), 8)

    def test_fast_burst_is_brute_force_not_spray(self):
        # One IP, 8 users, all inside 5 minutes: brute force, not spray.
        parts = []
        users = ["root", "admin", "user", "test", "guest", "oracle",
                 "postgres", "backup"]
        for i, user in enumerate(users):
            parts.append(
                "2026-12-08T10:0%d:11 kali sshd[4102]: Failed password "
                "for %s from 203.0.113.60 port 4120%d ssh2"
                % (i, user, i))
        result = analyse_text("\n".join(parts))
        self.assertIn("BRUTE-FORCE-203.0.113.60", finding_ids(result))
        self.assertEqual(
            [f for f in result["findings"]
             if f["id"].startswith("SPRAY-IP")], [])


class TestLockoutsAndMultiIp(unittest.TestCase):
    def test_faillock_line(self):
        text = """
2026-12-08T09:50:12 kali sshd[4100]: pam_faillock(sshd:auth): Consecutive login failures for user admin account temporarily locked
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "ACCOUNT-LOCKOUT-admin")
        self.assertEqual(finding["severity"], "Medium")

    def test_account_locked_line(self):
        text = """
2026-12-08T09:51:00 kali sshd[4101]: User admin from 203.0.113.77 not allowed because account is locked
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "ACCOUNT-LOCKOUT-admin")
        self.assertEqual(finding["evidence"]["source_ips"],
                         ["203.0.113.77"])

    def test_multi_ip_login(self):
        text = """
2026-12-08T11:30:05 kali sshd[4200]: Accepted password for deploy from 203.0.113.201 port 50001 ssh2
2026-12-08T11:41:33 kali sshd[4201]: Accepted password for deploy from 198.51.100.202 port 50002 ssh2
2026-12-08T11:52:48 kali sshd[4202]: Accepted password for deploy from 192.0.2.203 port 50003 ssh2
"""
        result = analyse_text(text)
        finding = next(f for f in result["findings"]
                       if f["id"] == "MULTI-IP-LOGIN-deploy")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(len(finding["evidence"]["source_ips"]), 3)

    def test_two_ips_is_not_multi_ip(self):
        text = """
2026-12-08T11:30:05 kali sshd[4200]: Accepted password for deploy from 203.0.113.201 port 50001 ssh2
2026-12-08T11:41:33 kali sshd[4201]: Accepted password for deploy from 198.51.100.202 port 50002 ssh2
"""
        result = analyse_text(text)
        self.assertEqual(
            [f for f in result["findings"]
             if f["id"].startswith("MULTI-IP-LOGIN")], [])

    def test_three_ips_over_two_hours_is_not_multi_ip(self):
        text = """
2026-12-08T09:00:05 kali sshd[4200]: Accepted password for deploy from 203.0.113.201 port 50001 ssh2
2026-12-08T10:30:33 kali sshd[4201]: Accepted password for deploy from 198.51.100.202 port 50002 ssh2
2026-12-08T12:00:48 kali sshd[4202]: Accepted password for deploy from 192.0.2.203 port 50003 ssh2
"""
        result = analyse_text(text)
        self.assertEqual(
            [f for f in result["findings"]
             if f["id"].startswith("MULTI-IP-LOGIN")], [])


class TestRiskScoresAndReports(unittest.TestCase):
    def test_risk_score_has_reasons(self):
        text = """
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
2026-12-08T03:06:22 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
2026-12-08T03:08:44 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52345 ssh2
2026-12-08T03:09:31 kali sshd[3001]: Accepted password for root from 203.0.113.45 port 52349 ssh2
"""
        result = analyse_text(text)
        ip_row = next(r for r in result["risk_scores"]["ips"]
                      if r["ip"] == "203.0.113.45")
        self.assertGreaterEqual(ip_row["score"], 70)
        self.assertTrue(ip_row["reasons"])
        self.assertLessEqual(ip_row["score"], 100)

    def test_every_finding_has_mitre(self):
        code, payload = run_main_json(["--demo", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(payload["tool"], "SocHawk")
        self.assertEqual(payload["version"], "2.0.0")
        for finding in payload["findings"]:
            self.assertTrue(finding["mitre"], finding["id"])

    def test_demo_counts(self):
        code, payload = run_main_json(["--demo", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(payload["summary"]["findings_total"], 16)
        self.assertEqual(payload["summary"]["findings_high"], 8)
        self.assertEqual(payload["summary"]["findings_medium"], 8)
        self.assertEqual(payload["summary"]["findings_low"], 0)

    def test_html_report_contains_findings(self):
        events, stats = sochawk.parse_log(lines("""
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
2026-12-08T03:06:22 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
2026-12-08T03:08:44 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52345 ssh2
"""))
        result = sochawk.analyse(events, stats)
        html_text = sochawk.build_html_report(result, "test log", "file")
        self.assertIn("<title>SocHawk incident report</title>", html_text)
        self.assertIn("Brute-force login attempts from 203.0.113.45",
                      html_text)
        self.assertIn("T1110.001", html_text)
        self.assertIn("203.0.113.45", html_text)
        self.assertNotIn("<script", html_text)

    def test_html_escapes_log_content(self):
        # A crafted username must not break the HTML or inject markup.
        events, stats = sochawk.parse_log(lines("""
2026-12-08T03:02:11 kali sshd[3001]: Failed password for <b>bad</b> from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for <b>bad</b> from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for <b>bad</b> from 203.0.113.45 port 52343 ssh2
2026-12-08T03:06:22 kali sshd[3001]: Failed password for <b>bad</b> from 203.0.113.45 port 52344 ssh2
2026-12-08T03:08:44 kali sshd[3001]: Failed password for <b>bad</b> from 203.0.113.45 port 52345 ssh2
"""))
        result = sochawk.analyse(events, stats)
        html_text = sochawk.build_html_report(result, "test log", "file")
        self.assertNotIn("<b>bad</b>", html_text)
        self.assertIn("&lt;b&gt;bad&lt;/b&gt;", html_text)


class TestExitCodesAndFiles(unittest.TestCase):
    def _write_temp(self, text):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        return handle.name

    def test_clean_log_exit_0(self):
        path = self._write_temp("""
2026-12-08T09:02:11 kali sshd[2101]: Accepted password for zohaib from 192.168.56.1 port 52144 ssh2
""")
        try:
            code, _ = run_main([path])
            self.assertEqual(code, 0)
        finally:
            os.unlink(path)

    def test_missing_file_exit_2(self):
        code, _ = run_main(["/nonexistent/path/auth.log"])
        self.assertEqual(code, 2)

    def test_no_arguments_exits_2(self):
        with self.assertRaises(SystemExit) as caught:
            sochawk.main([])
        self.assertEqual(caught.exception.code, 2)

    def test_demo_exit_1(self):
        code, _ = run_main(["--demo"])
        self.assertEqual(code, 1)

    def test_sample_log(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        code, _ = run_main([os.path.join(root, "examples",
                                         "sample-auth.log")])
        self.assertEqual(code, 1)

    def test_spray_example(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        code, payload = run_main_json(
            [os.path.join(root, "examples", "spray-attack.log"), "--json"])
        self.assertEqual(code, 1)
        ids = [f["id"] for f in payload["findings"]]
        self.assertIn("SPRAY-USER-admin", ids)
        self.assertIn("SPRAY-IP-203.0.113.60", ids)
        self.assertIn("ACCOUNT-LOCKOUT-admin", ids)
        self.assertIn("MULTI-IP-LOGIN-deploy", ids)

    def test_clean_example(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        code, _ = run_main([os.path.join(root, "examples",
                                         "clean-day.log")])
        self.assertEqual(code, 0)

    def test_output_file_written(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.txt")
            code, _ = run_main([
                os.path.join(root, "examples", "sample-auth.log"),
                "--output", out, "--no-color"])
            self.assertEqual(code, 1)
            with open(out, encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("SocHawk", text)
            self.assertIn("Brute-force login attempts", text)

    def test_html_file_written(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            code, _ = run_main([
                os.path.join(root, "examples", "sample-auth.log"),
                "--html", out, "--no-color"])
            self.assertEqual(code, 1)
            with open(out, encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("<title>SocHawk incident report</title>", text)
            self.assertIn("Brute-force login attempts", text)


class TestConfig(unittest.TestCase):
    def _write_config(self, text):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".conf", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        return handle.name

    def test_config_lowers_brute_force_threshold(self):
        path = self._write_config(
            "[thresholds]\nbrute_force_min_fails = 3\n")
        text = """
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
"""
        try:
            sochawk.load_config(path)
            result = analyse_text(text)
            self.assertIn("BRUTE-FORCE-203.0.113.45", finding_ids(result))
        finally:
            sochawk.reset_config()
            os.unlink(path)

    def test_defaults_without_config(self):
        text = """
2026-12-08T03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
2026-12-08T03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
2026-12-08T03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52343 ssh2
"""
        result = analyse_text(text)
        self.assertNotIn("BRUTE-FORCE-203.0.113.45", finding_ids(result))

    def test_config_unknown_key_rejected(self):
        path = self._write_config("[thresholds]\nnot_a_key = 3\n")
        try:
            with self.assertRaises(ValueError):
                sochawk.load_config(path)
        finally:
            os.unlink(path)

    def test_config_bad_value_rejected(self):
        path = self._write_config(
            "[thresholds]\nbrute_force_min_fails = fast\n")
        try:
            with self.assertRaises(ValueError):
                sochawk.load_config(path)
        finally:
            os.unlink(path)

    def test_config_bad_odd_hours_rejected(self):
        path = self._write_config(
            "[thresholds]\nodd_hour_start = 5\nodd_hour_end = 5\n")
        try:
            with self.assertRaises(ValueError):
                sochawk.load_config(path)
        finally:
            os.unlink(path)

    def test_config_missing_file(self):
        with self.assertRaises(OSError):
            sochawk.load_config("/nonexistent/sochawk.conf")

    def test_config_via_cli(self):
        path = self._write_config(
            "[thresholds]\nbrute_force_min_fails = 3\n")
        root = os.path.join(os.path.dirname(__file__), "..")
        log = os.path.join(root, "examples", "sample-auth.log")
        try:
            code, _ = run_main([log, "--config", path, "--no-color"])
            self.assertEqual(code, 1)
        finally:
            sochawk.reset_config()
            os.unlink(path)


class TestRename(unittest.TestCase):
    def test_no_logvigil_references_remain(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for dirpath, _dirnames, filenames in os.walk(root):
            if "__pycache__" in dirpath:
                continue
            for name in filenames:
                # This test file itself names the old name in its
                # check, and CHANGELOG.md records the rename history,
                # so both are excluded from the check.
                if name in ("test_sochawk.py", "CHANGELOG.md"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8",
                          errors="replace") as handle:
                    content = handle.read()
                self.assertNotIn("logvigil", content.lower(), path)
                self.assertNotIn("LogVigil", content, path)


if __name__ == "__main__":
    unittest.main()
