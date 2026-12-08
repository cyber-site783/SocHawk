#!/usr/bin/env python3
"""
SocHawk -- SOC Log Analyzer (SSH auth.log triage)
==================================================

SocHawk reads a Linux auth.log / syslog file and answers the first
questions a SOC analyst asks after an incident: who tried to break in,
did anyone get in, and when did it happen? It is a defensive, blue-team
tool for your own servers and lab machines only -- point it at logs you
own or have permission to review.

Version 2 adds:
  * More detection rules: failed sudo attempts, new user accounts
    (useradd), password changes, first SSH-key logins (a new key may
    have been added to ~/.ssh/authorized_keys), cron job changes,
    security-service stops and restarts, and first logins from an IP
    never seen before for that user.
  * A risk score (0-100) for every attacking IP and every targeted
    user, built only from the evidence found in the log, with the
    reasons that built the score shown next to it.
  * Password spraying, account lockouts and multi-IP logins.
  * A self-contained HTML incident report (--html), a config file
    for thresholds (--config) and a test suite (tests/).
  * A MITRE ATT&CK technique ID on every finding.
  * A chronological timeline of the key events behind the findings.
  * A plain-English executive summary ("what happened, what to do
    next") generated only from the actual findings -- never invented.

What it detects (v1 + v2):
  * Brute-force login attempts (5 or more failed logins from one IP
    within 10 minutes).
  * Successful login after many failures from the same IP (a possible
    compromised account).
  * Successful logins at odd hours (00:00-05:00).
  * Login attempts for unknown / nonexistent users.
  * Failed sudo attempts (privilege-escalation attempts).
  * New user accounts, password changes, cron job changes.
  * First SSH-key login for a user who used passwords before.
  * Security services stopped (sshd, fail2ban, ...) and restarted.
  * First login from an IP never seen before for that user.
  * Password spraying: one username tried from 3+ IPs, or one IP
    slowly trying 8+ usernames (below brute-force speed).
  * Account lockouts (pam_faillock / "account is locked").
  * One user logging in from 3+ different IPs within 60 minutes
    (possible stolen credentials).
  * Top attacking IPs and most targeted usernames.

Usage:
    python3 sochawk.py --demo                         # built-in sample log
    python3 sochawk.py /var/log/auth.log              # analyse a real log
    python3 sochawk.py auth.log --json                # JSON output
    python3 sochawk.py auth.log -o report.txt         # save text report
    python3 sochawk.py auth.log --json -o report.json # save JSON report
    python3 sochawk.py auth.log --html report.html    # save HTML report
    python3 sochawk.py auth.log --config sochawk.conf # custom thresholds

The tool is read-only: it never changes the log file and never connects
to anything. It works fully offline.

The "AI-assisted" parts of v2 are honest, rule-based analysis: risk
scores computed from the evidence, and plain-English summaries generated
from the findings themselves. There is no model, no internet and no
guessing -- if the log does not show something, SocHawk does not claim
it.

Author: Muhammad Zohaib (https://github.com/cyber-site783/sochawk)
Version: 2.0.0
License: MIT
"""

import argparse
import configparser
import html
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

VERSION = "2.0.0"
AUTHOR = "Muhammad Zohaib"
GITHUB = "https://github.com/cyber-site783/sochawk"

# Detection thresholds (SOC L1 sensible defaults).
BRUTE_FORCE_MIN_FAILS = 5       # failed logins from one IP ...
BRUTE_FORCE_WINDOW = 10         # ... inside this many minutes
SUCCESS_AFTER_FAILS_HIGH = 5    # success after this many fails = High
SUCCESS_AFTER_FAILS_MED = 3     # success after this many fails = Medium
SUCCESS_FAILS_LOOKBACK = 60     # minutes before the success to count fails
ODD_HOUR_START = 0              # odd-hours window: 00:00-05:00
ODD_HOUR_END = 5
UNKNOWN_USER_MED = 5            # this many invalid-user attempts = Medium
SUDO_FAILURES_HIGH = 3          # 3+ failed sudo attempts by one user = High
TIMELINE_MAX_ENTRIES = 50       # cap on timeline entries in the report
SPRAY_MIN_IPS = 3               # one username failed from this many IPs
SPRAY_MIN_FAILS = 6             # ... with at least this many failures total
SPRAY_MIN_USERS = 8             # one IP slowly trying this many usernames
SPRAY_MIN_FAILS_SLOW = 8        # ... with at least this many failures total
MULTI_IP_MIN = 3                # one user logging in from this many IPs
MULTI_IP_WINDOW = 60            # ... inside this many minutes

# MITRE ATT&CK technique IDs used by the findings. Kept small and
# accurate: one technique per finding type.
MITRE = {
    "brute_force": ["T1110.001"],        # Brute Force: Password Guessing
    "valid_accounts": ["T1078"],         # Valid Accounts
    "sudo": ["T1548.003"],               # Abuse Elevation Control: Sudo
    "create_account": ["T1136"],         # Create Account
    "account_manipulation": ["T1098"],   # Account Manipulation
    "ssh_keys": ["T1098.004"],           # Account Manipulation: SSH Keys
    "cron": ["T1053.003"],               # Scheduled Task: Cron
    "impair_defenses": ["T1562.001"],    # Impair Defenses: Disable Tools
    "password_spraying": ["T1110.003"],  # Brute Force: Password Spraying
}

# ---------------------------------------------------------------------------
# Config file (optional). The tool works with zero setup: every
# threshold above is the built-in default, and --config only overrides
# the values you list. A config file never changes what the tool
# detects, only the numbers that trigger a finding.
# ---------------------------------------------------------------------------

CONFIG_DEFAULTS = {
    "brute_force_min_fails": BRUTE_FORCE_MIN_FAILS,
    "brute_force_window_minutes": BRUTE_FORCE_WINDOW,
    "success_after_fails_high": SUCCESS_AFTER_FAILS_HIGH,
    "success_after_fails_med": SUCCESS_AFTER_FAILS_MED,
    "success_fails_lookback_minutes": SUCCESS_FAILS_LOOKBACK,
    "odd_hour_start": ODD_HOUR_START,
    "odd_hour_end": ODD_HOUR_END,
    "unknown_user_med": UNKNOWN_USER_MED,
    "sudo_failures_high": SUDO_FAILURES_HIGH,
    "spray_min_ips": SPRAY_MIN_IPS,
    "spray_min_fails": SPRAY_MIN_FAILS,
    "spray_min_users": SPRAY_MIN_USERS,
    "spray_min_fails_slow": SPRAY_MIN_FAILS_SLOW,
    "multi_ip_min": MULTI_IP_MIN,
    "multi_ip_window_minutes": MULTI_IP_WINDOW,
}

_CONFIG_GLOBALS = {
    "brute_force_min_fails": "BRUTE_FORCE_MIN_FAILS",
    "brute_force_window_minutes": "BRUTE_FORCE_WINDOW",
    "success_after_fails_high": "SUCCESS_AFTER_FAILS_HIGH",
    "success_after_fails_med": "SUCCESS_AFTER_FAILS_MED",
    "success_fails_lookback_minutes": "SUCCESS_FAILS_LOOKBACK",
    "odd_hour_start": "ODD_HOUR_START",
    "odd_hour_end": "ODD_HOUR_END",
    "unknown_user_med": "UNKNOWN_USER_MED",
    "sudo_failures_high": "SUDO_FAILURES_HIGH",
    "spray_min_ips": "SPRAY_MIN_IPS",
    "spray_min_fails": "SPRAY_MIN_FAILS",
    "spray_min_users": "SPRAY_MIN_USERS",
    "spray_min_fails_slow": "SPRAY_MIN_FAILS_SLOW",
    "multi_ip_min": "MULTI_IP_MIN",
    "multi_ip_window_minutes": "MULTI_IP_WINDOW",
}


def reset_config():
    """Restore every threshold to its built-in default."""
    for key, name in _CONFIG_GLOBALS.items():
        globals()[name] = CONFIG_DEFAULTS[key]


def apply_config(overrides):
    """Apply a dict of threshold overrides (validated integers).

    Raises ValueError with a plain-English message for unknown keys,
    non-integers, negative values or an impossible odd-hours window.
    Nothing is changed when validation fails.
    """
    for key, value in overrides.items():
        if key not in CONFIG_DEFAULTS:
            raise ValueError("unknown config key: %s" % key)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("config key %s must be an integer" % key)
        if value < 0:
            raise ValueError("config key %s must not be negative" % key)
    if ("brute_force_min_fails" in overrides
            and overrides["brute_force_min_fails"] < 2):
        raise ValueError("brute_force_min_fails must be at least 2")
    start = overrides.get("odd_hour_start", ODD_HOUR_START)
    end = overrides.get("odd_hour_end", ODD_HOUR_END)
    if not (0 <= start <= 23 and 0 <= end <= 24):
        raise ValueError("odd hours must be within 0-24")
    if start >= end:
        raise ValueError("odd_hour_start must be before odd_hour_end")
    for key, value in overrides.items():
        globals()[_CONFIG_GLOBALS[key]] = value


def load_config(path):
    """Read an INI config file and apply its [thresholds] overrides.

    Unknown sections or keys and non-integer values raise ValueError
    with a plain-English message. A missing file raises OSError.
    Returns the applied overrides (empty dict when the file sets
    nothing).
    """
    parser = configparser.ConfigParser()
    read = parser.read(path, encoding="utf-8")
    if not read:
        raise OSError("cannot read config file: %s" % path)
    overrides = {}
    for section in parser.sections():
        if section != "thresholds":
            raise ValueError("unknown config section: [%s]" % section)
        for key, raw in parser.items(section):
            if key not in CONFIG_DEFAULTS:
                raise ValueError("unknown config key: %s" % key)
            try:
                overrides[key] = int(raw, 10)
            except ValueError:
                raise ValueError(
                    "config key %s must be an integer, got %r" % (key, raw))
    apply_config(overrides)
    return overrides

# ---------------------------------------------------------------------------
# Colours (terminal look). Disabled when output is not a terminal,
# when --no-color is passed, or when NO_COLOR is set -- so report files and
# piped output stay plain text.
# ---------------------------------------------------------------------------

COLOURS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "cyan": "\033[96m",
    "white": "\033[97m",
    "grey": "\033[90m",
}


def make_paint(use_color):
    """Return a paint(text, colour) function for terminal output."""
    def paint(text, colour):
        if not use_color:
            return text
        code = COLOURS.get(colour, "")
        if not code:
            return text
        return code + text + COLOURS["reset"]
    return paint


SEVERITY_COLOUR = {"High": "red", "Medium": "yellow", "Low": "cyan"}

# ---------------------------------------------------------------------------
# Demo log -- built-in sample auth.log with planted attacks, so the tool can
# be shown and practised on without a real server. Clearly marked as demo
# data wherever it appears. All addresses are documentation/test addresses
# (203.0.113.0/24 and 198.51.100.0/24, RFC 5737) except the lab LAN
# addresses 192.168.56.1 and 192.168.56.20.
# ---------------------------------------------------------------------------

DEMO_LOG = """Dec  8 01:12:03 kali sshd[3100]: Invalid user admin from 198.51.100.23 port 41101
Dec  8 01:12:03 kali sshd[3100]: Failed password for invalid user admin from 198.51.100.23 port 41101 ssh2
Dec  8 01:13:44 kali sshd[3100]: Invalid user test from 198.51.100.23 port 41102
Dec  8 01:13:44 kali sshd[3100]: Failed password for invalid user test from 198.51.100.23 port 41102 ssh2
Dec  8 01:15:27 kali sshd[3100]: Invalid user oracle from 198.51.100.23 port 41103
Dec  8 01:15:27 kali sshd[3100]: Failed password for invalid user oracle from 198.51.100.23 port 41103 ssh2
Dec  8 01:16:58 kali sshd[3100]: Invalid user postgres from 198.51.100.23 port 41104
Dec  8 01:16:58 kali sshd[3100]: Failed password for invalid user postgres from 198.51.100.23 port 41104 ssh2
Dec  8 01:18:31 kali sshd[3100]: Invalid user guest from 198.51.100.23 port 41105
Dec  8 01:18:31 kali sshd[3100]: Failed password for invalid user guest from 198.51.100.23 port 41105 ssh2
Dec  8 01:20:12 kali sshd[3100]: Invalid user ubuntu from 198.51.100.23 port 41106
Dec  8 01:20:12 kali sshd[3100]: Failed password for invalid user ubuntu from 198.51.100.23 port 41106 ssh2
Dec  8 02:47:19 kali sshd[1900]: Accepted password for zohaib from 192.168.56.1 port 51022 ssh2
Dec  8 03:00:00 kali systemd[1]: Started Daily apt download activities.
Dec  8 03:02:11 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  8 03:03:05 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52342 ssh2
Dec  8 03:03:58 kali sshd[3001]: Failed password for admin from 203.0.113.45 port 52343 ssh2
Dec  8 03:04:47 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52344 ssh2
Dec  8 03:05:36 kali sshd[3001]: Failed password for test from 203.0.113.45 port 52345 ssh2
Dec  8 03:06:22 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52346 ssh2
Dec  8 03:07:19 kali sshd[3001]: Failed password for admin from 203.0.113.45 port 52347 ssh2
Dec  8 03:08:44 kali sshd[3001]: Failed password for root from 203.0.113.45 port 52348 ssh2
Dec  8 03:09:31 kali sshd[3001]: Accepted password for root from 203.0.113.45 port 52349 ssh2
Dec  8 03:09:32 kali sshd[3001]: pam_unix(sshd:session): session opened for user root by (uid=0)
Dec  8 09:00:01 kali systemd[1]: Started Session 12 of user zohaib.
Dec  8 09:02:11 kali sshd[2101]: Accepted password for zohaib from 192.168.56.1 port 52144 ssh2
Dec  8 09:02:12 kali sshd[2101]: pam_unix(sshd:session): session opened for user zohaib by (uid=0)
Dec  8 09:15:40 kali CRON[2200]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)
Dec  8 10:31:05 kali sshd[2450]: Accepted password for alice from 192.168.56.20 port 40210 ssh2
Dec  8 10:31:06 kali sshd[2450]: pam_unix(sshd:session): session opened for user alice by (uid=0)
Dec  8 11:20:02 kali sshd[2501]: Failed password for alice from 192.168.56.20 port 40211 ssh2
Dec  8 11:20:19 kali sshd[2501]: Failed password for alice from 192.168.56.20 port 40211 ssh2
Dec  8 11:20:41 kali sshd[2501]: Failed password for alice from 192.168.56.20 port 40211 ssh2
Dec  8 11:21:05 kali sshd[2501]: Accepted password for alice from 192.168.56.20 port 40211 ssh2
Dec  8 12:05:33 kali sshd[2600]: Failed password for zohaib from 192.168.56.1 port 52190 ssh2
Dec  8 12:31:10 kali sudo: zohaib : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/zohaib ; USER=root ; COMMAND=/bin/cat /etc/shadow
Dec  8 12:32:47 kali sudo: zohaib : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/zohaib ; USER=root ; COMMAND=/bin/bash
Dec  8 12:40:00 kali useradd[3100]: new user: name=eviluser, UID=1001, GID=1001, home=/home/eviluser, shell=/bin/bash
Dec  8 12:45:11 kali passwd[3200]: password for 'root' changed by 'root'
Dec  8 12:50:22 kali sshd[3300]: Accepted publickey for root from 203.0.113.45 port 52350 ssh2
Dec  8 12:55:00 kali crontab[3400]: (root) REPLACE (root)
Dec  8 13:00:00 kali systemd[1]: Stopped OpenBSD Secure Shell server.
Dec  8 13:00:05 kali systemd[1]: Stopped Fail2Ban Service.
Dec  8 13:05:00 kali systemd[1]: Started OpenBSD Secure Shell server.
Dec  8 13:10:00 kali sshd[3500]: Accepted password for zohaib from 203.0.113.99 port 60001 ssh2
"""

# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

SYSLOG_TS_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2}) "
    r"(\d{2}):(\d{2}):(\d{2})\b"
)
ISO_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
)

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from "
    r"(\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2"
)
ACCEPTED_RE = re.compile(
    r"Accepted (password|publickey) for (\S+) from "
    r"(\d{1,3}(?:\.\d{1,3}){3}) port \d+ ssh2"
)
INVALID_USER_RE = re.compile(
    r"Invalid user (\S+) from (\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
# sudo: "user NOT in sudoers", "3 incorrect password attempts", and the
# pam_unix(sudo:auth) authentication-failure line.
SUDO_NOT_SUDOERS_RE = re.compile(r"sudo:\s+(\S+)\s*:\s*user NOT in sudoers")
SUDO_BAD_PASSWORD_RE = re.compile(
    r"sudo:\s+(\S+)\s*:\s*(\d+) incorrect password attempt")
SUDO_PAM_FAIL_RE = re.compile(
    r"pam_unix\(sudo:auth\): authentication failure.*\buser=(\S+)")
SUDO_SUCCESS_RE = re.compile(
    r"sudo:\s+(\S+)\s*:\s*TTY=.*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)$")
SUDO_COMMAND_RE = re.compile(r"COMMAND=(.+)$")
# Account lockouts: pam_faillock ("Consecutive login failures for user
# X account temporarily locked") and sshd's "User X from Y not allowed
# because account is locked".
FAILLOCK_RE = re.compile(
    r"pam_faillock\(\S+\): Consecutive login failures for user (\S+) "
    r"account temporarily locked")
ACCOUNT_LOCKED_RE = re.compile(
    r"User (\S+) from (\d{1,3}(?:\.\d{1,3}){3}) not allowed because "
    r"account is locked")
USERADD_RE = re.compile(
    r"useradd\[\d+\]: new user: name=(\S+),\s*UID=(\d+)")
PASSWD_RE = re.compile(
    r"passwd\[\d+\]: password for '(\S+)' changed by '(\S+)'")
CRONTAB_RE = re.compile(
    r"crontab\[\d+\]: \((\S+)\) (REPLACE|INSTALL|DELETE) \((\S+)\)")
SERVICE_RE = re.compile(r"systemd\[1\]: (Started|Stopped) (.+)\.")

# Security services whose stop/start is worth flagging. The key is the
# short name used in findings; the values are substrings matched against
# the systemd unit description (lowercased).
CRON_ACTION_PAST = {
    "REPLACE": "replaced",
    "INSTALL": "installed",
    "DELETE": "deleted",
}
SECURITY_SERVICE_MARKERS = [
    ("sshd", ("secure shell", "ssh")),
    ("fail2ban", ("fail2ban",)),
    ("ufw", ("ufw",)),
    ("firewalld", ("firewalld",)),
    ("auditd", ("auditd",)),
    ("suricata", ("suricata",)),
    ("rsyslog", ("rsyslog",)),
    ("cron", ("cron",)),
]


def service_key(display):
    """Map a systemd unit description to a security-service key, or None.

    Only security-relevant services are recognised, so everyday units
    such as "Daily apt download activities" or "Session 12 of user
    zohaib" are ignored.
    """
    lowered = display.lower()
    for key, markers in SECURITY_SERVICE_MARKERS:
        if any(marker in lowered for marker in markers):
            return key
    return None


def parse_timestamp(line):
    """Parse the timestamp at the start of a log line.

    Supports classic syslog ("Dec  8 03:14:22", year assumed to be the
    current year) and ISO-8601 ("2026-12-08T03:14:22" or with a space).
    Returns a datetime, or None when the line starts with no timestamp.
    """
    match = SYSLOG_TS_RE.match(line)
    if match:
        month, day, hour, minute, second = match.groups()
        return datetime(
            datetime.now().year, MONTHS[month], int(day),
            int(hour), int(minute), int(second),
        )
    match = ISO_TS_RE.match(line)
    if match:
        year, month, day, hour, minute, second = match.groups()
        return datetime(
            int(year), int(month), int(day),
            int(hour), int(minute), int(second),
        )
    return None


def parse_log(lines):
    """Parse log lines into auth events plus counters.

    Returns (events, stats). Each event is a dict with keys:
    line_no, time (datetime or None), kind, user, ip, raw, plus
    kind-specific keys (method, attempts, command, new_user, uid,
    changed_by, action, service, service_display).
    """
    events = []
    stats = {
        "total_lines": 0,
        "failed": 0,
        "accepted": 0,
        "invalid_user_notices": 0,
        "other_timestamped_lines": 0,
        "unparsed": 0,
        "sudo_failures": 0,
        "sudo_success": 0,
        "new_users": 0,
        "password_changes": 0,
        "crontab_changes": 0,
        "service_stops": 0,
        "service_starts": 0,
        "account_lockouts": 0,
    }
    for number, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        stats["total_lines"] += 1
        stamp = parse_timestamp(line)

        failed = FAILED_RE.search(line)
        if failed:
            user, ip = failed.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "failed",
                "user": user, "ip": ip,
                "invalid_user": "invalid user" in line,
                "raw": line,
            })
            stats["failed"] += 1
            continue

        accepted = ACCEPTED_RE.search(line)
        if accepted:
            method, user, ip = accepted.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "accepted",
                "user": user, "ip": ip,
                "method": method,
                "invalid_user": False,
                "raw": line,
            })
            stats["accepted"] += 1
            continue

        invalid = INVALID_USER_RE.search(line)
        if invalid:
            user, ip = invalid.groups()
            events.append({
                "line_no": number, "time": stamp,
                "kind": "invalid_user_notice",
                "user": user, "ip": ip,
                "invalid_user": True,
                "raw": line,
            })
            stats["invalid_user_notices"] += 1
            continue

        not_sudoers = SUDO_NOT_SUDOERS_RE.search(line)
        bad_password = SUDO_BAD_PASSWORD_RE.search(line)
        pam_fail = SUDO_PAM_FAIL_RE.search(line)
        if not_sudoers or bad_password or pam_fail:
            if bad_password:
                user = bad_password.group(1)
                attempts = int(bad_password.group(2))
            elif not_sudoers:
                user = not_sudoers.group(1)
                attempts = 1
            else:
                user = pam_fail.group(1)
                attempts = 1
            command = None
            command_match = SUDO_COMMAND_RE.search(line)
            if command_match:
                command = command_match.group(1).strip()
            events.append({
                "line_no": number, "time": stamp, "kind": "sudo_failure",
                "user": user, "ip": None,
                "attempts": attempts,
                "command": command,
                "raw": line,
            })
            stats["sudo_failures"] += attempts
            continue

        sudo_ok = SUDO_SUCCESS_RE.search(line)
        if sudo_ok:
            user, target_user, command = sudo_ok.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "sudo_success",
                "user": user, "ip": None,
                "target_user": target_user,
                "command": command.strip(),
                "raw": line,
            })
            stats["sudo_success"] += 1
            continue

        lockout = FAILLOCK_RE.search(line)
        locked = ACCOUNT_LOCKED_RE.search(line)
        if lockout or locked:
            if lockout:
                user = lockout.group(1)
                ip = None
            else:
                user, ip = locked.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "lockout",
                "user": user, "ip": ip,
                "raw": line,
            })
            stats["account_lockouts"] += 1
            continue

        useradd = USERADD_RE.search(line)
        if useradd:
            new_user, uid = useradd.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "useradd",
                "user": new_user, "ip": None,
                "new_user": new_user, "uid": uid,
                "raw": line,
            })
            stats["new_users"] += 1
            continue

        passwd = PASSWD_RE.search(line)
        if passwd:
            user, changed_by = passwd.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "passwd_change",
                "user": user, "ip": None,
                "changed_by": changed_by,
                "raw": line,
            })
            stats["password_changes"] += 1
            continue

        crontab = CRONTAB_RE.search(line)
        if crontab:
            user, action, _target = crontab.groups()
            events.append({
                "line_no": number, "time": stamp, "kind": "crontab_change",
                "user": user, "ip": None,
                "action": action,
                "raw": line,
            })
            stats["crontab_changes"] += 1
            continue

        service = SERVICE_RE.search(line)
        if service:
            action, display = service.groups()
            key = service_key(display)
            if key is not None:
                kind = ("service_stop" if action == "Stopped"
                        else "service_start")
                events.append({
                    "line_no": number, "time": stamp, "kind": kind,
                    "user": None, "ip": None,
                    "service": key,
                    "service_display": display.rstrip("."),
                    "raw": line,
                })
                if kind == "service_stop":
                    stats["service_stops"] += 1
                else:
                    stats["service_starts"] += 1
                continue

        if stamp is not None:
            stats["other_timestamped_lines"] += 1
        else:
            stats["unparsed"] += 1
    return events, stats

# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def detect_brute_force(events):
    """5+ failed logins from one IP inside a 10-minute window. High."""
    findings = []
    fails_by_ip = defaultdict(list)
    for event in events:
        if event["kind"] == "failed" and event["time"] is not None:
            fails_by_ip[event["ip"]].append(event["time"])
    window = timedelta(minutes=BRUTE_FORCE_WINDOW)
    for ip in sorted(fails_by_ip):
        times = sorted(fails_by_ip[ip])
        best = (0, None, None)
        for i, start in enumerate(times):
            count = sum(1 for t in times[i:] if t - start <= window)
            if count > best[0]:
                best = (count, start, times[i + count - 1])
        count, start, end = best
        if count >= BRUTE_FORCE_MIN_FAILS:
            findings.append({
                "id": "BRUTE-FORCE-%s" % ip,
                "severity": "High",
                "mitre": MITRE["brute_force"],
                "title": "Brute-force login attempts from %s" % ip,
                "detail": (
                    "%d failed logins from %s within %d minutes "
                    "(%s to %s). Total failed logins from this IP: %d."
                    % (count, ip, BRUTE_FORCE_WINDOW,
                       start.strftime("%H:%M:%S"), end.strftime("%H:%M:%S"),
                       len(times))
                ),
                "evidence": {
                    "ip": ip,
                    "failed_in_window": count,
                    "window_minutes": BRUTE_FORCE_WINDOW,
                    "window_start": start.isoformat(timespec="seconds"),
                    "window_end": end.isoformat(timespec="seconds"),
                    "total_failed_from_ip": len(times),
                },
            })
    return findings


def detect_success_after_failures(events):
    """A successful login after several failures from the same IP.

    5+ earlier failures (inside the last 60 minutes) = High, 3-4 = Medium.
    Fewer than 3 is normal (a mistyped password) and raises no finding.
    """
    findings = []
    fails_by_ip = defaultdict(list)
    for event in events:
        if event["kind"] == "failed" and event["time"] is not None:
            fails_by_ip[event["ip"]].append(event["time"])
    for ip in fails_by_ip:
        fails_by_ip[ip].sort()
    lookback = timedelta(minutes=SUCCESS_FAILS_LOOKBACK)
    for event in events:
        if event["kind"] != "accepted" or event["time"] is None:
            continue
        fails = fails_by_ip.get(event["ip"], [])
        recent = [t for t in fails
                  if event["time"] - lookback <= t <= event["time"]]
        count = len(recent)
        if count >= SUCCESS_AFTER_FAILS_HIGH:
            severity = "High"
        elif count >= SUCCESS_AFTER_FAILS_MED:
            severity = "Medium"
        else:
            continue
        findings.append({
            "id": "SUCCESS-AFTER-FAILURES-%s-%s" % (
                event["ip"], event["time"].strftime("%H%M%S")),
            "severity": severity,
            "mitre": MITRE["valid_accounts"],
            "title": "Successful login for '%s' after %d failed attempts "
                     "from %s" % (event["user"], count, event["ip"]),
            "detail": (
                "User '%s' logged in successfully from %s at %s after "
                "%d failed login attempts from the same IP in the "
                "previous %d minutes. Treat the account as possibly "
                "compromised: change the password and check what the "
                "account did after login."
                % (event["user"], event["ip"],
                   event["time"].strftime("%H:%M:%S"), count,
                   SUCCESS_FAILS_LOOKBACK)
            ),
            "evidence": {
                "ip": event["ip"],
                "user": event["user"],
                "failed_before_success": count,
                "success_time": event["time"].isoformat(timespec="seconds"),
                "first_failure": recent[0].isoformat(timespec="seconds"),
            },
        })
    return findings


def detect_odd_hour_logins(events):
    """Successful logins between 00:00 and 05:00. Medium."""
    findings = []
    odd = [e for e in events
           if e["kind"] == "accepted" and e["time"] is not None
           and ODD_HOUR_START <= e["time"].hour < ODD_HOUR_END]
    grouped = defaultdict(list)
    for event in odd:
        grouped[(event["user"], event["ip"])].append(event)
    for (user, ip) in sorted(grouped):
        logins = grouped[(user, ip)]
        times = ", ".join(e["time"].strftime("%H:%M:%S") for e in logins)
        findings.append({
            "id": "ODD-HOUR-LOGIN-%s-%s" % (user, ip),
            "severity": "Medium",
            "mitre": MITRE["valid_accounts"],
            "title": "Odd-hour login for '%s' from %s" % (user, ip),
            "detail": (
                "%d successful login(s) for '%s' from %s between "
                "%02d:00 and %02d:00 (at %s). Confirm with the user "
                "whether they really logged in at that hour."
                % (len(logins), user, ip,
                   ODD_HOUR_START, ODD_HOUR_END, times)
            ),
            "evidence": {
                "user": user,
                "ip": ip,
                "logins": len(logins),
                "times": [e["time"].isoformat(timespec="seconds")
                          for e in logins],
            },
        })
    return findings


def detect_unknown_users(events):
    """Login attempts for usernames that do not exist on the system.

    sshd logs these as 'Failed password for invalid user X'. One finding
    for the whole log: 5+ attempts = Medium, fewer = Low.
    """
    invalid = [e for e in events
               if e["kind"] == "failed" and e["invalid_user"]]
    if not invalid:
        return []
    users = Counter(e["user"] for e in invalid)
    ips = Counter(e["ip"] for e in invalid)
    total = len(invalid)
    severity = "Medium" if total >= UNKNOWN_USER_MED else "Low"
    top_users = ", ".join(
        "%s (%d)" % (user, count)
        for user, count in users.most_common(5)
    )
    findings = [{
        "id": "UNKNOWN-USER-PROBING",
        "severity": severity,
        "mitre": MITRE["brute_force"],
        "title": "Login attempts for %d unknown user(s)" % len(users),
        "detail": (
            "%d failed login attempt(s) targeted usernames that do not "
            "exist on this system, from %d IP(s): %s. Most tried: %s."
            % (total, len(ips),
               ", ".join(sorted(ips)), top_users)
        ),
        "evidence": {
            "attempts": total,
            "unknown_users": dict(users),
            "source_ips": dict(ips),
        },
    }]
    return findings


def detect_sudo_failures(events):
    """Failed sudo attempts: a privilege-escalation attempt.

    3+ failed attempts by one user = High, 1-2 = Medium. The commands
    the user tried are shown when the log records them.
    """
    attempts = defaultdict(list)
    for event in events:
        if event["kind"] == "sudo_failure":
            attempts[event["user"]].append(event)
    findings = []
    for user in sorted(attempts):
        evs = attempts[user]
        total = sum(e["attempts"] for e in evs)
        severity = "High" if total >= SUDO_FAILURES_HIGH else "Medium"
        commands = sorted({e["command"] for e in evs if e.get("command")})
        detail = (
            "%d failed sudo attempt(s) by '%s'%s. sudo grants root "
            "privileges, so repeated failures can be a "
            "privilege-escalation attempt. Ask the user whether the "
            "attempts were theirs."
            % (total, user,
               (" (commands tried: %s)" % ", ".join(commands))
               if commands else "")
        )
        findings.append({
            "id": "SUDO-FAILURES-%s" % user,
            "severity": severity,
            "mitre": MITRE["sudo"],
            "title": "Failed sudo attempts by '%s'" % user,
            "detail": detail,
            "evidence": {
                "user": user,
                "failed_attempts": total,
                "commands": commands,
                "times": [e["time"].isoformat(timespec="seconds")
                          for e in evs if e["time"] is not None],
            },
        })
    return findings


def detect_new_users(events):
    """New user accounts created with useradd. Medium.

    Creating an account is a classic persistence trick, so every new
    account is flagged for the analyst to verify -- it is not proof of
    an attack, because admins create accounts too.
    """
    findings = []
    for event in events:
        if event["kind"] != "useradd":
            continue
        odd = (event["time"] is not None
               and ODD_HOUR_START <= event["time"].hour < ODD_HOUR_END)
        when = ""
        if event["time"] is not None:
            when = " at %s" % event["time"].strftime("%H:%M:%S")
            if odd:
                when += " (odd hours)"
        findings.append({
            "id": "NEW-USER-%s" % event["new_user"],
            "severity": "Medium",
            "mitre": MITRE["create_account"],
            "title": "New user account '%s' created" % event["new_user"],
            "detail": (
                "A new user account '%s' (UID %s) was created%s. New "
                "accounts are a classic persistence trick: verify an "
                "authorised admin created it, and check what the "
                "account did after creation. If nobody recognises it, "
                "disable it."
                % (event["new_user"], event["uid"], when)
            ),
            "evidence": {
                "new_user": event["new_user"],
                "uid": event["uid"],
                "time": (event["time"].isoformat(timespec="seconds")
                         if event["time"] is not None else None),
            },
        })
    return findings


def detect_password_changes(events, compromised_users):
    """Password changes. High when the account may be compromised.

    A password change is normal admin work, so on its own it is Medium.
    It becomes High when the account logged in after many failures
    earlier in the same log -- an attacker changing the password of an
    account they just broke into is a classic lock-out move.
    """
    findings = []
    for event in events:
        if event["kind"] != "passwd_change":
            continue
        compromised = event["user"] in compromised_users
        severity = "High" if compromised else "Medium"
        if compromised:
            note = (" This account logged in after many failures "
                    "earlier in this log, so treat the change as "
                    "suspicious: confirm it was authorised and check "
                    "what the account did afterwards.")
        else:
            note = " Confirm the change was authorised."
        when = ""
        if event["time"] is not None:
            when = " at %s" % event["time"].strftime("%H:%M:%S")
        findings.append({
            "id": "PASSWD-CHANGE-%s-%s" % (
                event["user"],
                event["time"].strftime("%H%M%S")
                if event["time"] is not None else "NOTIME"),
            "severity": severity,
            "mitre": MITRE["account_manipulation"],
            "title": "Password changed for '%s'" % event["user"],
            "detail": (
                "The password for '%s' was changed by '%s'%s.%s"
                % (event["user"], event["changed_by"], when, note)
            ),
            "evidence": {
                "user": event["user"],
                "changed_by": event["changed_by"],
                "time": (event["time"].isoformat(timespec="seconds")
                         if event["time"] is not None else None),
                "account_may_be_compromised": compromised,
            },
        })
    return findings


def detect_first_publickey(events, high_ips):
    """First SSH-key login for a user who used passwords before.

    A new key may have been added to ~/.ssh/authorized_keys -- the
    classic persistence trick. High when the source IP already has
    High findings, otherwise Medium. A user whose very first login in
    the log is already a key login is not flagged: key-only users are
    normal.
    """
    accepted = sorted(
        (e for e in events
         if e["kind"] == "accepted" and e["time"] is not None),
        key=lambda e: (e["time"], e["line_no"]))
    password_seen = set()
    key_seen = set()
    findings = []
    for event in accepted:
        user = event["user"]
        if event.get("method") == "password":
            password_seen.add(user)
        elif event.get("method") == "publickey":
            if user in password_seen and user not in key_seen:
                key_seen.add(user)
                severity = "High" if event["ip"] in high_ips else "Medium"
                detail = (
                    "User '%s' logged in with an SSH key for the first "
                    "time in this log at %s from %s (earlier logins "
                    "used a password). A new key may have been added "
                    "to ~/.ssh/authorized_keys -- a classic "
                    "persistence trick. Check the file and remove any "
                    "key nobody recognises."
                    % (user, event["time"].strftime("%H:%M:%S"),
                       event["ip"])
                )
                if severity == "High":
                    detail += (" The source IP already has High "
                               "findings in this log.")
                findings.append({
                    "id": "FIRST-PUBLICKEY-%s-%s" % (user, event["ip"]),
                    "severity": severity,
                    "mitre": MITRE["ssh_keys"],
                    "title": "First SSH-key login for '%s' from %s"
                             % (user, event["ip"]),
                    "detail": detail,
                    "evidence": {
                        "user": user,
                        "ip": event["ip"],
                        "time": event["time"].isoformat(timespec="seconds"),
                    },
                })
    return findings


def detect_crontab_changes(events):
    """Cron job changes (REPLACE / INSTALL / DELETE). Medium.

    Cron is a classic persistence mechanism: an attacker adds a job
    that runs their payload again and again.
    """
    findings = []
    for event in events:
        if event["kind"] != "crontab_change":
            continue
        when = ""
        if event["time"] is not None:
            when = " at %s" % event["time"].strftime("%H:%M:%S")
        findings.append({
            "id": "CRONTAB-CHANGE-%s-%s" % (
                event["user"],
                event["time"].strftime("%H%M%S")
                if event["time"] is not None else "NOTIME"),
            "severity": "Medium",
            "mitre": MITRE["cron"],
            "title": "Cron job %s for '%s'" % (
                CRON_ACTION_PAST.get(event["action"], "changed"),
                event["user"]),
            "detail": (
                "The crontab for '%s' was %s%s. Cron jobs are a "
                "classic persistence trick: inspect the cron entries "
                "for this user and remove anything unrecognised."
                % (event["user"],
                   CRON_ACTION_PAST.get(event["action"], "changed"), when)
            ),
            "evidence": {
                "user": event["user"],
                "action": event["action"],
                "time": (event["time"].isoformat(timespec="seconds")
                         if event["time"] is not None else None),
            },
        })
    return findings


def detect_service_events(events):
    """Security services stopped (High) and restarted (Medium).

    Stopping sshd, fail2ban, auditd or a similar service is a classic
    defence-evasion move. A service that was stopped and then started
    again in the same log is flagged separately, because the restart
    can be the attacker covering their tracks.
    """
    findings = []
    stopped = {}
    for event in events:
        if event["kind"] == "service_stop":
            stopped.setdefault(event["service"], []).append(event)
            when = ""
            if event["time"] is not None:
                when = " at %s" % event["time"].strftime("%H:%M:%S")
            findings.append({
                "id": "SERVICE-STOP-%s-%s" % (
                    event["service"],
                    event["time"].strftime("%H%M%S")
                    if event["time"] is not None else "NOTIME"),
                "severity": "High",
                "mitre": MITRE["impair_defenses"],
                "title": "Security service stopped: %s" % event["service"],
                "detail": (
                    "The %s service (%s) was stopped%s. Stopping a "
                    "security service is a classic defence-evasion "
                    "move: find out who stopped it and why, and "
                    "restart it."
                    % (event["service"], event["service_display"], when)
                ),
                "evidence": {
                    "service": event["service"],
                    "service_display": event["service_display"],
                    "time": (event["time"].isoformat(timespec="seconds")
                             if event["time"] is not None else None),
                },
            })
    for event in events:
        if event["kind"] != "service_start":
            continue
        stops = stopped.get(event["service"], [])
        if not stops:
            continue
        stop = stops[-1]
        if event["time"] is None or stop["time"] is None:
            continue
        if event["time"] <= stop["time"]:
            continue
        findings.append({
            "id": "SERVICE-RESTART-%s-%s" % (
                event["service"], event["time"].strftime("%H%M%S")),
            "severity": "Medium",
            "mitre": MITRE["impair_defenses"],
            "title": "Security service restarted: %s" % event["service"],
            "detail": (
                "The %s service was stopped at %s and started again "
                "at %s. A restart after a stop can be an attacker "
                "covering their tracks -- check who stopped it and "
                "what ran while it was down."
                % (event["service"],
                   stop["time"].strftime("%H:%M:%S"),
                   event["time"].strftime("%H:%M:%S"))
            ),
            "evidence": {
                "service": event["service"],
                "service_display": event["service_display"],
                "stop_time": stop["time"].isoformat(timespec="seconds"),
                "start_time": event["time"].isoformat(timespec="seconds"),
            },
        })
    return findings


def detect_first_seen_ip(events):
    """First login from an IP never seen before for that user. Medium.

    Only fires when the user had already logged in from a different
    IP earlier in the same log -- a user's very first login in a log
    is not suspicious on its own.
    """
    accepted = sorted(
        (e for e in events
         if e["kind"] == "accepted" and e["time"] is not None),
        key=lambda e: (e["time"], e["line_no"]))
    seen = defaultdict(set)
    findings = []
    for event in accepted:
        user = event["user"]
        if event["ip"] not in seen[user] and seen[user]:
            findings.append({
                "id": "FIRST-SEEN-IP-%s-%s" % (user, event["ip"]),
                "severity": "Medium",
                "mitre": MITRE["valid_accounts"],
                "title": "First login for '%s' from a new IP %s"
                         % (user, event["ip"]),
                "detail": (
                    "User '%s' had only logged in from %s before, and "
                    "now logged in from %s at %s. Confirm with the "
                    "user whether this login was really theirs."
                    % (user, ", ".join(sorted(seen[user])), event["ip"],
                       event["time"].strftime("%H:%M:%S"))
                ),
                "evidence": {
                    "user": user,
                    "ip": event["ip"],
                    "previous_ips": sorted(seen[user]),
                    "time": event["time"].isoformat(timespec="seconds"),
                },
            })
        seen[user].add(event["ip"])
    return findings


def detect_password_spraying(events, brute_ips):
    """Password spraying: slow, distributed guessing. Medium.

    Two honest shapes, both proven only by the failed logins in this
    log (MITRE T1110.003):
      A. One username failed from 3+ distinct IPs (6+ failures total)
         -- the attacker spreads guesses across many machines so no
         single IP looks like a brute force.
      B. One IP slowly tried 8+ distinct usernames (8+ failures
         total) without ever hitting 5 failures in 10 minutes -- a
         slow spray the brute-force rule misses on purpose.
    Shape B never fires for an IP that already triggered the
    brute-force finding: a fast attack is a brute force, not a spray.
    """
    findings = []
    failed = [e for e in events
              if e["kind"] == "failed" and e["time"] is not None]
    # Shape A: one username, many IPs.
    by_user = defaultdict(list)
    for event in failed:
        by_user[event["user"]].append(event)
    for user in sorted(by_user):
        evs = by_user[user]
        ips = sorted({e["ip"] for e in evs})
        if len(ips) >= SPRAY_MIN_IPS and len(evs) >= SPRAY_MIN_FAILS:
            findings.append({
                "id": "SPRAY-USER-%s" % user,
                "severity": "Medium",
                "mitre": MITRE["password_spraying"],
                "title": "Password spraying against '%s' from %d IPs"
                         % (user, len(ips)),
                "detail": (
                    "User '%s' had %d failed logins from %d different "
                    "IPs (%s). No single IP failed fast enough to "
                    "trigger the brute-force rule, which is exactly "
                    "how password spraying hides: a few guesses from "
                    "many machines. Check whether '%s' is a real "
                    "account and whether any of the logins succeeded."
                    % (user, len(evs), len(ips), ", ".join(ips), user)
                ),
                "evidence": {
                    "user": user,
                    "source_ips": ips,
                    "failed_logins": len(evs),
                    "events": [{"ip": e["ip"], "user": e["user"],
                                "time": e["time"].isoformat(
                                    timespec="seconds")}
                               for e in evs],
                },
            })
    # Shape B: one IP, many usernames, slow.
    by_ip = defaultdict(list)
    for event in failed:
        by_ip[event["ip"]].append(event)
    window = timedelta(minutes=BRUTE_FORCE_WINDOW)
    for ip in sorted(by_ip):
        if ip in brute_ips:
            continue
        evs = by_ip[ip]
        users = sorted({e["user"] for e in evs})
        if len(users) < SPRAY_MIN_USERS or len(evs) < SPRAY_MIN_FAILS_SLOW:
            continue
        # Confirm it really is slow: no 5-in-10-minutes burst.
        times = sorted(e["time"] for e in evs)
        fastest = 0
        for i, start in enumerate(times):
            count = sum(1 for t in times[i:] if t - start <= window)
            fastest = max(fastest, count)
        if fastest >= BRUTE_FORCE_MIN_FAILS:
            continue
        findings.append({
            "id": "SPRAY-IP-%s" % ip,
            "severity": "Medium",
            "mitre": MITRE["password_spraying"],
            "title": "Password spraying from %s (%d usernames tried)"
                     % (ip, len(users)),
            "detail": (
                "IP %s tried %d different usernames (%s) with %d "
                "failed logins, spread out so no 10-minute window "
                "reached %d failures. That slow pace is deliberate: "
                "it stays under brute-force thresholds. Block the IP "
                "and check whether any of the usernames is real."
                % (ip, len(users), ", ".join(users), len(evs),
                   BRUTE_FORCE_MIN_FAILS)
            ),
            "evidence": {
                "ip": ip,
                "usernames": users,
                "failed_logins": len(evs),
                "events": [{"ip": e["ip"], "user": e["user"],
                            "time": e["time"].isoformat(timespec="seconds")}
                           for e in evs],
            },
        })
    return findings


def detect_account_lockouts(events):
    """Accounts locked after repeated failures. Medium.

    sshd / pam_faillock write a line when an account is locked. The
    lockout is the defence working, but it proves the account was
    hammered until the system gave up -- so every locked account is
    flagged once, with the count and the source IPs (when the log
    records them).
    """
    locked = [e for e in events if e["kind"] == "lockout"]
    if not locked:
        return []
    by_user = defaultdict(list)
    for event in locked:
        by_user[event["user"]].append(event)
    findings = []
    for user in sorted(by_user):
        evs = by_user[user]
        ips = sorted({e["ip"] for e in evs if e["ip"]})
        findings.append({
            "id": "ACCOUNT-LOCKOUT-%s" % user,
            "severity": "Medium",
            "mitre": MITRE["brute_force"],
            "title": "Account '%s' locked out (%d time(s))"
                     % (user, len(evs)),
            "detail": (
                "Account '%s' was locked out %d time(s) in this log%s. "
                "A lockout only happens after repeated failures, so "
                "this account was attacked until the system locked "
                "it. Reset the password and check which IPs tried it."
                % (user, len(evs),
                   (" (source IPs: %s)" % ", ".join(ips)) if ips else "")
            ),
            "evidence": {
                "user": user,
                "lockouts": len(evs),
                "source_ips": ips,
                "times": [e["time"].isoformat(timespec="seconds")
                          for e in evs if e["time"] is not None],
            },
        })
    return findings


def detect_multi_ip_logins(events):
    """One user logging in from 3+ IPs within 60 minutes. Medium.

    A stolen password is often used from several machines at once.
    Only accepted logins count, and the window is any 60-minute
    stretch. A user who always logs in from two places (home and
    office) is not flagged -- the rule needs three.
    """
    accepted = [e for e in events
                if e["kind"] == "accepted" and e["time"] is not None]
    by_user = defaultdict(list)
    for event in accepted:
        by_user[event["user"]].append(event)
    window = timedelta(minutes=MULTI_IP_WINDOW)
    findings = []
    for user in sorted(by_user):
        evs = sorted(by_user[user], key=lambda e: (e["time"], e["line_no"]))
        best = (0, None, None, [])
        for i, start in enumerate(evs):
            in_window = [e for e in evs[i:]
                         if e["time"] - start["time"] <= window]
            ips = {e["ip"] for e in in_window}
            if len(ips) > best[0]:
                best = (len(ips), start["time"], in_window[-1]["time"],
                        in_window)
        count, start, end, in_window = best
        if count < MULTI_IP_MIN:
            continue
        ips = sorted({e["ip"] for e in in_window})
        findings.append({
            "id": "MULTI-IP-LOGIN-%s" % user,
            "severity": "Medium",
            "mitre": MITRE["valid_accounts"],
            "title": "User '%s' logged in from %d IPs within %d minutes"
                     % (user, count, MULTI_IP_WINDOW),
            "detail": (
                "User '%s' logged in from %d different IPs between %s "
                "and %s (%s). One person rarely uses three machines "
                "in an hour -- confirm with the user whether these "
                "logins were really theirs, and treat the password "
                "as possibly stolen."
                % (user, count, start.strftime("%H:%M:%S"),
                   end.strftime("%H:%M:%S"), ", ".join(ips))
            ),
            "evidence": {
                "user": user,
                "source_ips": ips,
                "window_minutes": MULTI_IP_WINDOW,
                "window_start": start.isoformat(timespec="seconds"),
                "window_end": end.isoformat(timespec="seconds"),
                "events": [{"ip": e["ip"], "user": e["user"],
                            "time": e["time"].isoformat(timespec="seconds")}
                           for e in in_window],
            },
        })
    return findings


def build_top_ips(events):
    """Top attacking IPs by failed-login count (top 10)."""
    failed = Counter()
    accepted = Counter()
    invalid = Counter()
    first_seen = {}
    last_seen = {}
    for event in events:
        if event["kind"] not in ("failed", "accepted"):
            continue
        ip = event["ip"]
        if event["kind"] == "failed":
            failed[ip] += 1
            if event["invalid_user"]:
                invalid[ip] += 1
        else:
            accepted[ip] += 1
        if event["time"] is not None:
            if ip not in first_seen or event["time"] < first_seen[ip]:
                first_seen[ip] = event["time"]
            if ip not in last_seen or event["time"] > last_seen[ip]:
                last_seen[ip] = event["time"]
    rows = []
    for ip, count in failed.most_common(10):
        rows.append({
            "ip": ip,
            "failed": count,
            "accepted": accepted.get(ip, 0),
            "invalid_user_attempts": invalid.get(ip, 0),
            "first_seen": (first_seen[ip].isoformat(timespec="seconds")
                           if ip in first_seen else None),
            "last_seen": (last_seen[ip].isoformat(timespec="seconds")
                          if ip in last_seen else None),
        })
    return rows


def build_top_users(events):
    """Most targeted usernames by failed-login count (top 5)."""
    failed = Counter(e["user"] for e in events if e["kind"] == "failed")
    return [{"user": user, "failed": count}
            for user, count in failed.most_common(5)]

# ---------------------------------------------------------------------------
# Risk scores, timeline and executive summary (v2)
# ---------------------------------------------------------------------------

def compute_risk_scores(events, findings):
    """Score every attacking IP and targeted user 0-100, with reasons.

    Points come only from evidence in this log:
      IP: brute force +40, login after failures +30 (High) / +15
          (Medium), odd-hour login +10, new IP or new SSH key +15,
          probing unknown users +10, password spraying +25 (spraying
          IP) / +15 (spraying source IP), account lockout +10,
          multi-IP login +10, +1 per failed login (max +10).
      User: login after failures +40 (High) / +20 (Medium), failed
          sudo attempts +20 (High) / +10 (Medium), password changed
          +15, new SSH key +15, new IP +15, odd-hour login +10, new
          account created +30, password spraying +25, account locked
          +20, multi-IP login +20, +1 per failed login (max +10).
    Scores are capped at 100. A low score does not mean "safe" -- it
    means this log shows little evidence about that IP or user.
    """
    ip_points = defaultdict(list)
    user_points = defaultdict(list)

    def add_ip(ip, points, reason):
        if ip:
            ip_points[ip].append((points, reason))

    def add_user(user, points, reason):
        if user:
            user_points[user].append((points, reason))

    for finding in findings:
        fid = finding["id"]
        ev = finding["evidence"]
        if fid.startswith("BRUTE-FORCE"):
            add_ip(ev["ip"], 40,
                   "brute-force pattern (%d failed logins in %d minutes)"
                   % (ev["failed_in_window"], ev["window_minutes"]))
        elif fid.startswith("SUCCESS-AFTER-FAILURES"):
            if finding["severity"] == "High":
                add_ip(ev["ip"], 30,
                       "account logged in after %d failures"
                       % ev["failed_before_success"])
                add_user(ev["user"], 40,
                         "logged in after %d failures"
                         % ev["failed_before_success"])
            else:
                add_ip(ev["ip"], 15,
                       "account logged in after %d failures"
                       % ev["failed_before_success"])
                add_user(ev["user"], 20,
                         "logged in after %d failures"
                         % ev["failed_before_success"])
        elif fid.startswith("ODD-HOUR-LOGIN"):
            add_ip(ev["ip"], 10, "odd-hour login")
            add_user(ev["user"], 10, "odd-hour login")
        elif fid.startswith("UNKNOWN-USER-PROBING"):
            for ip, count in ev["source_ips"].items():
                if ev["attempts"] >= UNKNOWN_USER_MED:
                    add_ip(ip, 10,
                           "probing usernames that do not exist (%d "
                           "attempts)" % count)
        elif fid.startswith("SUDO-FAILURES"):
            if finding["severity"] == "High":
                add_user(ev["user"], 20,
                         "%d failed sudo attempts" % ev["failed_attempts"])
            else:
                add_user(ev["user"], 10,
                         "%d failed sudo attempts" % ev["failed_attempts"])
        elif fid.startswith("NEW-USER"):
            add_user(ev["new_user"], 30,
                     "account created during this log period")
        elif fid.startswith("PASSWD-CHANGE"):
            add_user(ev["user"], 15, "password changed in this log")
        elif fid.startswith("FIRST-PUBLICKEY"):
            add_ip(ev["ip"], 15, "new SSH key used for the first time")
            add_user(ev["user"], 15,
                     "first SSH-key login (new key may have been added)")
        elif fid.startswith("CRONTAB-CHANGE"):
            add_user(ev["user"], 15, "cron job changed (persistence)")
        elif fid.startswith("FIRST-SEEN-IP"):
            add_ip(ev["ip"], 15, "first login from this IP for this user")
            add_user(ev["user"], 15,
                     "first login from a new IP (%s)" % ev["ip"])
        elif fid.startswith("SPRAY-USER"):
            add_user(ev["user"], 25,
                     "password-sprayed from %d IPs"
                     % len(ev["source_ips"]))
            for ip in ev["source_ips"]:
                add_ip(ip, 15,
                       "password spraying (%d failed logins for '%s')"
                       % (ev["failed_logins"], ev["user"]))
        elif fid.startswith("SPRAY-IP"):
            add_ip(ev["ip"], 25,
                   "password spraying (%d usernames tried)"
                   % len(ev["usernames"]))
        elif fid.startswith("ACCOUNT-LOCKOUT"):
            add_user(ev["user"], 20,
                     "account locked after repeated failures")
            for ip in ev["source_ips"]:
                add_ip(ip, 10,
                       "account '%s' locked out" % ev["user"])
        elif fid.startswith("MULTI-IP-LOGIN"):
            add_user(ev["user"], 20,
                     "logged in from %d IPs within %d minutes"
                     % (len(ev["source_ips"]), ev["window_minutes"]))
            for ip in ev["source_ips"]:
                add_ip(ip, 10,
                       "login from multiple IPs for user '%s'"
                       % ev["user"])

    failed_by_ip = Counter(
        e["ip"] for e in events if e["kind"] == "failed")
    for ip, count in failed_by_ip.items():
        add_ip(ip, min(count, 10),
               "%d failed login(s) from this IP" % count)
    failed_by_user = Counter(
        e["user"] for e in events if e["kind"] == "failed")
    for user, count in failed_by_user.items():
        add_user(user, min(count, 10),
                 "%d failed login(s) for this user" % count)

    def build(points_map, key_name):
        rows = []
        for key, entries in points_map.items():
            score = min(100, sum(points for points, _ in entries))
            rows.append({
                key_name: key,
                "score": score,
                "reasons": [reason for _, reason in entries],
            })
        rows.sort(key=lambda r: (-r["score"], r[key_name]))
        return rows[:10]

    return {
        "ips": build(ip_points, "ip"),
        "users": build(user_points, "user"),
    }


def build_timeline(events, findings):
    """Chronological list of the key events behind the findings.

    Only events that explain a finding are listed, so the timeline
    stays short and readable. Each entry has an ISO time, a label and
    a one-line description. Capped at TIMELINE_MAX_ENTRIES entries.
    """
    bf_windows = []
    saf_keys = set()
    odd_keys = set()
    first_seen_keys = set()
    pubkey_keys = set()
    spray_keys = set()
    multi_ip_keys = set()
    for finding in findings:
        fid = finding["id"]
        ev = finding["evidence"]
        if fid.startswith("BRUTE-FORCE"):
            bf_windows.append((ev["ip"], ev["window_start"],
                               ev["window_end"]))
        elif fid.startswith("SUCCESS-AFTER-FAILURES"):
            saf_keys.add((ev["ip"], ev["user"], ev["success_time"]))
        elif fid.startswith("ODD-HOUR-LOGIN"):
            for stamp in ev["times"]:
                odd_keys.add((ev["user"], ev["ip"], stamp))
        elif fid.startswith("FIRST-SEEN-IP"):
            first_seen_keys.add((ev["user"], ev["ip"], ev["time"]))
        elif fid.startswith("FIRST-PUBLICKEY"):
            pubkey_keys.add((ev["user"], ev["ip"], ev["time"]))
        elif fid.startswith("SPRAY-"):
            for item in ev.get("events", []):
                spray_keys.add((item["ip"], item["user"], item["time"]))
        elif fid.startswith("MULTI-IP-LOGIN"):
            for item in ev.get("events", []):
                multi_ip_keys.add((item["user"], item["ip"], item["time"]))

    def in_brute_window(ip, stamp):
        for window_ip, start, end in bf_windows:
            if window_ip == ip and start <= stamp <= end:
                return True
        return False

    entries = []
    seen_invalid = set()
    for event in events:
        stamp = event["time"]
        if stamp is None:
            continue
        iso = stamp.isoformat(timespec="seconds")
        kind = event["kind"]
        label = None
        text = None
        if kind == "failed":
            if in_brute_window(event["ip"], iso):
                label = "FAILED LOGIN"
                text = ("Failed login for '%s' from %s"
                        % (event["user"], event["ip"]))
            elif (event["ip"], event["user"], iso) in spray_keys:
                label = "SPRAY ATTEMPT"
                text = ("Password-spray attempt for '%s' from %s"
                        % (event["user"], event["ip"]))
        elif kind == "accepted":
            key = (event["ip"], event["user"], iso)
            if key in saf_keys:
                label = "LOGIN AFTER FAILURES"
                text = ("Login for '%s' from %s after several failures"
                        % (event["user"], event["ip"]))
            elif (event["user"], event["ip"], iso) in odd_keys:
                label = "ODD-HOUR LOGIN"
                text = ("Odd-hour login for '%s' from %s"
                        % (event["user"], event["ip"]))
            elif (event["user"], event["ip"], iso) in first_seen_keys:
                label = "NEW IP LOGIN"
                text = ("First login for '%s' from %s"
                        % (event["user"], event["ip"]))
            elif (event["user"], event["ip"], iso) in pubkey_keys:
                label = "NEW SSH KEY LOGIN"
                text = ("First SSH-key login for '%s' from %s"
                        % (event["user"], event["ip"]))
            elif (event["user"], event["ip"], iso) in multi_ip_keys:
                label = "MULTI-IP LOGIN"
                text = ("Login for '%s' from %s (user logged in from "
                        "several IPs within an hour)"
                        % (event["user"], event["ip"]))
        elif kind == "lockout":
            label = "ACCOUNT LOCKED"
            text = "Account locked for '%s'" % event["user"]
            if event["ip"]:
                text += " (from %s)" % event["ip"]
        elif kind == "invalid_user_notice":
            if event["ip"] not in seen_invalid:
                seen_invalid.add(event["ip"])
                label = "INVALID USER ATTEMPT"
                text = ("Login attempt for unknown user '%s' from %s"
                        % (event["user"], event["ip"]))
        elif kind == "sudo_failure":
            label = "SUDO FAILURE"
            text = "Failed sudo attempt by '%s'" % event["user"]
            if event.get("command"):
                text += " (command: %s)" % event["command"]
        elif kind == "useradd":
            label = "NEW USER ACCOUNT"
            text = ("New user account '%s' created (UID %s)"
                    % (event["new_user"], event["uid"]))
        elif kind == "passwd_change":
            label = "PASSWORD CHANGED"
            text = ("Password for '%s' changed by '%s'"
                    % (event["user"], event["changed_by"]))
        elif kind == "crontab_change":
            label = "CRON JOB CHANGED"
            text = ("Crontab %s for '%s'"
                    % (CRON_ACTION_PAST.get(event["action"], "changed"),
                       event["user"]))
        elif kind == "service_stop":
            label = "SERVICE STOPPED"
            text = ("Service stopped: %s (%s)"
                    % (event["service"], event["service_display"]))
        elif kind == "service_start":
            label = "SERVICE STARTED"
            text = ("Service started: %s (%s)"
                    % (event["service"], event["service_display"]))
        if label is not None:
            entries.append({
                "time": iso,
                "line_no": event["line_no"],
                "label": label,
                "text": text,
            })
    entries.sort(key=lambda e: (e["time"], e["line_no"]))
    seen = set()
    unique = []
    for entry in entries:
        key = (entry["time"], entry["label"], entry["text"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    return unique[:TIMELINE_MAX_ENTRIES]


def build_executive_summary(result, findings, risk_scores):
    """Plain-English summary generated only from the actual findings.

    Returns {"text": ..., "next_steps": [...]}. Nothing is invented:
    every sentence is built from counts, finding titles and risk
    scores that SocHawk itself computed from the log.
    """
    summary = result["summary"]
    high = [f for f in findings if f["severity"] == "High"]
    medium = [f for f in findings if f["severity"] == "Medium"]
    sentences = []

    def plural(count, word):
        return "%d %s%s" % (count, word, "" if count == 1 else "s")

    if summary["first_event"]:
        start = summary["first_event"][11:19]
        end = summary["last_event"][11:19]
        sentences.append(
            "This log covers %d lines from %s to %s, with %s and %s "
            "from %s."
            % (summary["total_lines"], start, end,
               plural(summary["failed_logins"], "failed login"),
               plural(summary["successful_logins"], "successful login"),
               plural(summary["unique_source_ips"], "source IP")))
    else:
        sentences.append(
            "This log has %d lines, with %s and %s."
            % (summary["total_lines"],
               plural(summary["failed_logins"], "failed login"),
               plural(summary["successful_logins"], "successful login")))
    if not findings:
        sentences.append(
            "No suspicious activity was found in this log.")
        return {
            "text": " ".join(sentences),
            "next_steps": [
                "No action is needed from this log, but keep "
                "monitoring it -- an attack can start at any time.",
            ],
        }

    sentences.append(
        "The most serious finding is: %s." % high[0]["title"]
        if high else "The most serious finding is: %s."
        % medium[0]["title"])
    top_ip = risk_scores["ips"][0] if risk_scores["ips"] else None
    if top_ip:
        sentences.append(
            "The highest-risk IP is %s (risk score %d/100): %s."
            % (top_ip["ip"], top_ip["score"],
               "; ".join(top_ip["reasons"][:2])))
    compromised = sorted({f["evidence"]["user"]
                          for f in findings
                          if f["id"].startswith("SUCCESS-AFTER-FAILURES")})
    if compromised:
        sentences.append(
            "Accounts that may be compromised: %s."
            % ", ".join("'%s'" % user for user in compromised))
    extras = []
    new_users = [f["evidence"]["new_user"] for f in findings
                 if f["id"].startswith("NEW-USER")]
    if new_users:
        extras.append("a new user account (%s)"
                      % ", ".join("'%s'" % u for u in new_users))
    passwd_users = [f["evidence"]["user"] for f in findings
                    if f["id"].startswith("PASSWD-CHANGE")]
    if passwd_users:
        extras.append("a password change for %s"
                      % ", ".join("'%s'" % u for u in passwd_users))
    pubkey_users = [f["evidence"]["user"] for f in findings
                    if f["id"].startswith("FIRST-PUBLICKEY")]
    if pubkey_users:
        extras.append("a new SSH key login for %s"
                      % ", ".join("'%s'" % u for u in pubkey_users))
    cron_users = [f["evidence"]["user"] for f in findings
                  if f["id"].startswith("CRONTAB-CHANGE")]
    if cron_users:
        extras.append("a cron job change for %s"
                      % ", ".join("'%s'" % u for u in cron_users))
    stopped = [f["evidence"]["service"] for f in findings
               if f["id"].startswith("SERVICE-STOP")]
    if stopped:
        extras.append("%d security service(s) stopped (%s)"
                      % (len(stopped), ", ".join(sorted(set(stopped)))))
    new_ip_users = [f["evidence"]["user"] for f in findings
                    if f["id"].startswith("FIRST-SEEN-IP")]
    if new_ip_users:
        extras.append("a login from a new IP for %s"
                      % ", ".join("'%s'" % u for u in new_ip_users))
    sudo_users = [f["evidence"]["user"] for f in findings
                  if f["id"].startswith("SUDO-FAILURES")]
    if sudo_users:
        extras.append("failed sudo attempts by %s"
                      % ", ".join("'%s'" % u for u in sudo_users))
    spray_users = [f["evidence"]["user"] for f in findings
                   if f["id"].startswith("SPRAY-USER")]
    spray_ips = [f["evidence"]["ip"] for f in findings
                 if f["id"].startswith("SPRAY-IP")]
    if spray_users:
        extras.append("password spraying against %s"
                      % ", ".join("'%s'" % u for u in spray_users))
    if spray_ips:
        extras.append("password spraying from %s" % ", ".join(spray_ips))
    locked_users = [f["evidence"]["user"] for f in findings
                    if f["id"].startswith("ACCOUNT-LOCKOUT")]
    if locked_users:
        extras.append("account lockout(s) for %s"
                      % ", ".join("'%s'" % u for u in locked_users))
    multi_users = [f["evidence"]["user"] for f in findings
                   if f["id"].startswith("MULTI-IP-LOGIN")]
    if multi_users:
        extras.append("logins from several IPs for %s"
                      % ", ".join("'%s'" % u for u in multi_users))
    if extras:
        sentences.append("Also seen: %s." % ", ".join(extras))

    next_steps = []
    high_ips = sorted({f["evidence"]["ip"] for f in findings
                       if f["severity"] == "High"
                       and "ip" in f["evidence"]})
    if high_ips:
        next_steps.append(
            "Block %s at the firewall and check fail2ban or an "
            "equivalent is running." % ", ".join(high_ips))
    if compromised:
        next_steps.append(
            "Reset the passwords for %s, end their sessions, and "
            "review what they did after login."
            % ", ".join("'%s'" % user for user in compromised))
    if pubkey_users:
        next_steps.append(
            "Check ~/.ssh/authorized_keys for %s and remove any key "
            "nobody recognises."
            % ", ".join("'%s'" % u for u in pubkey_users))
    if new_users:
        next_steps.append(
            "Verify the new account %s was created by an authorised "
            "admin; disable it if not."
            % ", ".join("'%s'" % u for u in new_users))
    if cron_users:
        next_steps.append(
            "Inspect the cron jobs for %s and remove anything "
            "unrecognised."
            % ", ".join("'%s'" % u for u in cron_users))
    if stopped:
        next_steps.append(
            "Restart %s and find out who stopped them."
            % ", ".join(sorted(set(stopped))))
    if sudo_users or new_ip_users:
        who = sorted(set(sudo_users + new_ip_users))
        next_steps.append(
            "Ask %s whether the sudo attempts and the logins from "
            "new IPs were really theirs."
            % ", ".join("'%s'" % u for u in who))
    if spray_users or spray_ips:
        spray_block = sorted(set(
            spray_ips + [ip for f in findings
                         if f["id"].startswith("SPRAY-USER")
                         for ip in f["evidence"]["source_ips"]]))
        next_steps.append(
            "Block the spraying IPs (%s) and turn on rate-limiting "
            "or fail2ban so slow guesses get blocked too."
            % ", ".join(spray_block))
    if locked_users:
        next_steps.append(
            "Account %s was locked out after repeated failures -- "
            "reset its password and check which IPs tried it."
            % ", ".join("'%s'" % u for u in locked_users))
    if multi_users:
        next_steps.append(
            "Confirm with %s whether the logins from several IPs "
            "were theirs; if not, reset the password at once."
            % ", ".join("'%s'" % u for u in multi_users))
    next_steps.append(
        "Keep this report with the incident ticket and hand the "
        "attacking IPs to your senior analyst or, if a crime is "
        "suspected, to the cybercrime authorities with the log file.")
    return {"text": " ".join(sentences), "next_steps": next_steps}


def analyse(events, stats):
    """Run every detection and assemble the full result."""
    brute = detect_brute_force(events)
    success_after = detect_success_after_failures(events)
    high_ips = {f["evidence"]["ip"] for f in brute + success_after
                if f["severity"] == "High"}
    compromised_users = {f["evidence"]["user"] for f in success_after}

    findings = []
    findings += brute
    findings += success_after
    findings += detect_odd_hour_logins(events)
    findings += detect_unknown_users(events)
    findings += detect_sudo_failures(events)
    findings += detect_new_users(events)
    findings += detect_password_changes(events, compromised_users)
    findings += detect_first_publickey(events, high_ips)
    findings += detect_crontab_changes(events)
    findings += detect_service_events(events)
    findings += detect_first_seen_ip(events)
    brute_ips = {f["evidence"]["ip"] for f in brute
                 if f["severity"] == "High"}
    findings += detect_password_spraying(events, brute_ips)
    findings += detect_account_lockouts(events)
    findings += detect_multi_ip_logins(events)
    severity_order = {"High": 0, "Medium": 1, "Low": 2}
    findings.sort(key=lambda f: (severity_order[f["severity"]], f["id"]))

    risk_scores = compute_risk_scores(events, findings)
    timeline = build_timeline(events, findings)

    timed = [e["time"] for e in events if e["time"] is not None]
    unique_ips = sorted({e["ip"] for e in events
                         if e["kind"] in ("failed", "accepted")})
    unique_users = sorted({e["user"] for e in events
                           if e["kind"] in ("failed", "accepted")})
    summary = {
        "total_lines": stats["total_lines"],
        "failed_logins": stats["failed"],
        "successful_logins": stats["accepted"],
        "invalid_user_notices": stats["invalid_user_notices"],
        "other_timestamped_lines": stats["other_timestamped_lines"],
        "unparsed_lines": stats["unparsed"],
        "sudo_failures": stats["sudo_failures"],
        "sudo_success": stats["sudo_success"],
        "new_user_accounts": stats["new_users"],
        "password_changes": stats["password_changes"],
        "crontab_changes": stats["crontab_changes"],
        "service_stops": stats["service_stops"],
        "service_starts": stats["service_starts"],
        "account_lockouts": stats["account_lockouts"],
        "unique_source_ips": len(unique_ips),
        "unique_users": len(unique_users),
        "first_event": (min(timed).isoformat(timespec="seconds")
                        if timed else None),
        "last_event": (max(timed).isoformat(timespec="seconds")
                       if timed else None),
        "findings_high": sum(1 for f in findings if f["severity"] == "High"),
        "findings_medium": sum(1 for f in findings
                               if f["severity"] == "Medium"),
        "findings_low": sum(1 for f in findings if f["severity"] == "Low"),
        "findings_total": len(findings),
    }
    result = {
        "summary": summary,
        "top_attacking_ips": build_top_ips(events),
        "top_targeted_users": build_top_users(events),
        "risk_scores": risk_scores,
        "timeline": timeline,
        "findings": findings,
    }
    result["executive_summary"] = build_executive_summary(
        result, findings, risk_scores)
    return result

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def now_iso():
    """Current local time as an ISO-8601 string with timezone offset."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def now_utc_iso():
    """Current UTC time as an ISO-8601 string (for the JSON report)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mitre_tag(finding):
    """MITRE technique IDs for a finding, e.g. '[T1110.001]'."""
    techniques = finding.get("mitre") or []
    if not techniques:
        return ""
    return "[%s] " % ",".join(techniques)


def print_summary(result, source, mode, paint):
    """Print the terminal summary: counts, top IPs, findings."""
    summary = result["summary"]
    print()
    print(paint("SocHawk -- SOC Log Analyzer", "bold"))
    print(paint("=" * 30, "bold"))
    print("Source: %s" % source)
    if mode == "demo":
        print(paint("[i] Demo mode -- built-in sample log with planted "
                    "attacks, not a real server.", "yellow"))
    print()
    print(paint("EXECUTIVE SUMMARY", "cyan"))
    print("  %s" % result["executive_summary"]["text"])
    print()
    print(paint("SUMMARY", "cyan"))
    print("  Total lines read:        %d" % summary["total_lines"])
    print("  Failed logins:           %d" % summary["failed_logins"])
    print("  Successful logins:       %d" % summary["successful_logins"])
    print("  Invalid-user notices:    %d" % summary["invalid_user_notices"])
    print("  Other timestamped lines: %d" % summary["other_timestamped_lines"])
    print("  Unparsed lines:          %d" % summary["unparsed_lines"])
    print("  Failed sudo attempts:    %d" % summary["sudo_failures"])
    print("  New user accounts:       %d" % summary["new_user_accounts"])
    print("  Password changes:        %d" % summary["password_changes"])
    print("  Cron job changes:        %d" % summary["crontab_changes"])
    print("  Security services stopped: %d" % summary["service_stops"])
    print("  Account lockouts:          %d" % summary["account_lockouts"])
    print("  Unique source IPs:       %d" % summary["unique_source_ips"])
    print("  Unique users:            %d" % summary["unique_users"])
    if summary["first_event"]:
        print("  Time range: %s to %s" % (
            summary["first_event"], summary["last_event"]))
    print("  Findings: %d High, %d Medium, %d Low" % (
        summary["findings_high"], summary["findings_medium"],
        summary["findings_low"]))

    print()
    print(paint("TOP ATTACKING IPs (by failed logins)", "cyan"))
    if not result["top_attacking_ips"]:
        print("  No failed logins found.")
    else:
        print("  %-18s %7s %9s %9s" % ("IP", "Failed", "Accepted", "Bad user"))
        print("  %-18s %7s %9s %9s" % ("-" * 18, "-" * 7, "-" * 9, "-" * 9))
        for row in result["top_attacking_ips"]:
            print("  %-18s %7d %9d %9d" % (
                row["ip"], row["failed"], row["accepted"],
                row["invalid_user_attempts"]))

    print()
    print(paint("MOST TARGETED USERS (by failed logins)", "cyan"))
    if not result["top_targeted_users"]:
        print("  No failed logins found.")
    else:
        for row in result["top_targeted_users"]:
            print("  %-18s %d failed login(s)" % (row["user"], row["failed"]))

    print()
    print(paint("RISK SCORES (0-100, from the evidence in this log)", "cyan"))
    ip_scores = result["risk_scores"]["ips"]
    if not ip_scores:
        print("  No IPs to score.")
    else:
        print("  IPs:")
        for row in ip_scores:
            print("  %-18s %3d/100  %s" % (
                row["ip"], row["score"], "; ".join(row["reasons"])))
    user_scores = result["risk_scores"]["users"]
    if user_scores:
        print("  Users:")
        for row in user_scores:
            print("  %-18s %3d/100  %s" % (
                row["user"], row["score"], "; ".join(row["reasons"])))

    print()
    print(paint("FINDINGS", "cyan"))
    if not result["findings"]:
        print(paint("  No suspicious activity found in this log.", "green"))
    for finding in result["findings"]:
        colour = SEVERITY_COLOUR[finding["severity"]]
        print(paint("  [%s] %s%s" % (finding["severity"],
                                     mitre_tag(finding), finding["title"]),
                    colour))
        print("        %s" % finding["detail"])

    print()
    print(paint("TIMELINE (key events behind the findings)", "cyan"))
    if not result["timeline"]:
        print("  No key events.")
    for entry in result["timeline"]:
        print("  %s  %-19s %s" % (
            entry["time"][11:19], entry["label"], entry["text"]))
    print()


def build_text_report(result, source, mode):
    """Build the plain-text incident report."""
    summary = result["summary"]
    lines = []
    lines.append("SocHawk -- SOC Log Analyzer: Incident Report")
    lines.append("=" * 46)
    lines.append("Generated at: %s" % now_iso())
    lines.append("Source: %s" % source)
    lines.append("Mode: %s" % mode)
    lines.append("Tool: SocHawk %s (%s)" % (VERSION, GITHUB))
    lines.append("")
    lines.append("Executive summary")
    lines.append("-----------------")
    lines.append(result["executive_summary"]["text"])
    lines.append("")
    lines.append("Summary")
    lines.append("-------")
    lines.append("Total lines read:        %d" % summary["total_lines"])
    lines.append("Failed logins:           %d" % summary["failed_logins"])
    lines.append("Successful logins:       %d" % summary["successful_logins"])
    lines.append("Invalid-user notices:    %d" % summary["invalid_user_notices"])
    lines.append("Other timestamped lines: %d" % summary["other_timestamped_lines"])
    lines.append("Unparsed lines:          %d" % summary["unparsed_lines"])
    lines.append("Failed sudo attempts:    %d" % summary["sudo_failures"])
    lines.append("New user accounts:       %d" % summary["new_user_accounts"])
    lines.append("Password changes:        %d" % summary["password_changes"])
    lines.append("Cron job changes:        %d" % summary["crontab_changes"])
    lines.append("Security services stopped: %d" % summary["service_stops"])
    lines.append("Account lockouts:          %d" % summary["account_lockouts"])
    lines.append("Unique source IPs:       %d" % summary["unique_source_ips"])
    lines.append("Unique users:            %d" % summary["unique_users"])
    if summary["first_event"]:
        lines.append("Time range: %s to %s" % (
            summary["first_event"], summary["last_event"]))
    lines.append("Findings: %d High, %d Medium, %d Low" % (
        summary["findings_high"], summary["findings_medium"],
        summary["findings_low"]))
    lines.append("")
    lines.append("Top attacking IPs (by failed logins)")
    lines.append("------------------------------------")
    if not result["top_attacking_ips"]:
        lines.append("No failed logins found.")
    else:
        lines.append("%-18s %7s %9s %9s" % ("IP", "Failed", "Accepted", "Bad user"))
        for row in result["top_attacking_ips"]:
            lines.append("%-18s %7d %9d %9d" % (
                row["ip"], row["failed"], row["accepted"],
                row["invalid_user_attempts"]))
    lines.append("")
    lines.append("Most targeted users (by failed logins)")
    lines.append("--------------------------------------")
    if not result["top_targeted_users"]:
        lines.append("No failed logins found.")
    else:
        for row in result["top_targeted_users"]:
            lines.append("%-18s %d failed login(s)" % (
                row["user"], row["failed"]))
    lines.append("")
    lines.append("Risk scores (0-100, from the evidence in this log)")
    lines.append("---------------------------------------------------")
    ip_scores = result["risk_scores"]["ips"]
    if not ip_scores:
        lines.append("No IPs to score.")
    else:
        lines.append("IPs:")
        for row in ip_scores:
            lines.append("%-18s %3d/100  %s" % (
                row["ip"], row["score"], "; ".join(row["reasons"])))
    user_scores = result["risk_scores"]["users"]
    if user_scores:
        lines.append("Users:")
        for row in user_scores:
            lines.append("%-18s %3d/100  %s" % (
                row["user"], row["score"], "; ".join(row["reasons"])))
    lines.append("")
    lines.append("Findings")
    lines.append("--------")
    if not result["findings"]:
        lines.append("No suspicious activity found in this log.")
    for finding in result["findings"]:
        lines.append("[%s] %s%s" % (finding["severity"],
                                    mitre_tag(finding), finding["title"]))
        lines.append("  %s" % finding["detail"])
        lines.append("")
    lines.append("Timeline (key events behind the findings)")
    lines.append("-----------------------------------------")
    if not result["timeline"]:
        lines.append("No key events.")
    for entry in result["timeline"]:
        lines.append("%s  %-19s %s" % (
            entry["time"][11:19], entry["label"], entry["text"]))
    lines.append("")
    lines.append("Recommended next steps")
    lines.append("----------------------")
    for number, step in enumerate(
            result["executive_summary"]["next_steps"], start=1):
        lines.append("%d. %s" % (number, step))
    lines.append("")
    lines.append(
        "Note: SocHawk reads login and security lines only. It does not "
        "prove an attacker succeeded beyond the accepted logins shown "
        "above, and it cannot see attacks that left no lines in this log "
        "file. Risk scores are computed from this log only -- a low "
        "score means little evidence in this log, not that the IP or "
        "user is safe. A 'first SSH-key login' means a key was used for "
        "the first time in this log; it does not monitor the "
        "authorized_keys file itself.")
    return "\n".join(lines) + "\n"


def build_json_report(result, source, mode):
    """Build the machine-readable JSON report."""
    return {
        "tool": "SocHawk",
        "version": VERSION,
        "generated_at": now_utc_iso(),
        "mode": mode,
        "source": source,
        "executive_summary": result["executive_summary"],
        "summary": result["summary"],
        "top_attacking_ips": result["top_attacking_ips"],
        "top_targeted_users": result["top_targeted_users"],
        "risk_scores": result["risk_scores"],
        "timeline": result["timeline"],
        "findings": result["findings"],
    }


def build_html_report(result, source, mode):
    """Build a self-contained HTML incident report.

    One file, inline CSS, no JavaScript, no internet needed -- open it
    in any browser. All log-derived text is HTML-escaped, so a
    username or IP in the log can never break the page or inject
    markup.
    """
    summary = result["summary"]
    esc = html.escape
    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append("<html lang=\"en\">")
    parts.append("<head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, "
                 "initial-scale=1\">")
    parts.append("<title>SocHawk incident report</title>")
    parts.append("<style>")
    parts.append("body{font-family:system-ui,Arial,sans-serif;margin:2em "
                 "auto;max-width:900px;padding:0 1em;color:#222;"
                 "background:#fff;line-height:1.5}")
    parts.append("h1{font-size:1.6em}h2{border-bottom:2px solid #ddd;"
                 "padding-bottom:.2em}")
    parts.append(".meta{color:#555}")
    parts.append(".high{color:#b00020;font-weight:700}"
                 ".medium{color:#8a6d00;font-weight:700}"
                 ".low{color:#0b7285;font-weight:700}")
    parts.append(".badge{display:inline-block;padding:0 .4em;"
                 "border-radius:4px;color:#fff;font-size:.85em}")
    parts.append(".badge.high{background:#b00020}"
                 ".badge.medium{background:#8a6d00}"
                 ".badge.low{background:#0b7285}")
    parts.append("table{border-collapse:collapse;width:100%;margin:.5em 0}")
    parts.append("th,td{border:1px solid #ccc;padding:.35em .6em;"
                 "text-align:left;vertical-align:top}")
    parts.append("th{background:#f0f0f0}")
    parts.append(".finding{border:1px solid #ddd;border-left:5px solid "
                 "#999;padding:.6em .8em;margin:.6em 0}")
    parts.append(".finding.high{border-left-color:#b00020}"
                 ".finding.medium{border-left-color:#8a6d00}"
                 ".finding.low{border-left-color:#0b7285}")
    parts.append(".finding p{margin:.3em 0}")
    parts.append("code{background:#f0f0f0;padding:0 .3em}")
    parts.append("</style></head><body>")
    parts.append("<h1>SocHawk &mdash; SOC Log Analyzer: Incident Report</h1>")
    parts.append("<p class=\"meta\">Generated at %s &middot; Source: %s "
                 "&middot; Mode: %s &middot; Tool: SocHawk %s</p>"
                 % (esc(now_iso()), esc(source), esc(mode), VERSION))
    parts.append("<h2>Executive summary</h2>")
    parts.append("<p>%s</p>" % esc(result["executive_summary"]["text"]))
    parts.append("<h2>Recommended next steps</h2><ol>")
    for step in result["executive_summary"]["next_steps"]:
        parts.append("<li>%s</li>" % esc(step))
    parts.append("</ol>")
    parts.append("<h2>Summary</h2><table>")
    rows = [
        ("Total lines read", summary["total_lines"]),
        ("Failed logins", summary["failed_logins"]),
        ("Successful logins", summary["successful_logins"]),
        ("Invalid-user notices", summary["invalid_user_notices"]),
        ("Other timestamped lines", summary["other_timestamped_lines"]),
        ("Unparsed lines", summary["unparsed_lines"]),
        ("Failed sudo attempts", summary["sudo_failures"]),
        ("New user accounts", summary["new_user_accounts"]),
        ("Password changes", summary["password_changes"]),
        ("Cron job changes", summary["crontab_changes"]),
        ("Security services stopped", summary["service_stops"]),
        ("Account lockouts", summary["account_lockouts"]),
        ("Unique source IPs", summary["unique_source_ips"]),
        ("Unique users", summary["unique_users"]),
        ("Findings", "%d High, %d Medium, %d Low" % (
            summary["findings_high"], summary["findings_medium"],
            summary["findings_low"])),
    ]
    if summary["first_event"]:
        rows.append(("Time range", "%s to %s" % (
            summary["first_event"], summary["last_event"])))
    for label, value in rows:
        parts.append("<tr><th>%s</th><td>%s</td></tr>"
                     % (esc(label), esc(str(value))))
    parts.append("</table>")
    parts.append("<h2>Top attacking IPs (by failed logins)</h2>")
    if not result["top_attacking_ips"]:
        parts.append("<p>No failed logins found.</p>")
    else:
        parts.append("<table><tr><th>IP</th><th>Failed</th>"
                     "<th>Accepted</th><th>Bad user</th></tr>")
        for row in result["top_attacking_ips"]:
            parts.append("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td>"
                         "</tr>" % (esc(row["ip"]), row["failed"],
                                    row["accepted"],
                                    row["invalid_user_attempts"]))
        parts.append("</table>")
    parts.append("<h2>Risk scores (0&ndash;100, from the evidence in "
                 "this log)</h2>")
    for label, rows_key in (("IPs", "ips"), ("Users", "users")):
        rows = result["risk_scores"][rows_key]
        if not rows:
            continue
        parts.append("<h3>%s</h3><table><tr><th>%s</th><th>Score</th>"
                     "<th>Reasons</th></tr>" % (label, label[:-1]))
        for row in rows:
            key = row["ip"] if rows_key == "ips" else row["user"]
            parts.append("<tr><td>%s</td><td>%d/100</td><td>%s</td></tr>"
                         % (esc(key), row["score"],
                            esc("; ".join(row["reasons"]))))
        parts.append("</table>")
    parts.append("<h2>Findings (%d)</h2>" % len(result["findings"]))
    if not result["findings"]:
        parts.append("<p>No suspicious activity found in this log.</p>")
    for finding in result["findings"]:
        sev = finding["severity"].lower()
        parts.append("<div class=\"finding %s\">" % sev)
        parts.append("<p><span class=\"badge %s\">%s</span> %s%s</p>"
                     % (sev, esc(finding["severity"]),
                        esc(mitre_tag(finding)),
                        esc(finding["title"])))
        parts.append("<p>%s</p>" % esc(finding["detail"]))
        parts.append("</div>")
    parts.append("<h2>Timeline (key events behind the findings)</h2>")
    if not result["timeline"]:
        parts.append("<p>No key events.</p>")
    else:
        parts.append("<table><tr><th>Time</th><th>Event</th>"
                     "<th>Detail</th></tr>")
        for entry in result["timeline"]:
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                         % (esc(entry["time"][11:19]),
                            esc(entry["label"]), esc(entry["text"])))
        parts.append("</table>")
    parts.append("<hr><p class=\"meta\">Note: SocHawk reads login and "
                 "security lines only. It does not prove an attacker "
                 "succeeded beyond the accepted logins shown above, and "
                 "it cannot see attacks that left no lines in this log "
                 "file. Risk scores are computed from this log only "
                 "&mdash; a low score means little evidence in this "
                 "log, not that the IP or user is safe.</p>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def build_parser():
    """Command-line options."""
    parser = argparse.ArgumentParser(
        prog="sochawk",
        description=(
            "SocHawk -- SOC log analyzer (read-only, fully offline).\n"
            "\n"
            "Example: python3 sochawk.py --demo\n"
            "\n"
            "Reads a Linux auth.log / syslog file and flags brute-force "
            "logins, password spraying, logins after failures, odd-hour "
            "logins, failed sudo attempts, new accounts, password "
            "changes, SSH-key logins, cron changes, service stops, "
            "account lockouts and multi-IP logins. Adds risk scores "
            "(0-100), MITRE ATT&CK mapping, a timeline and a "
            "plain-English summary."
        ),
        epilog=(
            "Examples:\n"
            "  python3 sochawk.py --demo\n"
            "  python3 sochawk.py /var/log/auth.log\n"
            "  python3 sochawk.py auth.log --json\n"
            "  python3 sochawk.py auth.log -o report.txt\n"
            "  python3 sochawk.py auth.log --json -o report.json\n"
            "  python3 sochawk.py auth.log --html report.html\n"
            "  python3 sochawk.py auth.log --config sochawk.conf\n"
            "\n"
            "Exit codes: 0 = no Medium or High findings; 1 = one or more "
            "Medium/High findings; 2 = usage error (missing file, ...)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("logfile", nargs="?",
                        help="auth.log / syslog file to analyse")
    parser.add_argument("--demo", action="store_true",
                        help="analyse the built-in sample log with planted "
                             "attacks (no file needed)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output instead of text")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="save the report to this file (text, or JSON "
                             "with --json)")
    parser.add_argument("--html", metavar="FILE",
                        help="also save a self-contained HTML report to "
                             "this file")
    parser.add_argument("--config", metavar="FILE",
                        help="optional INI config file with threshold "
                             "overrides (see sochawk.conf)")
    parser.add_argument("--no-color", action="store_true",
                        help="disable coloured terminal output")
    parser.add_argument("--version", action="version",
                        version="SocHawk %s" % VERSION)
    return parser


def main(argv=None):
    """Run the SocHawk command-line tool."""
    parser = build_parser()
    args = parser.parse_args(argv)

    use_color = (
        sys.stdout.isatty()
        and not args.no_color
        and os.environ.get("NO_COLOR") is None
    )
    paint = make_paint(use_color)

    if args.logfile and args.demo:
        parser.error("give either a log file or --demo, not both")
    if not args.logfile and not args.demo:
        parser.error("give a log file to analyse, or --demo")

    if args.config:
        try:
            load_config(args.config)
        except (OSError, ValueError) as exc:
            print(paint("error: %s" % exc, "red"), file=sys.stderr)
            return 2

    mode = "demo" if args.demo else "file"
    if args.demo:
        source = "built-in demo log"
        lines = DEMO_LOG.splitlines()
    else:
        source = args.logfile
        try:
            with open(args.logfile, "r", encoding="utf-8",
                      errors="replace") as handle:
                lines = handle.read().splitlines()
        except FileNotFoundError:
            print(paint("error: file not found: %s" % args.logfile, "red"),
                  file=sys.stderr)
            return 2
        except OSError as exc:
            print(paint("error: cannot read %s: %s" % (args.logfile, exc),
                        "red"), file=sys.stderr)
            return 2
        if not lines:
            print(paint("error: no lines found in %s" % args.logfile, "red"),
                  file=sys.stderr)
            return 2

    events, stats = parse_log(lines)
    result = analyse(events, stats)

    if args.json:
        payload = build_json_report(result, source, mode)
        text = json.dumps(payload, indent=2)
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(text + "\n")
            except OSError as exc:
                print(paint("error: cannot write %s: %s" % (args.output, exc),
                            "red"), file=sys.stderr)
                return 2
            print(paint("JSON report saved to %s" % args.output, "green"))
        else:
            print(text)
    else:
        print_summary(result, source, mode, paint)
        if args.output:
            report = build_text_report(result, source, mode)
            try:
                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(report)
            except OSError as exc:
                print(paint("error: cannot write %s: %s" % (args.output, exc),
                            "red"), file=sys.stderr)
                return 2
            print(paint("Report saved to %s" % args.output, "green"))

    if args.html:
        report = build_html_report(result, source, mode)
        try:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(report)
        except OSError as exc:
            print(paint("error: cannot write %s: %s" % (args.html, exc),
                        "red"), file=sys.stderr)
            return 2
        print(paint("HTML report saved to %s" % args.html, "green"))

    summary = result["summary"]
    if summary["findings_high"] or summary["findings_medium"]:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
