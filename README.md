# SocHawk — SOC Log Analyzer

SocHawk reads a Linux `auth.log` / syslog file and answers the first
questions a SOC analyst asks after an incident: who tried to break in,
did anyone get in, and when did it happen?

It is a defensive, blue-team tool for your own servers and lab machines
only — point it at logs you own or have permission to review. It is
read-only: it never changes the log file, never connects to anything,
and works fully offline. Python standard library only, no installs.

## Quick Start (3 steps)

```bash
# 1. Get it
git clone https://github.com/cyber-site783/sochawk.git
cd sochawk

# 2. Try the demo (built-in sample log with planted attacks)
python3 sochawk.py --demo

# 3. Run it on your own log
python3 sochawk.py /var/log/auth.log
```

Python 3.8 or newer. No packages to install, no accounts, no setup.
Everything else (`--json`, `--html`, `--config`, the test suite) is
optional — the tool works perfectly with no config at all.

## What's new in v2.0.0

- **More detection rules:** failed sudo attempts, new user accounts
  (`useradd`), password changes, first SSH-key logins (a new key may
  have been added to `~/.ssh/authorized_keys`), cron job changes,
  security-service stops and restarts, and first logins from an IP
  never seen before for that user.
- **Password-spraying detection** (MITRE T1110.003): one username
  tried from 3+ IPs, or one IP slowly trying 8+ usernames below
  brute-force speed.
- **Account-lockout detection:** pam_faillock lines and sshd's
  "account is locked" lines.
- **Multi-IP login detection:** one user logging in from 3+ IPs
  within 60 minutes (possible stolen credentials).
- **Risk scores (0–100)** for every attacking IP and every targeted
  user, computed only from the evidence in the log, with the reasons
  that built each score shown next to it.
- **MITRE ATT&CK mapping** on every finding (for example brute force
  = T1110.001, valid accounts = T1078, password spraying = T1110.003,
  SSH authorized keys = T1098.004).
- **Timeline:** a chronological list of the key events behind the
  findings.
- **Executive summary:** a plain-English "what happened, what to do
  next" generated only from the actual findings — never invented.
- **HTML incident report** (`--html`): one self-contained file,
  inline CSS, no JavaScript, works fully offline.
- **Config file** (`--config`, see `sochawk.conf`): threshold
  overrides only — the defaults are sensible on their own.
- **Test suite** (`tests/test_sochawk.py`, Python standard library
  `unittest` only). Run it with `bash tests/run_tests.sh`.

The "AI-assisted" parts are honest, rule-based analysis: risk scores
computed from the evidence, and summaries generated from the findings
themselves. There is no model, no internet and no guessing — if the
log does not show something, SocHawk does not claim it.

## What it detects

| Finding | Rule | Severity | MITRE |
|---|---|---|---|
| Brute-force login attempts | 5+ failed logins from one IP within 10 minutes | High | T1110.001 |
| Successful login after many failures | Accepted login after 5+ failures from the same IP in the last 60 minutes | High | T1078 |
| Successful login after some failures | Accepted login after 3–4 failures from the same IP in the last 60 minutes | Medium | T1078 |
| Odd-hour login | Successful login between 00:00 and 05:00 | Medium | T1078 |
| Unknown-user probing | Failed logins for usernames that do not exist (5+ attempts = Medium, fewer = Low) | Medium / Low | T1110.001 |
| Password spraying (one user, many IPs) | One username failed from 3+ IPs (6+ failures total) | Medium | T1110.003 |
| Password spraying (one IP, many users) | One IP slowly tried 8+ usernames (8+ failures, no 10-minute burst of 5) | Medium | T1110.003 |
| Account lockout | pam_faillock "account temporarily locked" or sshd "not allowed because account is locked" | Medium | T1110.001 |
| Multi-IP login | One user logged in from 3+ IPs within 60 minutes | Medium | T1078 |
| Failed sudo attempts | 3+ failed sudo attempts by one user = High, 1–2 = Medium | High / Medium | T1548.003 |
| New user account created | `useradd` line for a new account | Medium | T1136 |
| Password changed | `passwd` change; High when the account logged in after many failures earlier in the same log | High / Medium | T1098 |
| First SSH-key login | User who used passwords before logs in with a key for the first time; High when the source IP already has High findings | High / Medium | T1098.004 |
| Cron job changed | `crontab` REPLACE / INSTALL / DELETE | Medium | T1053.003 |
| Security service stopped | `systemd` stop of sshd, fail2ban, ufw, firewalld, auditd, suricata, rsyslog or cron | High | T1562.001 |
| Security service restarted | Same security service stopped, then started again in the same log | Medium | T1562.001 |
| First login from a new IP | User logs in from an IP they never used before in this log (and they had logged in from another IP before) | Medium | T1078 |

It also prints the top attacking IPs (failed / accepted / invalid-user
counts), the most targeted usernames, risk scores, a timeline, and a
counts summary (total lines, failed vs successful logins, failed sudo
attempts, new accounts, password and cron changes, service stops,
account lockouts, unique IPs, unique users, time range).

## Risk scores

Each IP and user gets a score from 0 to 100, built only from evidence
in the log. Points for an IP: brute force +40, login after failures
+30 (High) / +15 (Medium), odd-hour login +10, new IP or new SSH key
+15, probing unknown users +10, password spraying +25 (spraying IP)
or +15 (spraying source IP), account lockout +10, multi-IP login
+10, +1 per failed login (max +10). Points for a user: login after
failures +40 (High) / +20 (Medium), failed sudo attempts +20 (High)
/ +10 (Medium), password changed +15, new SSH key +15, new IP +15,
odd-hour login +10, account created +30, password spraying +25,
account locked +20, multi-IP login +20, +1 per failed login
(max +10). Scores are capped at 100. A low score does not mean
"safe" — it means this log shows little evidence about that IP or
user.

## Usage

```bash
python3 sochawk.py --demo                         # built-in sample log
python3 sochawk.py /var/log/auth.log              # analyse a real log
python3 sochawk.py auth.log --json                # JSON output
python3 sochawk.py auth.log -o report.txt         # save text report
python3 sochawk.py auth.log --json -o report.json # save JSON report
python3 sochawk.py auth.log --html report.html    # save HTML report
python3 sochawk.py auth.log --config sochawk.conf # custom thresholds
python3 sochawk.py --version
```

Try it first with the demo, or run the included script:

```bash
bash demo.sh
```

Exit codes: `0` = no Medium or High findings; `1` = one or more
Medium/High findings; `2` = usage error (missing file, ...).

The JSON report (`--json`) includes the executive summary, risk
scores (with reasons), the timeline and the MITRE technique ID on
every finding. The HTML report (`--html`) is the same report as one
self-contained file you can open in a browser or attach to a ticket.

## Config file (optional)

Copy `sochawk.conf` and pass it with `--config` to change the
numbers that trigger a finding — for example a lower brute-force
threshold on a quiet server, or different odd hours for a night
shift. Every value in the file is the built-in default, so deleting
the file changes nothing. A config file never changes what SocHawk
detects, only the thresholds. Bad values (unknown keys, non-integers,
an impossible odd-hours window) are rejected with a plain-English
error and exit code 2.

## Example logs

Three sample logs are in `examples/` — all planted data, all
addresses are documentation addresses (RFC 5737) or lab LAN
addresses, never real attackers:

| File | What it shows | Expected result |
|---|---|---|
| `sample-auth.log` | Brute force, login after failures, sudo, new user, SSH key, cron, service stops | 16 findings: 8 High, 8 Medium |
| `spray-attack.log` | Password spraying (one user from 5 IPs; one IP trying 9 usernames), an account lockout, one user logging in from 3 IPs | 6 findings: 0 High, 6 Medium |
| `clean-day.log` | A normal day: daytime logins, one successful sudo, normal cron | 0 findings, exit 0 |

The full text report (with recommended next steps) for the sample log
is in `examples/sample-report.txt` — it is the real output of running
the tool on `examples/sample-auth.log`.

## Example output

`python3 sochawk.py --demo` (built-in sample log with planted attacks):

```
SocHawk -- SOC Log Analyzer
==============================
Source: built-in demo log
[i] Demo mode -- built-in sample log with planted attacks, not a real server.

EXECUTIVE SUMMARY
  This log covers 45 lines from 01:12:03 to 13:10:00, with 18 failed logins and 7 successful logins from 5 source IPs. The most serious finding is: Brute-force login attempts from 198.51.100.23. The highest-risk IP is 203.0.113.45 (risk score 100/100): brute-force pattern (8 failed logins in 10 minutes); new SSH key used for the first time. Accounts that may be compromised: 'alice', 'root'. Also seen: a new user account ('eviluser'), a password change for 'root', a new SSH key login for 'root', a cron job change for 'root', 2 security service(s) stopped (fail2ban, sshd), a login from a new IP for 'zohaib', failed sudo attempts by 'zohaib'.

SUMMARY
  Total lines read:        45
  Failed logins:           18
  Successful logins:       7
  Invalid-user notices:    6
  Other timestamped lines: 6
  Unparsed lines:          0
  Failed sudo attempts:    4
  New user accounts:       1
  Password changes:        1
  Cron job changes:        1
  Security services stopped: 2
  Account lockouts:          0
  Unique source IPs:       5
  Unique users:            9
  Time range: 2026-12-08T01:12:03 to 2026-12-08T13:10:00
  Findings: 8 High, 8 Medium, 0 Low

TOP ATTACKING IPs (by failed logins)
  IP                  Failed  Accepted  Bad user
  ------------------ ------- --------- ---------
  203.0.113.45             8         2         0
  198.51.100.23            6         0         6
  192.168.56.20            3         2         0
  192.168.56.1             1         2         0

MOST TARGETED USERS (by failed logins)
  root               5 failed login(s)
  admin              3 failed login(s)
  alice              3 failed login(s)
  test               2 failed login(s)
  oracle             1 failed login(s)

RISK SCORES (0-100, from the evidence in this log)
  IPs:
  203.0.113.45       100/100  brute-force pattern (8 failed logins in 10 minutes); new SSH key used for the first time; account logged in after 8 failures; odd-hour login; 8 failed login(s) from this IP
  198.51.100.23       56/100  brute-force pattern (6 failed logins in 10 minutes); probing usernames that do not exist (6 attempts); 6 failed login(s) from this IP
  192.168.56.20       18/100  account logged in after 3 failures; 3 failed login(s) from this IP
  203.0.113.99        15/100  first login from this IP for this user
  192.168.56.1        11/100  odd-hour login; 1 failed login(s) from this IP
  Users:
  root               100/100  first SSH-key login (new key may have been added); password changed in this log; logged in after 8 failures; cron job changed (persistence); odd-hour login; 5 failed login(s) for this user
  zohaib              46/100  4 failed sudo attempts; first login from a new IP (203.0.113.99); odd-hour login; 1 failed login(s) for this user
  eviluser            30/100  account created during this log period
  alice               23/100  logged in after 3 failures; 3 failed login(s) for this user
  admin                3/100  3 failed login(s) for this user
  test                 2/100  2 failed login(s) for this user
  guest                1/100  1 failed login(s) for this user
  oracle               1/100  1 failed login(s) for this user
  postgres             1/100  1 failed login(s) for this user
  ubuntu               1/100  1 failed login(s) for this user

FINDINGS
  [High] [T1110.001] Brute-force login attempts from 198.51.100.23
        6 failed logins from 198.51.100.23 within 10 minutes (01:12:03 to 01:20:12). Total failed logins from this IP: 6.
  [High] [T1110.001] Brute-force login attempts from 203.0.113.45
        8 failed logins from 203.0.113.45 within 10 minutes (03:02:11 to 03:08:44). Total failed logins from this IP: 8.
  [High] [T1098.004] First SSH-key login for 'root' from 203.0.113.45
        User 'root' logged in with an SSH key for the first time in this log at 12:50:22 from 203.0.113.45 (earlier logins used a password). A new key may have been added to ~/.ssh/authorized_keys -- a classic persistence trick. Check the file and remove any key nobody recognises. The source IP already has High findings in this log.
  [High] [T1098] Password changed for 'root'
        The password for 'root' was changed by 'root' at 12:45:11. This account logged in after many failures earlier in this log, so treat the change as suspicious: confirm it was authorised and check what the account did afterwards.
  [High] [T1562.001] Security service stopped: fail2ban
        The fail2ban service (Fail2Ban Service) was stopped at 13:00:05. Stopping a security service is a classic defence-evasion move: find out who stopped it and why, and restart it.
  [High] [T1562.001] Security service stopped: sshd
        The sshd service (OpenBSD Secure Shell server) was stopped at 13:00:00. Stopping a security service is a classic defence-evasion move: find out who stopped it and why, and restart it.
  [High] [T1078] Successful login for 'root' after 8 failed attempts from 203.0.113.45
        User 'root' logged in successfully from 203.0.113.45 at 03:09:31 after 8 failed login attempts from the same IP in the previous 60 minutes. Treat the account as possibly compromised: change the password and check what the account did after login.
  [High] [T1548.003] Failed sudo attempts by 'zohaib'
        4 failed sudo attempt(s) by 'zohaib' (commands tried: /bin/bash, /bin/cat /etc/shadow). sudo grants root privileges, so repeated failures can be a privilege-escalation attempt. Ask the user whether the attempts were theirs.
  [Medium] [T1053.003] Cron job replaced for 'root'
        The crontab for 'root' was replaced at 12:55:00. Cron jobs are a classic persistence trick: inspect the cron entries for this user and remove anything unrecognised.
  [Medium] [T1078] First login for 'zohaib' from a new IP 203.0.113.99
        User 'zohaib' had only logged in from 192.168.56.1 before, and now logged in from 203.0.113.99 at 13:10:00. Confirm with the user whether this login was really theirs.
  [Medium] [T1136] New user account 'eviluser' created
        A new user account 'eviluser' (UID 1001) was created at 12:40:00. New accounts are a classic persistence trick: verify an authorised admin created it, and check what the account did after creation. If nobody recognises it, disable it.
  [Medium] [T1078] Odd-hour login for 'root' from 203.0.113.45
        1 successful login(s) for 'root' from 203.0.113.45 between 00:00 and 05:00 (at 03:09:31). Confirm with the user whether they really logged in at that hour.
  [Medium] [T1078] Odd-hour login for 'zohaib' from 192.168.56.1
        1 successful login(s) for 'zohaib' from 192.168.56.1 between 00:00 and 05:00 (at 02:47:19). Confirm with the user whether they really logged in at that hour.
  [Medium] [T1562.001] Security service restarted: sshd
        The sshd service was stopped at 13:00:00 and started again at 13:05:00. A restart after a stop can be an attacker covering their tracks -- check who stopped it and what ran while it was down.
  [Medium] [T1078] Successful login for 'alice' after 3 failed attempts from 192.168.56.20
        User 'alice' logged in successfully from 192.168.56.20 at 11:21:05 after 3 failed login attempts from the same IP in the previous 60 minutes. Treat the account as possibly compromised: change the password and check what the account did after login.
  [Medium] [T1110.001] Login attempts for 6 unknown user(s)
        6 failed login attempt(s) targeted usernames that do not exist on this system, from 1 IP(s): 198.51.100.23. Most tried: admin (1), test (1), oracle (1), postgres (1), guest (1).

TIMELINE (key events behind the findings)
  01:12:03  INVALID USER ATTEMPT Login attempt for unknown user 'admin' from 198.51.100.23
  01:12:03  FAILED LOGIN        Failed login for 'admin' from 198.51.100.23
  01:13:44  FAILED LOGIN        Failed login for 'test' from 198.51.100.23
  01:15:27  FAILED LOGIN        Failed login for 'oracle' from 198.51.100.23
  01:16:58  FAILED LOGIN        Failed login for 'postgres' from 198.51.100.23
  01:18:31  FAILED LOGIN        Failed login for 'guest' from 198.51.100.23
  01:20:12  FAILED LOGIN        Failed login for 'ubuntu' from 198.51.100.23
  02:47:19  ODD-HOUR LOGIN      Odd-hour login for 'zohaib' from 192.168.56.1
  03:02:11  FAILED LOGIN        Failed login for 'root' from 203.0.113.45
  03:03:05  FAILED LOGIN        Failed login for 'root' from 203.0.113.45
  03:04:47  FAILED LOGIN        Failed login for 'admin' from 203.0.113.45
  03:05:36  FAILED LOGIN        Failed login for 'test' from 203.0.113.45
  03:06:22  FAILED LOGIN        Failed login for 'root' from 203.0.113.45
  03:07:19  FAILED LOGIN        Failed login for 'admin' from 203.0.113.45
  03:08:44  FAILED LOGIN        Failed login for 'root' from 203.0.113.45
  03:09:31  LOGIN AFTER FAILURES Login for 'root' from 203.0.113.45 after several failures
  11:21:05  LOGIN AFTER FAILURES Login for 'alice' from 192.168.56.20 after several failures
  12:31:10  SUDO FAILURE        Failed sudo attempt by 'zohaib' (command: /bin/cat /etc/shadow)
  12:32:47  SUDO FAILURE        Failed sudo attempt by 'zohaib' (command: /bin/bash)
  12:40:00  NEW USER ACCOUNT    New user account 'eviluser' created (UID 1001)
  12:45:11  PASSWORD CHANGED    Password for 'root' changed by 'root'
  12:50:22  NEW SSH KEY LOGIN   First SSH-key login for 'root' from 203.0.113.45
  12:55:00  CRON JOB CHANGED    Crontab replaced for 'root'
  13:00:00  SERVICE STOPPED     Service stopped: sshd (OpenBSD Secure Shell server)
  13:00:05  SERVICE STOPPED     Service stopped: fail2ban (Fail2Ban Service)
  13:05:00  SERVICE STARTED     Service started: sshd (OpenBSD Secure Shell server)
  13:10:00  NEW IP LOGIN        First login for 'zohaib' from 203.0.113.99
```

## Tests

```bash
bash tests/run_tests.sh
# or: python3 -m unittest discover -s tests -v
```

50 tests cover the detections (including just-below-threshold negatives),
the new spraying / lockout / multi-IP rules, exit codes, JSON and HTML
output, config overrides and the rename. See `CONTRIBUTING.md` for how
to add a rule.

## What it reads

- Classic syslog timestamps: `Dec  8 03:14:22 host sshd[1234]: ...`
  (the year is assumed to be the current year).
- ISO-8601 timestamps: `2026-12-08T03:14:22` or `2026-12-08 03:14:22`.
- `sshd` lines: `Failed password for [invalid user] <user> from <IP>`,
  `Accepted password|publickey for <user> from <IP>`,
  `Invalid user <user> from <IP>`, `User <user> from <IP> not allowed
  because account is locked`.
- `pam_faillock` lines: `Consecutive login failures for user <user>
  account temporarily locked`.
- `sudo` lines: `user NOT in sudoers`, `N incorrect password attempts`,
  `pam_unix(sudo:auth): authentication failure`, and successful sudo
  commands (`TTY=... ; USER=... ; COMMAND=...`).
- `useradd` lines: `new user: name=<user>, UID=<n>`.
- `passwd` lines: `password for '<user>' changed by '<user>'`.
- `crontab` lines: `(user) REPLACE|INSTALL|DELETE (user)`.
- `systemd` lines: `Started|Stopped <service>` — only security
  services (sshd, fail2ban, ufw, firewalld, auditd, suricata, rsyslog,
  cron) are flagged.
- Any other timestamped line is counted as "other" and any line without
  a timestamp as "unparsed" — the tool never crashes on mixed logs.

## Honest limits

- SocHawk reads login and security lines only. It cannot see attacks
  that left no lines in the log file, and an "Accepted" line only proves
  a login happened — it does not prove what the account did afterwards.
- Classic syslog lines carry no year, so the tool assumes the current
  year. A log from a previous year will show this year's dates.
- "Odd hour" (00:00–05:00) is a rule of thumb, not proof of an attack —
  night-shift admins log in at 02:00 too. Always confirm with the user.
- A few failed logins followed by a success is usually just a mistyped
  password — the tool only flags 3 or more failures before a success.
- Brute force is counted per IP. A slow attack (fewer than 5 failures
  in 10 minutes) or an attack spread across many IPs will not trigger
  the brute-force finding — that is what the password-spraying rules
  are for, though a very slow spray (under 6 total failures, or under
  8 usernames from one IP) still stays below them.
- A password-spraying finding proves only the pattern in this log:
  the same username failed from several IPs, or one IP tried many
  usernames slowly. It does not prove the guesses came from one
  attacker — but that pattern is exactly what a SOC analyst checks
  first.
- A multi-IP login can be one person on a VPN that changes exit
  nodes, or a shared account. Confirm with the user before treating
  the password as stolen.
- An account lockout is the defence working, not a breach by itself
  — but it proves the account was hammered until the system locked
  it, so it is always worth checking.
- A new user account, a password change or a cron change is normal
  admin work as often as it is an attack — SocHawk flags them so the
  analyst can verify, not as proof of compromise. A password change is
  only High when the account logged in after many failures earlier in
  the same log.
- "First SSH-key login" means a key was used for the first time in
  this log. SocHawk does not watch the `authorized_keys` file
  itself — check the file on the server to confirm a key was added.
- "First login from a new IP" is relative to this log file only. If
  the log starts after the user's earlier logins, the first login in
  the file looks new. Use a longer log for a fair baseline.
- Risk scores are computed from this log only. A low score means
  little evidence in this log, not that the IP or user is safe.
- The demo log and the example logs are planted sample data, not real
  attacks. The attacker addresses in them (203.0.113.0/24,
  198.51.100.0/24, 192.0.2.0/24) are documentation addresses
  (RFC 5737) that belong to nobody.

## Files

```
sochawk.py                 the tool (Python standard library only)
sochawk.conf               example config file (optional)
README.md                  this file
CHANGELOG.md               version history
CONTRIBUTING.md            how to add a rule or run the tests
LICENSE                    MIT
.gitignore
demo.sh                    runs the demo and builds the sample report
tests/
  test_sochawk.py          50 tests (stdlib unittest only)
  run_tests.sh             test runner
examples/
  sample-auth.log          sample auth.log with planted attacks
  sample-report.txt        real report from the sample log
  spray-attack.log         password-spray example
  clean-day.log            a normal day, no findings
```

## Author

Muhammad Zohaib — https://github.com/cyber-site783

## License

MIT — see `LICENSE`.
