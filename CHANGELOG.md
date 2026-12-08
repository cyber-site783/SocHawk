# SocHawk changelog

## 2.0.0 — 2026-12-08 (first public release)

SocHawk 2.0.0 is the first public version. The tool was developed
under the name LogVigil, but that name was already used by other
GitHub projects (including two SOC log analyzers), so it was renamed
to SocHawk before its first upload. SocHawk was checked clean on
GitHub (0 repositories with that name) and Google (no tool or
project with that name).

### Added since 1.0.0

- **More detection rules:** failed sudo attempts, new user accounts
  (`useradd`), password changes, first SSH-key logins (a new key may
  have been added to `~/.ssh/authorized_keys`), cron job changes,
  security-service stops and restarts, and first logins from an IP
  never seen before for that user.
- **Password-spraying detection** (MITRE T1110.003): one username
  tried from 3+ IPs, or one IP slowly trying 8+ usernames below
  brute-force speed.
- **Account-lockout detection** (pam_faillock, "account is locked").
- **Multi-IP login detection:** one user logging in from 3+ IPs
  within 60 minutes (possible stolen credentials).
- **Risk scores (0–100)** for every attacking IP and every targeted
  user, computed only from the evidence in the log, with the reasons
  that built each score shown next to it.
- **MITRE ATT&CK mapping** on every finding.
- **Timeline:** a chronological list of the key events behind the
  findings.
- **Executive summary:** a plain-English "what happened, what to do
  next" generated only from the actual findings — never invented.
- **Self-contained HTML incident report** (`--html`): one file,
  inline CSS, no JavaScript, works fully offline.
- **Config file** (`--config`, see `sochawk.conf`): threshold
  overrides only. The tool works with zero setup and no config at
  all — every default is sensible on its own.
- **Test suite** (`tests/test_sochawk.py`, Python standard library
  `unittest` only). Run it with `bash tests/run_tests.sh`.
- **Example logs:** `examples/spray-attack.log` (password spray,
  lockout and multi-IP logins) and `examples/clean-day.log` (a
  normal day, no findings).
- `CHANGELOG.md` and `CONTRIBUTING.md`.

## 1.0.0 — 2026-12-08 (never published)

- First version: auth.log / syslog parsing, brute-force detection,
  logins after failures, odd-hour logins, unknown-user probing, top
  attacking IPs and most targeted users, text and JSON reports.
