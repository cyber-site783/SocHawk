# Contributing to SocHawk

SocHawk is a small, honest tool: Python standard library only, no
installs, no internet, English only. A few rules keep it that way.

## Running the tests

```bash
bash tests/run_tests.sh
# or: python3 -m unittest discover -s tests -v
```

Every change should keep the suite green, and every new detection
rule should come with at least one test.

## Adding a detection rule

1. **Parse:** if the rule needs a new log line, add a regex and an
   event kind in `parse_log()`. Never crash on a line you do not
   recognise — unknown lines are counted, not fatal.
2. **Detect:** add a `detect_*()` function that returns findings
   (dicts with `id`, `severity`, `mitre`, `title`, `detail`,
   `evidence`). Every claim in `detail` must be provable from the
   log lines in `evidence`.
3. **Wire it in:** call the detector from `analyse()`, add its
   points in `compute_risk_scores()`, its timeline labels in
   `build_timeline()`, and its mentions in
   `build_executive_summary()` when they fit.
4. **Document it:** one row in the README detection table, one line
   in the "What it reads" section when it parses a new line type,
   and an honest-limits note when the rule can fire on normal
   admin work.
5. **Test it:** a positive case, a negative case (just below the
   threshold), and a case proving it does not double-fire with an
   existing rule.

## Rules for every change

- **Standard library only.** No new dependencies, ever.
- **English only** in code, comments, README and reports.
- **Never invent results.** If the log does not show something,
  SocHawk does not claim it. A finding's detail must match its
  evidence exactly.
- **Defaults stay sensible.** A beginner must be able to run
  `python3 sochawk.py --demo` and `python3 sochawk.py <logfile>`
  with no config and no setup. New flags are optional extras.
- **Exit codes stay stable:** 0 = no Medium/High findings,
  1 = one or more Medium/High findings, 2 = usage error.
