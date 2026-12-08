#!/usr/bin/env bash
# SocHawk demo -- runs the built-in demo (planted attacks), analyses
# examples/sample-auth.log and saves the report to
# examples/sample-report.txt, then shows the two extra examples.
#
# Note: SocHawk exits 1 when it finds Medium/High findings -- and the
# demo log is built to contain attacks -- so exit 1 here means "attacks
# found", which is the expected result, not a failure.
set -e
cd "$(dirname "$0")"

echo "[1/5] Checking Python..."
python3 --version

echo "[2/5] Offline demo (built-in sample log with planted attacks)..."
python3 sochawk.py --demo --no-color || echo "(exit 1 is expected: the demo log contains attacks)"

echo "[3/5] Analysing examples/sample-auth.log..."
if python3 sochawk.py examples/sample-auth.log --output examples/sample-report.txt --no-color; then
    echo "No Medium/High findings in the sample log."
else
    echo "Attacks found in the sample log (exit 1 is expected) -- report saved."
fi

echo "[4/5] Password-spray example (examples/spray-attack.log)..."
python3 sochawk.py examples/spray-attack.log --no-color || echo "(exit 1 is expected: spraying, lockout and multi-IP logins)"

echo "[5/5] Clean-day example (examples/clean-day.log)..."
if python3 sochawk.py examples/clean-day.log --no-color; then
    echo "No findings -- a normal day, as expected (exit 0)."
else
    echo "Unexpected findings in the clean-day log!"
fi

echo ""
echo "Done. Report saved to examples/sample-report.txt"
echo ""
echo "--- Report preview (first 30 lines) ---"
head -30 examples/sample-report.txt
