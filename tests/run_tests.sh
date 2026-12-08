#!/usr/bin/env bash
# Run the SocHawk test suite (Python standard library unittest only).
set -e
cd "$(dirname "$0")/.."
python3 -m unittest discover -s tests -v
