#!/bin/sh
set -eu
status=0
python -P -m ragguard assess . --workflow "$1" --format json --output assessment.json || status=$?
if [ -f assessment.json ]; then
  python -P -m ragguard report assessment.json --format junit --output checks.xml
  python -P -m ragguard report assessment.json --format sarif --output findings.sarif
fi
exit "$status"
