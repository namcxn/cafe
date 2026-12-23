#!/usr/bin/env bash
# Runs cafe, captures output and publishes step outputs. Never fails itself:
# the failure is reported through the `status` output.
# Env: CONFIRM (auto|yes|no), EVENT_NAME, TOKEN_SOURCE, RUNNER_TEMP, GITHUB_OUTPUT
set -uo pipefail

if [ "$CONFIRM" = "auto" ]; then
  if [ "$EVENT_NAME" = "push" ]; then CONFIRM=yes; else CONFIRM=no; fi
fi
export CAFE_CONFIRM="$CONFIRM"

out="$RUNNER_TEMP/cafe-output.txt"
cafe -token="$TOKEN_SOURCE" 2>&1 | tee "$out"
rc=${PIPESTATUS[0]}

status=OK
[ "$rc" -eq 0 ] || status=FAILED
{
  echo "status=$status"
  echo "applied=$([ "$CONFIRM" = yes ] && echo true || echo false)"
  echo "output=$out"
} >> "$GITHUB_OUTPUT"
exit 0
