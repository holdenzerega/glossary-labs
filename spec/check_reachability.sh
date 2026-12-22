#!/usr/bin/env bash
# Proves the exhaustive TLC check is not vacuous: each `Never*` probe in glossary_verify.qnt claims
# an interesting state is unreachable, and TLC must refute it. Fails if any probe holds or errors.
set -uo pipefail
cd "$(dirname "$0")"

status=0
for probe in NeverCertifiedSuperseded NeverCertifiedErased NeverCertifiedReinstated \
             NeverHighBlastDrifted NeverSourceErased; do
  output=$(quint verify glossary_verify.qnt --backend=tlc --invariant="$probe" 2>&1)
  if grep -q '\[violation\]' <<<"$output"; then
    echo "ok   $probe refuted (state is reached)"
  else
    echo "FAIL $probe was not refuted; the exhaustive check no longer covers this state"
    tail -n 15 <<<"$output"
    status=1
  fi
done
exit $status
