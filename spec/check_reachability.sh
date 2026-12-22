#!/usr/bin/env bash
# Proves the exhaustive TLC check is not vacuous: each `Never*` probe in glossary_verify.qnt claims
# an interesting state is unreachable, and TLC must refute it. Fails if any probe holds or errors.
set -uo pipefail
cd "$(dirname "$0")"

# Quint can exit before a pipe drains, so its output goes to a file.
log=$(mktemp)
trap 'rm -f "$log"' EXIT

status=0
for probe in NeverCertifiedSuperseded NeverCertifiedErased NeverCertifiedReinstated \
             NeverHighBlastDrifted NeverSourceErased NeverPolicyBundleActivated; do
  quint verify glossary_verify.qnt --backend=tlc --invariant="$probe" >"$log" 2>&1
  if grep -q '\[violation\]' "$log"; then
    echo "ok   $probe refuted (state is reached)"
  else
    echo "FAIL $probe was not refuted; the exhaustive check no longer covers this state"
    tail -n 15 "$log"
    status=1
  fi
done
exit $status
