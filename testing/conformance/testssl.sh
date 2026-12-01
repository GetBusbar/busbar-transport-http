#!/usr/bin/env bash
# tls: testssl.sh 3.2.4 (the staged instrument, busbar-release instruments.tsv row tls) with its DEFAULT full check set,
# unmodified, against the subject's TLS listener: it tests the engine's TLS via transport-http. testssl's own
# --jsonfile is kept as upstream/testssl.json; the gate counts its severities. No threshold of ours decides this row.
set -uo pipefail
. "$(dirname "$0")/boot.sh"
T=/opt/busbar-conformance/testssl; V=3.2.4; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
std="TLS server posture as testssl.sh reports it (tests engine TLS via transport-http)"; plan="testssl.sh default full check set"
[ -z "$SERVED" ] || { verdict not-run "$std" "$plan" "testssl.sh $V" "$SERVED"; exit 1; }
[ -x "$T/testssl.sh" ] || { verdict not-run "$std" "$plan" "testssl.sh $V" "the testssl instrument is not staged"; exit 1; }
"$T/testssl.sh" --add-ca "$W/cert.pem" --wide --ip one --warnings off --color 0 --jsonfile "$CONFORMANCE_OUT/upstream/testssl.json" \
  "https://127.0.0.1:$PORT" > "$CONFORMANCE_OUT/upstream/testssl.log" 2>&1; rc=$?
bad=$(jq '[.[] | select(.severity | IN("LOW","MEDIUM","HIGH","CRITICAL","WARN","FATAL"))] | length' "$CONFORMANCE_OUT/upstream/testssl.json" 2>/dev/null || echo unreadable)
if [ "$rc" -eq 0 ] && [ "$bad" = 0 ]; then verdict pass "$std" "$plan" "testssl.sh $V"; else verdict fail "$std" "$plan" "testssl.sh $V" "testssl exit $rc, $bad finding(s) rated LOW or worse"; exit 1; fi
