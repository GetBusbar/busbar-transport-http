#!/usr/bin/env bash
# tls-assert: OURS (origin ours, not a third-party suite; K-AUDIT-tls F1, ruling #39.1). Busbar's own TLS posture threshold
# over the tls row's testssl.sh output (conformance/tls/upstream/testssl.json, the subject's --jsonfile, unmodified):
# no finding testssl rated LOW, MEDIUM, HIGH, CRITICAL, WARN or FATAL. One assertion per testssl row that rates a check
# (OK holds; LOW..FATAL breaks; INFO and DEBUG are not checks). Runs after tls in suites.tsv and boots nothing.
set -uo pipefail
: "${CONFORMANCE_OUT:?}" "${CONFORMANCE_SUITE:?}"
J="$CONFORMANCE_OUT/../tls/upstream/testssl.json"
std="OURS: Busbar TLS posture threshold (no testssl finding rated LOW/WARN or worse; tests engine TLS via transport-http)"
plan="our assertion over the tls row's testssl.sh 3.2.4 output"
verdict() { jq -n --arg s "$CONFORMANCE_SUITE" --arg st "$1" --arg std "$std" --arg p "$plan" --arg r "${2:-}" '{suite:$s,status:$st,armed:($st!="not-run"),standard:$std,plan:$p,spec_version:"ours"}+(if $r=="" then {} else {reason:$r} end)' > "$CONFORMANCE_OUT/verdict.json"; }
mkdir -p "$CONFORMANCE_OUT/ours"
read -r ok bad <<< "$(jq -r 'if type != "array" then error("not testssl JSON") else . end
  | "\([.[] | select(.severity == "OK")] | length) \([.[] | select(.severity | IN("LOW","MEDIUM","HIGH","CRITICAL","WARN","FATAL"))] | length)"' "$J" 2>/dev/null)"
[ -n "${bad:-}" ] || { verdict not-run "the tls row left no readable testssl.json ($J)"; exit 1; }
jq '[.[] | select(.severity | IN("LOW","MEDIUM","HIGH","CRITICAL","WARN","FATAL")) | {id, severity, finding}]' "$J" > "$CONFORMANCE_OUT/ours/findings.json"
jq -n --argjson p "$ok" --argjson f "$bad" '{schema:"busbar.conformance.report/1",kind:"ours",origin:"ours",suite:{name:"tls-assert (ours)",version:"ours",commit:""},
  passed:$p,failed:$f,skipped:0,total:($p+$f),controls:{control:"not-run",negative_control:"not-run",baseline:null}}' > "$CONFORMANCE_OUT/report.json"
if [ "$bad" = 0 ] && [ "$ok" -gt 0 ]; then
  verdict pass "held over $ok rated testssl checks"
else
  verdict fail "broken: $bad testssl finding(s) rated LOW/WARN or worse: $(jq -r '[.[] | "\(.severity) \(.id)"] | join(", ")' "$CONFORMANCE_OUT/ours/findings.json" | cut -c1-600)"; exit 1
fi
