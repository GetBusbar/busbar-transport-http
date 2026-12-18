#!/usr/bin/env bash
# h2: h2spec v2.6.0 (the staged instrument, busbar-release instruments.tsv row h2) with its default options (no --timeout
# override, every test group), unmodified, against the subject's TLS listener (ALPN h2): it tests this repository's HTTP/2
# framing. TLS controls: the control (the pinned nginx with HTTP/2 on), the negative control (the
# same nginx with HTTP/2 off: ALPN http/1.1 only) which h2spec must fail. TLS and cleartext subject legs use h2spec's own JUnit (-j); the
# subject is upstream/h2spec-{tls,cleartext}.xml; report.json carries its cases (<failure>/<error> fail, <skipped> skips, the same mapping
# as busbar-release upstream.rs). The control is held to its exact published deviations (baselines/h2spec-control-nginx.tsv:
# findings against nginx, equal or the control fails); no allow-list applies to the subject, every case must pass (M3).
# The row grades on the subject's cases only; the controls are ours, reported as control health (busbar-release !1078).
# The subject also serves cleartext HTTP/2 prior knowledge: a second pristine run omits -t/-k. No HTTP/1 Upgrade claim.
# Cases NOT APPLICABLE on a leg: testing/conformance/h2spec-applicability.tsv (PM ruling, 1 Dec: 3.5/2 on the dual-protocol
# cleartext leg). A row applies only when the subject gives the refusal it names to the case's own bytes (refuses, below);
# it then counts as not-run, never as passed, and is published in upstream/h2spec-not-applicable.tsv.
set -uo pipefail
. "$(dirname "$0")/boot.sh"
H=/opt/busbar-conformance/h2spec/h2spec; V=v2.6.0; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
BASE=testing/conformance/baselines/h2spec-control-nginx.tsv
NA=testing/conformance/h2spec-applicability.tsv
std="HTTP/2 (RFC 7540) and HPACK (RFC 7541) as h2spec reports it"; plan="h2spec all test groups, default options; TLS controls, TLS and cleartext prior-knowledge subjects"
[ -z "$SERVED" ] || { verdict not-run "$std" "$plan" "h2spec $V" "$SERVED"; exit 1; }
[ -x "$H" ] || { verdict not-run "$std" "$plan" "h2spec $V" "the h2spec instrument is not staged"; exit 1; }

# spec <junit> <log> <port> [cleartext]: one h2spec run; its exit code.
spec() {
  if [ "${4:-tls}" = cleartext ]; then
    "$H" -h 127.0.0.1 -p "$3" -j "$1" > "$2" 2>&1
  else
    "$H" -t -k -h 127.0.0.1 -p "$3" -j "$1" > "$2" 2>&1
  fi
}
# cases <junit>: "<pass|fail|skip> TAB <package> TAB <classname>" per <testcase>, or exit 1 when the JUnit is absent,
# empty or malformed.
cases() {
  python3 -I - "$1" <<'PYJUNIT'
import collections
import sys
import xml.etree.ElementTree as ET

rows = []

def suite(node):
    counts = collections.Counter()
    for child in node:
        if child.tag in ("testsuite", "testsuites"):
            counts.update(suite(child))
        elif child.tag == "testcase":
            counts["tests"] += 1
            result = "pass"
            for marker, key, status in (("error", "errors", "fail"), ("failure", "failures", "fail"),
                                        ("skipped", "skipped", "skip")):
                if child.find(marker) is not None:
                    counts[key] += 1
                    result = status
                    break
            rows.append((result, child.get("package", ""), child.get("classname", "")))
    for key in ("tests", "failures", "errors", "skipped"):
        declared = node.get(key)
        if declared is not None and (not declared.isdecimal() or int(declared) != counts[key]):
            raise SystemExit(f"inconsistent JUnit {key} count")
    return counts

try:
    root = ET.parse(sys.argv[1]).getroot()
except (OSError, ET.ParseError) as error:
    raise SystemExit(f"unreadable JUnit: {error}")
if root.tag not in ("testsuite", "testsuites"):
    raise SystemExit("expected a JUnit suite")
suite(root)
if not rows or len(rows) != len(root.findall(".//testcase")):
    raise SystemExit("empty or misplaced JUnit cases")
flatten = str.maketrans("\t\r\n", "   ")
for row in rows:
    print("\t".join(field.translate(flatten) for field in row))
PYJUNIT
}
count() { grep -c "^$1"$'\t' <<< "$2"; }
# refuses <port> <probe> <expect>: on a fresh connection the subject answers the probe bytes (printf %b) with a first line
# beginning <expect>.
refuses() {
  local line=
  { exec 3<>"/dev/tcp/127.0.0.1/$1"; } 2>/dev/null || return 1
  printf '%b' "$2" >&3 && IFS= read -r -t 10 line <&3; exec 3<&- 3>&-
  [[ "$line" == "$3"* ]]
}
# applicable <leg> <port> <cases>: <cases> less each case NOT APPLICABLE on <leg>, which is published with its reason.
applicable() {
  local c=$3 rest l pkg cls probe expect why
  while IFS=$'\t' read -r l pkg cls probe expect why; do
    [ "$l" = "$1" ] && [ -n "$why" ] || continue
    rest=$(awk -F'\t' -v p="$pkg" -v k="$cls" '!($2 == p && $3 == k)' <<< "$c")
    [ "$rest" != "$c" ] && refuses "$2" "$probe" "$expect" || continue
    c=$rest
    printf '%s\t%s\t%s\t%s\n' "$1" "$pkg" "$cls" "$why" >> "$CONFORMANCE_OUT/upstream/h2spec-not-applicable.tsv"
  done < <(grep -v '^#' "$NA")
  printf '%s\n' "$c"
}

L="$CONFORMANCE_OUT/legs"
control=not-run; base_cases=$(grep -vc '^#' "$BASE")
if nginx_peer control "    ssl_protocols TLSv1.2 TLSv1.3;
    http2 on;
    location / { return 200 \"h2 conformance control\\n\"; }"; then
  spec "$L/control-h2spec.xml" "$L/control-h2spec.log" "$PEER_PORT"
  control=fail
  if c=$(cases "$L/control-h2spec.xml"); then
    awk -F'\t' '$1 == "fail" { print $2 "\t" $3 }' <<< "$c" | LC_ALL=C sort > "$L/control-h2spec.failed.tsv"
    if [ "$(count skip "$c")" = 0 ] && [ "$(count pass "$c")" -gt 0 ] && diff -u <(grep -v '^#' "$BASE") "$L/control-h2spec.failed.tsv" > "$L/control-baseline.diff"; then
      control=pass
    fi
  fi
fi
negative=not-run
if nginx_peer negative "    ssl_protocols TLSv1.2 TLSv1.3;
    location / { return 200 \"h2 conformance negative control\\n\"; }"; then
  spec "$L/negative-h2spec.xml" "$L/negative-h2spec.log" "$PEER_PORT"; nrc=$?
  # h2spec's own red: a non-zero exit with at least one case it marked failed (×), in its console or its JUnit.
  negative=not-red
  if [ "$nrc" -ne 0 ] && { grep -q '×' "$L/negative-h2spec.log" || [ "$(count fail "$(cases "$L/negative-h2spec.xml")")" -gt 0 ]; }; then negative=graded-red; fi
fi

# Keep each leg's upstream XML/log and counts separately; report.json sums only their parsed cases.
sp=0; sf=0; ss=0; subject_red=0
printf 'leg\texit\tpassed\tfailed\tskipped\tharness_error\n' > "$CONFORMANCE_OUT/upstream/h2spec-legs.tsv"
printf 'leg\tpackage\tclassname\treason\n' > "$CONFORMANCE_OUT/upstream/h2spec-not-applicable.tsv"
for leg in tls cleartext; do
  port=$PORT
  if [ "$leg" = cleartext ]; then
    boot_subject cleartext "" "" || SUBJECT_SERVED="cleartext subject configuration failed"
    port=$SUBJECT_PORT
    if [ -n "$SUBJECT_SERVED" ]; then
      printf '%s\t-\t0\t0\t0\t%s\n' "$leg" "$SUBJECT_SERVED" >> "$CONFORMANCE_OUT/upstream/h2spec-legs.tsv"
      subject_red=1; continue
    fi
  fi
  xml="$CONFORMANCE_OUT/upstream/h2spec-$leg.xml"; log="$CONFORMANCE_OUT/upstream/h2spec-$leg.log"
  spec "$xml" "$log" "$port" "$leg"; rc=$?
  if c=$(cases "$xml") && raw=$(count fail "$c" || :) && c=$(applicable "$leg" "$port" "$c"); then
    lp=$(count pass "$c"); lf=$(count fail "$c"); ls=$(count skip "$c")
    sp=$((sp + lp)); sf=$((sf + lf)); ss=$((ss + ls))
    printf '%s\t%s\t%s\t%s\t%s\t-\n' "$leg" "$rc" "$lp" "$lf" "$ls" >> "$CONFORMANCE_OUT/upstream/h2spec-legs.tsv"
    # h2spec exits non-zero for any failed case; when every failed case was NOT APPLICABLE the leg grades on its cases.
    { [ "$rc" -eq 0 ] || [ "$raw" -gt "$lf" ]; } && [ "$lf" = 0 ] && [ "$ls" = 0 ] && [ "$lp" -gt 0 ] || subject_red=1
  else
    printf '%s\t%s\t0\t0\t0\tno readable upstream JUnit\n' "$leg" "$rc" >> "$CONFORMANCE_OUT/upstream/h2spec-legs.tsv"
    subject_red=1
  fi
done
report h2spec "$V" "$sp" "$sf" "$ss" "$control" "$negative" "$BASE" "$base_cases"
why="TLS and cleartext prior-knowledge results: upstream/h2spec-legs.tsv (not applicable, counted as not-run: upstream/h2spec-not-applicable.tsv); control health (ours, not the verdict): control $control (exact baseline of $base_cases nginx deviations), negative control $negative"
if [ "$subject_red" = 0 ] && [ "$sp" -gt 0 ]; then
  verdict pass "$std" "$plan" "h2spec $V" "$why"
else
  verdict fail "$std" "$plan" "h2spec $V" "$why"; exit 1
fi
