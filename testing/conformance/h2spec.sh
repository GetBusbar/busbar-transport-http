#!/usr/bin/env bash
# h2: h2spec v2.6.0 (the staged instrument, busbar-release instruments.tsv row h2) with its default options (no
# --timeout override), unmodified, against the subject's TLS listener (ALPN h2): it tests this repository's HTTP/2
# framing. h2spec's own JUnit (-j) is kept as upstream/h2spec.xml; the gate counts its cases.
set -uo pipefail
. "$(dirname "$0")/boot.sh"
H=/opt/busbar-conformance/h2spec/h2spec; V=v2.6.0; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
std="HTTP/2 (RFC 9113) and HPACK (RFC 7541) as h2spec reports it"; plan="h2spec all test groups, default options, TLS"
[ -z "$SERVED" ] || { verdict not-run "$std" "$plan" "h2spec $V" "$SERVED"; exit 1; }
[ -x "$H" ] || { verdict not-run "$std" "$plan" "h2spec $V" "the h2spec instrument is not staged"; exit 1; }
"$H" -t -k -h 127.0.0.1 -p "$PORT" -j "$CONFORMANCE_OUT/upstream/h2spec.xml" > "$CONFORMANCE_OUT/upstream/h2spec.log" 2>&1; rc=$?
if [ "$rc" -eq 0 ]; then verdict pass "$std" "$plan" "h2spec $V"; else verdict fail "$std" "$plan" "h2spec $V" "h2spec exit $rc: $(tail -3 "$CONFORMANCE_OUT/upstream/h2spec.log" | tr '\n' ' ')"; exit 1; fi
