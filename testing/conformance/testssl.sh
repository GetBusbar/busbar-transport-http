#!/usr/bin/env bash
# tls: testssl.sh 3.2.4 (the staged instrument, busbar-release instruments.tsv row tls) with its DEFAULT full check set,
# unmodified, against the subject's TLS listener: it tests the engine's TLS via transport-http. testssl's own --jsonfile of
# the subject is upstream/testssl.json, the gate's input (busbar-release upstream.rs); every severity count testssl gave is
# also published verbatim (upstream/severity-counts.json). This row is red when testssl did not complete (non-zero exit,
# unreadable JSON, a FATAL row); a pass/fail threshold over the severities is NOT this row's: it is the separate OURS row
# tls-assert (testing/conformance/tls-assert.sh), K-AUDIT-tls F1, ruling #39.1.
#
# Invocation (no check is selected or excluded): --add-ca (the lab CA), --wide --color 0 (output form), --warnings off
# (batch mode), --jsonfile, and --ip 127.0.0.1 with the lab name in the URI: every leg listens on loopback under the lab
# certificate's name, so testssl grades the name the certificate carries (an IP target is itself a testssl WARN).
# NO_ENGINE=true (testssl's own switch): the staged legacy OpenSSL has no GOST engine, which testssl otherwise reports as
# a WARN about the instrument, not the server.
#
# Control health (ours, never the verdict): the same invocation against the pinned nginx with a modern TLS configuration
# (expected: no finding) and against the same nginx deliberately misconfigured (expected: findings); legs/controls.json.
set -uo pipefail
. "$(dirname "$0")/boot.sh"
T=$TB; V=3.2.4; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
std="TLS server posture as testssl.sh reports it (tests engine TLS via transport-http)"; plan="testssl.sh default full check set (its own severity counts; the threshold is the OURS row tls-assert)"
[ -z "$SERVED" ] || { verdict not-run "$std" "$plan" "testssl.sh $V" "$SERVED"; exit 1; }
[ -x "$T/testssl.sh" ] || { verdict not-run "$std" "$plan" "testssl.sh $V" "the testssl instrument is not staged"; exit 1; }

# testssl needs a resolver that can ask for CAA (DNS_CAArecord, type257): the drill busbar-release stages from the pinned
# testssl image, run by that image's own glibc loader (BusyBox's nslookup has no type257: p77733 job 329544 reported LOW
# DNS_CAArecord "--" on the subject and the nginx control alike). Where the runner has no hexdump, the pinned BusyBox of
# the same bundle provides it.
[ -x "$T/drill/drill" ] || { verdict not-run "$std" "$plan" "testssl.sh $V" "the testssl instrument stages no drill"; exit 1; }
mkdir -p "$W/bin"
printf '#!/usr/bin/env bash\nexec %q --library-path %q %q "$@"\n' "$T/drill/lib/ld-linux-x86-64.so.2" "$T/drill/lib" "$T/drill/drill" > "$W/bin/drill"
chmod +x "$W/bin/drill"
for applet in hexdump; do
  command -v "$applet" >/dev/null 2>&1 && continue
  printf '#!/usr/bin/env bash\nexec %q --library-path %q %q %q "$@"\n' "$NGINX_LOADER" "$TB/nginx/lib" "$TB/nginx/busybox" "$applet" > "$W/bin/$applet"
  chmod +x "$W/bin/$applet"
done
export PATH="$W/bin:$PATH"

# scan <json> <log> <port>: one testssl run; its exit code.
scan() {
  NO_ENGINE=true "$T/testssl.sh" --add-ca "$W/cert.pem" --wide --ip 127.0.0.1 --warnings off --color 0 --jsonfile "$1" \
    "https://$NAME:$3" > "$2" 2>&1
}
# tally <json>: "passed failed" as testssl rates its rows, or nothing when the file is not testssl's flat JSON array.
tally() {
  jq -r 'if type != "array" then error("not the flat --jsonfile array") else . end
    | [.[].severity] as $s
    | if ([$s[] | select(IN("OK","LOW","MEDIUM","HIGH","CRITICAL","WARN","FATAL","INFO","DEBUG") | not)] | length) > 0
      then error("unknown severity") else . end
    | "\([$s[] | select(. == "OK")] | length) \([$s[] | select(IN("LOW","MEDIUM","HIGH","CRITICAL","WARN","FATAL"))] | length)"' "$1" 2>/dev/null
}

L="$CONFORMANCE_OUT/legs"
control=not-run
if nginx_peer control "    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers on;
    add_header Strict-Transport-Security \"max-age=31536000\" always;
    add_header X-Content-Type-Options nosniff always;
    location / { return 200 \"tls conformance control\\n\"; }"; then
  scan "$L/control-testssl.json" "$L/control-testssl.log" "$PEER_PORT"; crc=$?
  read -r ctl_p ctl_f <<< "$(tally "$L/control-testssl.json")"
  control=fail; [ "$crc" -eq 0 ] && [ "${ctl_f:-x}" = 0 ] && [ "${ctl_p:-0}" -gt 0 ] && control=pass
fi
negative=not-run
if nginx_peer negative "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:@SECLEVEL=0;
    location / { return 200 \"tls conformance negative control\\n\"; }"; then
  scan "$L/negative-testssl.json" "$L/negative-testssl.log" "$PEER_PORT"
  read -r np nf <<< "$(tally "$L/negative-testssl.json")"
  if [ -n "${nf:-}" ]; then negative=not-red; [ "$nf" -gt 0 ] && negative=graded-red; fi
fi

scan "$CONFORMANCE_OUT/upstream/testssl.json" "$CONFORMANCE_OUT/upstream/testssl.log" "$PORT"; rc=$?
jq '[.[].severity] | group_by(.) | map({key: .[0], value: length}) | from_entries' "$CONFORMANCE_OUT/upstream/testssl.json" \
  > "$CONFORMANCE_OUT/upstream/severity-counts.json" 2>/dev/null
counts=$(jq -r 'to_entries | map("\(.key)=\(.value)") | join(" ")' "$CONFORMANCE_OUT/upstream/severity-counts.json" 2>/dev/null)
fatal=$(jq '[.[] | select(.severity == "FATAL")] | length' "$CONFORMANCE_OUT/upstream/testssl.json" 2>/dev/null)
jq -n --arg c "$control" --arg n "$negative" '{origin: "ours", control: $c, negative_control: $n}' > "$L/controls.json"
why="testssl.sh severities (its own): ${counts:-none}; control health (ours): control $control, negative control $negative"
if [ "$rc" -eq 0 ] && [ -n "$(tally "$CONFORMANCE_OUT/upstream/testssl.json")" ] && [ "${fatal:-x}" = 0 ]; then
  verdict pass "$std" "$plan" "testssl.sh $V" "testssl completed; $why"
else
  verdict fail "$std" "$plan" "testssl.sh $V" "testssl did not complete (exit $rc, FATAL rows ${fatal:-unreadable JSON}); $why"; exit 1
fi
