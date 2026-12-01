#!/usr/bin/env bash
# tlsfuzzer: TLSfuzzer @5eebc446 (the staged instrument, busbar-release instruments.tsv row tlsfuzzer), its upstream
# scripts/test-tls13-certificate-verify.py with every case it defines (-n 0, nothing excluded), against the subject's
# mTLS listener: it tests the engine's TLS via transport-http. TLSfuzzer's console is kept as upstream/tlsfuzzer.log;
# the gate counts its own summary. Third-party runtime only: the pinned wheels into a venv of the gate's Python.
set -uo pipefail
I=/opt/busbar-conformance/tlsfuzzer; S=$(mktemp -d); mkdir -p "$S/src"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=tlsfuzzer-client -keyout "$S/client.key" -out "$S/client.pem" 2>/dev/null
CLIENT_CA="$S/client.pem"; . "$(dirname "$0")/boot.sh"; trap '[ -z "$BPID" ] || kill "$BPID" 2>/dev/null; rm -rf "$W" "$S"' EXIT
V="tlsfuzzer $(cat "$I/revision" 2>/dev/null)"; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
std="TLS 1.3 CertificateVerify (RFC 8446) as TLSfuzzer reports it (tests engine TLS via transport-http)"; plan="test-tls13-certificate-verify.py, every case (-n 0)"
[ -z "$SERVED" ] || { verdict not-run "$std" "$plan" "$V" "$SERVED"; exit 1; }
"${CONFORMANCE_PYTHON:?}" -m venv "$S/venv" && "$S/venv/bin/pip" install -q --no-index --no-deps "$I"/wheels/tlslite_ng-*.whl "$I"/wheels/ecdsa-*.whl "$I"/wheels/six-*.whl && tar -xf "$I/source.tar" -C "$S/src" \
  || { verdict not-run "$std" "$plan" "$V" "the TLSfuzzer instrument did not install"; exit 1; }
(cd "$S/src" && PYTHONPATH=. "$S/venv/bin/python" scripts/test-tls13-certificate-verify.py -h 127.0.0.1 -p "$PORT" -k "$S/client.key" -c "$S/client.pem" -n 0) > "$CONFORMANCE_OUT/upstream/tlsfuzzer.log" 2>&1; rc=$?
if [ "$rc" -eq 0 ]; then verdict pass "$std" "$plan" "$V"; else verdict fail "$std" "$plan" "$V" "TLSfuzzer exit $rc: $(grep -E '^(TOTAL|PASS|FAIL|XPASS|SKIP):' "$CONFORMANCE_OUT/upstream/tlsfuzzer.log" | tr '\n' ' ')"; exit 1; fi
