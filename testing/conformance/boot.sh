# Sourced by the launchers: boots the gate's named subject (core + candidate pack + companions) on a loopback TLS listener.
# Never builds. In: BUSBAR_CONFORMANCE_SUBJECT[_PLUGIN][_SHA256], BUSBAR_CONFORMANCE_PLUGINS_DIR, optional CLIENT_CA. Out: W PORT.
: "${CONFORMANCE_OUT:?}" "${BUSBAR_CONFORMANCE_SUBJECT:?no shipped subject staged: not run}" "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN:?no candidate pack staged: not run}"
W=$(mktemp -d); BPID=; trap '[ -z "$BPID" ] || kill "$BPID" 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/plugins" "$CONFORMANCE_OUT/upstream"
printf '%s  %s\n%s  %s\n' "$BUSBAR_CONFORMANCE_SUBJECT_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" | sha256sum -c --quiet || exit 1
cp "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" "${BUSBAR_CONFORMANCE_PLUGINS_DIR:?}"/*.tar.gz "$W/plugins/" || exit 1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$W/key.pem" -out "$W/cert.pem" 2>"$W/openssl.log" || exit 1
PORT=$(shuf -i 20000-29999 -n 1); ADMIN=$((PORT + 10000))
ca=; [ -z "${CLIENT_CA:-}" ] || ca=", \"client_ca\": {\"file\": \"$CLIENT_CA\"}"
printf '{"listen": "127.0.0.1:%s", "admin_listen": "127.0.0.1:%s", "store": {"module": "memory"}, "providers": {}, "models": {}, "plugins": {"dir": "%s"},\n "identity-providers": {"admin-tokens": {"module": "admin-tokens", "token": {"env": "BUSBAR_ADMIN_TOKEN"}}}, "auth": {"chain": [], "admin_auth": ["admin-tokens"]},\n "tls": {"cert": {"file": "%s"}, "key": {"file": "%s"}%s}}\n' "$PORT" "$ADMIN" "$W/plugins" "$W/cert.pem" "$W/key.pem" "$ca" > "$W/config.yaml"
(cd "$W" && BUSBAR_ADMIN_TOKEN=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n') BUSBAR_CONFIG="$W/config.yaml" exec "$BUSBAR_CONFORMANCE_SUBJECT") > "$CONFORMANCE_OUT/subject.log" 2>&1 & BPID=$!
for _ in $(seq 1 90); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; kill -0 "$BPID" 2>/dev/null || break; sleep 1; done
SERVED=; (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null || SERVED="the subject did not serve: $(tail -3 "$CONFORMANCE_OUT/subject.log" | tr "\n" " ")"
# verdict <status> <standard> <plan> <spec_version> [reason]: the row's verdict.json; the gate takes counts from upstream/.
verdict() { jq -n --arg s "$CONFORMANCE_SUITE" --arg st "$1" --arg std "$2" --arg p "$3" --arg v "$4" --arg r "${5:-}" --arg t "${BUSBAR_CONFORMANCE_SUBJECT_TEXT:-}" '{suite:$s,status:$st,armed:true,standard:$std,plan:($p+"; subject: "+$t),spec_version:$v}+(if $r=="" then {} else {reason:$r} end)' > "$CONFORMANCE_OUT/verdict.json"; }
