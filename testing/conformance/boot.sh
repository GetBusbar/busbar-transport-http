# Sourced by the launchers: boots the gate's named subject (core + candidate pack + companions) on a loopback TLS listener,
# and gives each launcher its two control legs (a known-good third-party peer, and a deliberately broken one) and the
# report.json (busbar.conformance.report/1) the gate reads: counts from the upstream tool's own output. The row grades on
# the subject's cases only; the controls are ours and reported as control health (busbar-release !1078, ruling #39.2).
# Never builds. In: BUSBAR_CONFORMANCE_SUBJECT[_PLUGIN][_SHA256], BUSBAR_CONFORMANCE_PLUGINS_DIR, optional CLIENT_CA.
# Out: W PORT NAME SERVED (BOOT_DEFER=1: none booted), and the functions below.
: "${CONFORMANCE_OUT:?}" "${BUSBAR_CONFORMANCE_SUBJECT:?no shipped subject staged: not run}" "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN:?no candidate pack staged: not run}" "${BUSBAR_CONFORMANCE_SUBJECT_SHA256:?}" "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256:?}"
W=$(mktemp -d); PIDS=(); CLEAN=("$W")
cleanup() { local p; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "${CLEAN[@]}"; }
trap cleanup EXIT
mkdir -p "$W/plugins" "$CONFORMANCE_OUT/upstream" "$CONFORMANCE_OUT/legs"
for _s in "$BUSBAR_CONFORMANCE_SUBJECT_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256"; do case "$_s" in *[!0-9a-fA-F]*|"") exit 1;; esac; [ "${#_s}" -eq 64 ] || exit 1; done; printf '%s  %s\n%s  %s\n' "$BUSBAR_CONFORMANCE_SUBJECT_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" | sha256sum -c - >/dev/null 2>&1 || exit 1
cp "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" "${BUSBAR_CONFORMANCE_PLUGINS_DIR:?}"/*.tar.gz "$W/plugins/" || exit 1

# The lab server name. Every leg (subject and controls) serves the same lab certificate under it. It is a name in our own
# zone, so testssl's DNS CAA check reads our zone's real CAA set; the name itself never resolves: the launchers dial 127.0.0.1.
NAME=conformance.forge.example
# lab_cert <dir> <key spec>: a self-signed lab certificate shaped like a deployed one (90 days, a CRL distribution point),
# so the scanners grade the server, not a throwaway certificate (a 2-day certificate with neither CRL nor OCSP URI is
# rated by testssl as HIGH on its own). Certificate generation judges nothing.
lab_cert() {
  mkdir -p "$1"
  # shellcheck disable=SC2086
  openssl req -x509 -newkey $2 -nodes -days 90 -subj "/CN=$NAME" \
    -addext "subjectAltName=DNS:$NAME,DNS:localhost,IP:127.0.0.1" -addext "crlDistributionPoints=URI:http://$NAME/lab.crl" \
    -keyout "$1/key.pem" -out "$1/cert.pem" 2>"$1/openssl.log"
}
lab_cert "$W" "ec -pkeyopt ec_paramgen_curve:P-256" || exit 1

# free_port: a fresh loopback port, never one this run already handed out.
# shellcheck source=testing/conformance/ports.sh
. "$(dirname "$0")/ports.sh"
# wait_port <port> <pid>: true once the port accepts while the process lives (a port another process holds is not
# the subject serving), false if the process died or 90 s passed.
wait_port() { local _; for _ in $(seq 1 90); do kill -0 "$2" 2>/dev/null || return 1; (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && kill -0 "$2" 2>/dev/null && return 0; sleep 1; done; return 1; }

# boot_subject <name> <cert-or-empty> <key-or-empty> [client_ca [client_auth]]: boots the subject (one core process) on a fresh loopback port
# Empty cert/key select the existing cleartext listener. Otherwise it serves that certificate (and verifies client certificates against that CA when given: required, or with client_auth
# optional a client may present none, as an operator can configure the listener). Sets SUBJECT_PORT and SUBJECT_SERVED (empty when
# it serves, else why not). Its log is subject.log (the default subject) or subject-<name>.log.
# shellcheck source=testing/conformance/subject-config.sh
. "$(dirname "$0")/subject-config.sh"
boot_subject() {
  local d="$W/subject-$1" log="$CONFORMANCE_OUT/subject-$1.log" admin digest pid
  [ "$1" = default ] && log="$CONFORMANCE_OUT/subject.log"
  SUBJECT_PORT=$(free_port); admin=$(free_port)
  # The operator credential: the digest of a random token nobody holds (the harness never calls the admin API).
  digest=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n' | sha256sum | cut -d' ' -f1)
  subject_config "$d" "$SUBJECT_PORT" "$admin" "$W/plugins" "$digest" "$2" "$3" "${4:-}" "${5:-}" || { SUBJECT_SERVED="the subject ($1) could not be configured"; return 1; }
  (cd "$d" && BUSBAR_CONFIG="$d/config.yaml" exec "$BUSBAR_CONFORMANCE_SUBJECT") > "$log" 2>&1 &
  pid=$!; PIDS+=("$pid")
  SUBJECT_SERVED=; wait_port "$SUBJECT_PORT" "$pid" || SUBJECT_SERVED="the subject ($1) did not serve: $(tail -3 "$log" | tr "\n" " ")"
}
# The default subject (lab certificate, optional CLIENT_CA); a launcher that boots its own subjects sets BOOT_DEFER=1.
PORT=; SERVED="no default subject booted"
if [ -z "${BOOT_DEFER:-}" ]; then boot_subject default "$W/cert.pem" "$W/key.pem" "${CLIENT_CA:-}"; PORT=$SUBJECT_PORT; SERVED=$SUBJECT_SERVED; fi

# The control peers are third-party servers staged, digest-pinned, by the tls row's instrument (busbar-release
# conformance/instruments/testssl-stage.sh): nginx stable-alpine (musl, run through its own loader) and testssl's legacy
# OpenSSL. The tls row runs first in suites.tsv, so its bundle is present for the later rows; absent, a control is not-run.
TB=/opt/busbar-conformance/testssl
NGINX_LOADER="$TB/nginx/lib/ld-musl-x86_64.so.1"
# nginx_peer <leg> <server directives>: starts the pinned nginx on a fresh loopback port with the lab certificate;
# sets PEER_PORT, or returns 1 (the leg is then not-run). Its log is legs/<leg>-server.log.
nginx_peer() {
  local d="$W/$1" pid
  PEER_PORT=
  [ -x "$NGINX_LOADER" ] && [ -f "$TB/nginx/nginx" ] || { echo "the pinned nginx is not staged at $TB/nginx" > "$CONFORMANCE_OUT/legs/$1-server.log"; return 1; }
  mkdir -p "$d" && PEER_PORT=$(free_port) || return 1
  cat > "$d/nginx.conf" <<CONF
user $(id -un);
pid $d/nginx.pid;
error_log stderr warn;
events {}
http {
  access_log off;
  client_body_temp_path $d/client; proxy_temp_path $d/proxy; fastcgi_temp_path $d/fastcgi; uwsgi_temp_path $d/uwsgi; scgi_temp_path $d/scgi;
  server {
    listen 127.0.0.1:$PEER_PORT ssl;
    server_name $NAME;
    ssl_certificate ${PEER_CERT:-$W/cert.pem};
    ssl_certificate_key ${PEER_KEY:-$W/key.pem};
$2
  }
}
CONF
  "$NGINX_LOADER" --library-path "$TB/nginx/lib" "$TB/nginx/nginx" -e stderr -p "$d/" -c "$d/nginx.conf" -g 'daemon off; master_process off;' \
    > "$CONFORMANCE_OUT/legs/$1-server.log" 2>&1 &
  pid=$!; PIDS+=("$pid")
  wait_port "$PEER_PORT" "$pid"
}

# verdict <status> <standard> <plan> <spec_version> [reason]: the row's verdict.json.
verdict() { jq -n --arg s "$CONFORMANCE_SUITE" --arg st "$1" --arg std "$2" --arg p "$3" --arg v "$4" --arg r "${5:-}" --arg t "${BUSBAR_CONFORMANCE_SUBJECT_TEXT:-}" '{suite:$s,status:$st,armed:true,standard:$std,plan:($p+"; subject: "+$t),spec_version:$v}+(if $r=="" then {} else {reason:$r} end)' > "$CONFORMANCE_OUT/verdict.json"; }

# report <tool name> <version> <passed failed skipped> <control> <negative control> [<baseline file> <baseline cases>]:
# $CONFORMANCE_OUT/report.json. The counts are the subject leg's, taken from the tool's own output by the launcher's
# reader (the same mapping as busbar-release upstream.rs); total is passed + failed + skipped. The baseline, when given,
# is the control leg's exact expected result (a repository file; the gate rehashes it), never the subject's.
report() {
  jq -n --arg n "$1" --arg v "$2" --argjson p "$3" --argjson f "$4" --argjson s "$5" --arg c "$6" --arg nc "$7" --arg bf "${8:-}" --argjson bc "${9:-0}" \
    '{schema:"busbar.conformance.report/1",kind:"conformance",origin:"third-party",suite:{name:$n,version:$v,commit:""},passed:$p,failed:$f,skipped:$s,total:($p+$f+$s),
      controls:{control:$c,negative_control:$nc,baseline:(if $bf=="" then null else {file:$bf,sha256:"",cases:$bc} end)}}' \
    > "$CONFORMANCE_OUT/report.json"
}
