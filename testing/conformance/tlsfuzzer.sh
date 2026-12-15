#!/usr/bin/env bash
# tlsfuzzer: TLSfuzzer @5eebc446 (the staged instrument, busbar-release instruments.tsv row tlsfuzzer): EVERY applicable
# upstream script (PM ruling; K-AUDIT-tls F3), against subjects booted to match upstream's own server profiles; it tests
# the engine's TLS via transport-http. Selection: upstream's tests/tlslite-ng.json (each profile's scripts with their
# arguments), with each profile, script, entry or argument file that does not apply named with its reason in
# testing/conformance/tlsfuzzer-applicability.tsv (also published as upstream/not-applicable.tsv; not-run, never passed),
# and with the arguments that describe the tlslite-ng server (its suites, signature algorithms, groups, HRR cookie)
# replaced by the ones that describe this subject (the table's arg rows; PM ruling, 2 Dec). Upstream's per-script
# -e/-x/-X/--exc (tlslite-ng's own exclusions and expected failures) are dropped: every probe runs, so "check sigalgs in
# cert request" runs (M4), against the profile 1 subject booted with client_auth optional as tlslite --reqcert is.
# Optional argument i/N: run shard i of N of the runnable entries (each shard its own row and time budget). Credentials: upstream's
# expired, CA-flagged test certificates are replaced by lab certificates of the same key type (client ones issued by
# the lab client CA the mTLS subject trusts; ML-DSA-65 minted by busbar-conformance-mint); keys and certificates are
# inputs, no script or probe is changed.
# Each script's console is upstream/tlsfuzzer-p<profile>-<n>-<script>.log; report.json sums their own closing summaries
# (PASS and XFAIL pass, FAIL and XPASS fail, SKIP skips; TOTAL = PASS+XFAIL+FAIL+XPASS, K-AUDIT-tls F8). A script that
# ends without its summary is a harness failure, never a fabricated upstream case. Third-party runtime only: the pinned wheels into a venv of the
# gate's Python. Control health (ours, never the verdict): test-tls13-certificate-verify.py against the pinned nginx
# requesting a client certificate (control) and requesting none (negative control), legs/controls.json.
set -uo pipefail
BOOT_DEFER=1 . "$(dirname "$0")/boot.sh"
I=/opt/busbar-conformance/tlsfuzzer; S="$W/tf"; SRC="$S/src"; mkdir -p "$SRC" "$S/rc"
V="tlsfuzzer $(cat "$I/revision" 2>/dev/null)"; echo "$V" > "$CONFORMANCE_OUT/upstream/version"
A=testing/conformance/tlsfuzzer-applicability.tsv
std="TLS (RFC 8446, RFC 5246 and their extensions) as TLSfuzzer reports it (tests engine TLS via transport-http)"
plan="every applicable TLSfuzzer script of upstream's tests/tlslite-ng.json profiles, every probe; exclusions with reasons: $A"
# tlslite-ng with upstream's optional post-quantum closure, as upstream's CI installs it (.github/workflows/ci.yml:325-330):
# dilithium-py (ML-DSA) and kyber-py (ML-KEM); without them those entries end with no summary.
"${CONFORMANCE_PYTHON:?}" -m venv "$S/venv" && "$S/venv/bin/pip" install -q --no-index --no-deps "$I"/wheels/tlslite_ng-*.whl "$I"/wheels/ecdsa-*.whl "$I"/wheels/six-*.whl "$I"/wheels/dilithium_py-*.whl "$I"/wheels/kyber_py-*.whl && tar -xf "$I/source.tar" -C "$SRC" \
  || { verdict not-run "$std" "$plan" "$V" "the TLSfuzzer instrument did not install"; exit 1; }
M="$SRC/tests/tlslite-ng.json"

# The upstream profiles and this table must agree, one row per profile, with the same server command.
drift=$(jq -r 'to_entries[] | "\(.key)\t\(.value.server_command[3:] | join(" "))"' "$M" \
  | diff - <(awk -F'\t' '$1 == "profile" { print $2 "\t" $4 }' "$A") | head -5)
[ -z "$drift" ] || { verdict fail "$std" "$plan" "$V" "upstream's tests/tlslite-ng.json profiles differ from $A: $drift"; exit 1; }

# Lab credentials. Server: one per key type a run profile needs. Client: a lab CA (the mTLS subject's client_ca) and leaves.
lab_cert "$S/s-rsa" rsa:2048 && lab_cert "$S/s-rsa-pss" "rsa-pss -pkeyopt rsa_keygen_bits:2048" \
  && lab_cert "$S/s-ec" "ec -pkeyopt ec_paramgen_curve:P-256" && lab_cert "$S/s-ed25519" ed25519 \
  || { verdict not-run "$std" "$plan" "$V" "the lab server certificates could not be made"; exit 1; }
client() { # client <name> <key spec>: a leaf issued by the lab client CA
  # shellcheck disable=SC2086
  openssl req -new -newkey $2 -nodes -subj "/CN=tlsfuzzer-client-$1" -keyout "$S/c-$1.key" -out "$S/c-$1.csr" 2>/dev/null \
    && openssl x509 -req -in "$S/c-$1.csr" -CA "$S/ca.pem" -CAkey "$S/ca.key" -CAcreateserial -days 90 -out "$S/c-$1.pem" \
      -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') 2>/dev/null
}
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=tlsfuzzer-lab-client-ca -keyout "$S/ca.key" -out "$S/ca.pem" 2>/dev/null \
  && client rsa rsa:2048 && client rsapss "rsa-pss -pkeyopt rsa_keygen_bits:2048" && client ec "ec -pkeyopt ec_paramgen_curve:P-256" && client ed25519 ed25519 \
  || { verdict not-run "$std" "$plan" "$V" "the lab client certificates could not be made"; exit 1; }
# ML-DSA-65 (profile 1's client leaf from the lab client CA above, profile 14's server certificate), minted by this
# repository's busbar-conformance-mint: rcgen over aws-lc-rs, the engine's own minter (no OpenSSL with ML-DSA is assumed
# or staged). Like every lab credential: minted per run into this run's temporary directory, never committed, never
# under CONFORMANCE_OUT; upstream's tests/serverMldsa65*.pem (expired, "O=Example CA", serverAuth) are never used.
# A minting failure is recorded, never fatal: the entries that need these credentials become a LAB GAP (tf_reason) on
# the one shard tf_deal gives them, and every other entry runs.
SGAPS='{}'
if ! mint_err=$("${BUSBAR_CARGO:-cargo}" run --quiet --locked --manifest-path "$(dirname "$0")/capabilities/Cargo.toml" --bin busbar-conformance-mint -- \
    "$S/ca.pem" "$S/ca.key" "$S/c-mldsa65" "$S/s-mldsa65" "$NAME" "$(date -u +%Y-%m-%d)" "$(date -u -d '+90 days' +%Y-%m-%d)" 2>&1 >/dev/null); then
  rm -rf "$S/c-mldsa65.pem" "$S/c-mldsa65.key" "$S/s-mldsa65"
  SGAPS=$(jq -cn --arg r "LAB GAP: the ML-DSA-65 lab credentials could not be minted: $(tail -c 600 <<< "$mint_err" | tr '\n\t' '  ')" '{mldsa65: $r}')
fi
. "$(dirname "$0")/tlsfuzzer-deal.sh"
MAP=$(tf_map "$S")

# One subject per run profile.
declare -A SPORT=() SWHY=()
while IFS=$'\t' read -r kind key subj _ _; do
  [ "$kind" = profile ] && [ "$subj" != - ] || continue
  [ -n "${SPORT[$subj]:-}${SWHY[$subj]:-}" ] && continue
  case $subj in
    rsa) boot_subject rsa "$S/s-rsa/cert.pem" "$S/s-rsa/key.pem" ;;
    # tlslite --reqcert REQUESTS a client certificate (a client may send none): the listener's opt-in client_auth optional.
    # A core without that setting refuses the key at boot; it is then booted with mandatory mTLS, and the verdict says so.
    rsa-reqcert) boot_subject rsa-reqcert "$S/s-rsa/cert.pem" "$S/s-rsa/key.pem" "$S/ca.pem" optional
      if [ -n "$SUBJECT_SERVED" ] && grep -q client_auth "$CONFORMANCE_OUT/subject-rsa-reqcert.log"; then
        boot_subject rsa-reqcert "$S/s-rsa/cert.pem" "$S/s-rsa/key.pem" "$S/ca.pem"
        RQNOTE="; the subject has no client_auth optional setting: profile 1 ran against mandatory mTLS"
      fi ;;
    rsa-pss) boot_subject rsa-pss "$S/s-rsa-pss/cert.pem" "$S/s-rsa-pss/key.pem" ;;
    ec) boot_subject ec "$S/s-ec/cert.pem" "$S/s-ec/key.pem" ;;
    ed25519) boot_subject ed25519 "$S/s-ed25519/cert.pem" "$S/s-ed25519/key.pem" ;;
    # Profile 14: an ML-DSA-65 server (the rustls aws-lc-rs provider signs ML-DSA). Not booted when its credential
    # could not be minted: its entries are then a LAB GAP and never run.
    mldsa65) if jq -e 'has("mldsa65")' <<< "$SGAPS" > /dev/null; then SUBJECT_PORT=0; SUBJECT_SERVED=$(jq -r .mldsa65 <<< "$SGAPS")
             else boot_subject mldsa65 "$S/s-mldsa65/cert.pem" "$S/s-mldsa65/key.pem"; fi ;;
    *) verdict fail "$std" "$plan" "$V" "$A names an unknown subject $subj"; exit 1 ;;
  esac
  SPORT[$subj]=$SUBJECT_PORT; SWHY[$subj]=$SUBJECT_SERVED
done < <(grep -v '^#' "$A")

# The jobs: every test entry of every run profile, minus the profiles, scripts, argument files and entries the table
# names NOT APPLICABLE (published as upstream/not-applicable.tsv; they count as not-run, never as passed); the rest runs.
# Arguments (tf_args): upstream's, minus -e/-x/-X/--exc (every probe runs) and -h/-p (the subject's), with each test
# credential mapped to its lab file (an unmapped one is refused: that script is red with the harness's reason, upstream's
# file never reaches it), and with each `arg` row of the table applied: an upstream argument that describes
# the tlslite-ng server (its signature algorithms, its cipher suites, its HRR cookie, ...) is replaced by the one that
# describes this subject, as the script's own --help defines it. No script and no probe is changed.
# Reasons (tf_reason): the table's rows, then a LAB GAP for an entry whose lab credential or subject was not minted.
# Sharding (optional first argument i/N): tlsfuzzer-deal.sh tf_deal deals every required entry (a runnable one or a LAB
# GAP) to exactly one shard, entry k to shard ((k - 1) mod N) + 1; NOT APPLICABLE entries are published by every shard.
UP="$CONFORMANCE_OUT/upstream"; : > "$S/jobs"; printf 'profile\tscript\targuments\treason\n' > "$UP/not-applicable.tsv"; printf 'profile\tscript\targuments\treason\n' > "$UP/lab-gaps.tsv"
SHARD=${1:-1/1}; SI=${SHARD%/*}; SN=${SHARD#*/}
[[ $SI =~ ^[1-9][0-9]*$ && $SN =~ ^[1-9][0-9]*$ ]] && [ "$SI" -le "$SN" ] || { verdict fail "$std" "$plan" "$V" "bad shard $SHARD (i/N)"; exit 1; }
n=0
while IFS=$'\t' read -r place seq p subj name args own why; do
  case $place in
    not-applicable) printf '%s\t%s\t%s\t%s\n' "$p" "$name" "$own" "$why" >> "$UP/not-applicable.tsv"; continue ;;
    lab-gap) printf '%s\t%s\t%s\t%s\n' "$p" "$name" "$own" "$why" >> "$UP/lab-gaps.tsv"; continue ;;
  esac
  n=$((n + 1))
  over=$(awk -F'\t' -v p="$p" -v s="$name" '$1 == "arg" && $2 == s && ($3 == "*" || $3 == p) { i = index($4, " "); printf "%s\t%s\n", substr($4, 1, i - 1), substr($4, i + 1) }' "$A" \
    | jq -R -s -c 'split("\n") | map(select(. != "") | split("\t") | {flag: .[0], value: .[1]})')
  run=$(tf_args "$MAP" "$over" "$args" 2> "$S/refused") \
    || run=$(jq -cn --arg why "$(tr '\n' ' ' < "$S/refused")" '["REFUSED", $why]')
  printf '%s\t%s\t%s\t%s\t%s\n' "$seq" "$p" "$name" "$subj" "$run" >> "$S/jobs"
done < <(while IFS=$'\t' read -r p subj name args own; do
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(tf_reason "$A" "$MAP" "$SGAPS" "$p" "$subj" "$name" "${own:--}" "$args")" "$p" "$subj" "$name" "$args" "${own:--}"
done < <(tf_entries "$M" "$A") \
  | tf_deal "$SI" "$SN")

run_one() {
  local seq p name subj args port log
  IFS=$'\t' read -r seq p name subj args <<< "$1"
  log="$UP/tlsfuzzer-p$p-$seq-${name%.py}.log"; port=${SPORT[$subj]}
  if [ -n "${SWHY[$subj]}" ]; then echo "${SWHY[$subj]}" > "$log"; echo 1 > "$S/rc/$seq"; return; fi
  mapfile -t a < <(jq -r '.[]' <<< "$args")
  # A credential tf_args refused: the script does not run; its log says why (ours), and it is red with no summary.
  if [ "${a[0]:-}" = REFUSED ]; then printf 'harness (ours): not run: %s\n' "${a[1]:-}" > "$log"; echo 1 > "$S/rc/$seq"; return; fi
  (cd "$SRC" && PYTHONPATH=. timeout 900 "$S/venv/bin/python" "scripts/$name" -h 127.0.0.1 -p "$port" "${a[@]}") > "$log" 2>&1
  echo $? > "$S/rc/$seq"
}
export -f run_one; export UP S SRC
# Bash cannot export arrays: hand them over as declarations.
ARRAYS=$(declare -p SPORT SWHY)
tr '\n' '\0' < "$S/jobs" | xargs -0 -P "$(nproc)" -I{} bash -c "$ARRAYS"'; run_one "$1"' _ {}

# Per-probe NOT APPLICABLE (PM ruling, 1 Dec; the table's probe rows, judged by tlsfuzzer-deal.sh tf_probe_na): a failed
# probe a row names leaves the failures only when its log shows the row's refusal (an alert or handshake failure,
# verbatim); it then counts as not-run, never passed, and is published with its reason in
# upstream/not-applicable-probes.tsv. A script whose every failure is such a probe ends with upstream's exit 1 (it saw
# failures): that exit is accepted then, and only then, and only when its closing checks failed for no reason but the
# excused runs (tf_checks_explained); any other non-zero exit (a timeout, a crash, a duplicated value) stays red.
printf 'profile\tscript\tseq\tprobe\treason\n' > "$UP/not-applicable-probes.tsv"
sp=0; sf=0; ss=0; sn=0; broken=(); red=()
while IFS=$'\t' read -r seq p name _; do
  log="$UP/tlsfuzzer-p$p-$seq-${name%.py}.log"
  if read -r a b c <<< "$(tf_tally "$log")" && [ -n "${c:-}" ]; then
    pn=0; rc=$(cat "$S/rc/$seq" 2>/dev/null)
    if [ "$b" -gt 0 ]; then
      tf_probe_na "$A" "$p" "$name" "$log" > "$S/probes-$seq"
      pn=$(grep -c '^na' "$S/probes-$seq")
      # More judged probes than the summary's failures: the log is not what the judge read it as; nothing is excused.
      if [ "$pn" -le "$b" ]; then
        awk -F'\t' -v p="$p" -v s="$name" -v q="$seq" '$1 == "na" { print p "\t" s "\t" q "\t" $2 "\t" $3 }' "$S/probes-$seq" >> "$UP/not-applicable-probes.tsv"
      else pn=0; fi
    fi
    b=$((b - pn)); sp=$((sp + a)); sf=$((sf + b)); ss=$((ss + c)); sn=$((sn + pn))
    { [ "$b" = 0 ] && { [ "$rc" = 0 ] || { [ "$pn" -gt 0 ] && [ "$rc" = 1 ] && tf_checks_explained "$log" "$pn"; }; }; } || red+=("p$p:$name")
  else
    broken+=("p$p:$name"); red+=("p$p:$name")
  fi
done < "$S/jobs"

# Control health (ours): the certificate-verify script against the pinned nginx.
L="$CONFORMANCE_OUT/legs"; cv() { (cd "$SRC" && PYTHONPATH=. timeout 900 "$S/venv/bin/python" scripts/test-tls13-certificate-verify.py -h 127.0.0.1 -p "$2" -k "$S/c-rsa.key" -c "$S/c-rsa.pem" -n 0) > "$1" 2>&1; }
control=not-run; negative=not-run
if PEER_CERT="$S/s-rsa/cert.pem" PEER_KEY="$S/s-rsa/key.pem" nginx_peer control "    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_client_certificate $S/ca.pem; ssl_verify_client optional;
    location / { return 200 \"tlsfuzzer control\\n\"; }"; then
  cv "$L/control-cv.log" "$PEER_PORT"; crc=$?; read -r _ cf _ <<< "$(tf_tally "$L/control-cv.log")"
  control=fail; [ "$crc" -eq 0 ] && [ "${cf:-x}" = 0 ] && control=pass
fi
if PEER_CERT="$S/s-rsa/cert.pem" PEER_KEY="$S/s-rsa/key.pem" nginx_peer negative "    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_verify_client off;
    location / { return 200 \"tlsfuzzer negative control\\n\"; }"; then
  cv "$L/negative-cv.log" "$PEER_PORT"; nrc=$?; read -r _ nf _ <<< "$(tf_tally "$L/negative-cv.log")"
  negative=not-red; [ "$nrc" -ne 0 ] && [ "${nf:-0}" -gt 0 ] && negative=graded-red
fi
jq -n --arg c "$control" --arg n "$negative" '{origin: "ours", control: $c, negative_control: $n}' > "$L/controls.json"

report tlsfuzzer "$V" "$sp" "$sf" "$ss" "$control" "$negative"
na=$(($(wc -l < "$UP/not-applicable.tsv") - 1))
lab_gaps=$(($(wc -l < "$UP/lab-gaps.tsv") - 1))
printf '%s\n' "${broken[@]}" | jq -R -s 'split("\n") | map(select(. != "")) | {origin: "ours", missing_summaries: .}' > "$UP/harness-errors.json"
why="$n scripts run ($na entries not applicable, upstream/not-applicable.tsv; $sn failed probes not applicable by their refusal, upstream/not-applicable-probes.tsv; $lab_gaps required entries blocked by lab gaps, upstream/lab-gaps.tsv): $sp passed, $sf failed, $ss skipped probes; red scripts: ${red[*]:-none}; without summary: ${broken[*]:-none}; control health (ours): control $control, negative control $negative${RQNOTE:-}"
if [ "$n" -gt 0 ] && [ "$sf" = 0 ] && [ ${#red[@]} = 0 ] && [ "$lab_gaps" = 0 ]; then
  verdict pass "$std" "$plan" "$V" "$why"
else
  verdict fail "$std" "$plan" "$V" "$(cut -c1-3000 <<< "$why")"; exit 1
fi
