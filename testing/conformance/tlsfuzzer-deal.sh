# Sourced by tlsfuzzer.sh (and its tests, transport-http/tests/tlsfuzzer_deal.rs and tlsfuzzer_lab.rs): the launcher's
# selection functions, tf_map, tf_reason, tf_args and tf_deal. Shell and jq only.
#
# tf_map <lab dir>: the JSON map from the test credentials upstream's entries name (tlslite-ng's tests/*.pem; `srv:` for
# --srv-key/--srv-cert) to the lab files minted per run in <lab dir> (never under CONFORMANCE_OUT, never committed).
# Upstream's own files are never used: they are expired, flagged CA, or (ML-DSA-65) issued by "O=Example CA" for
# serverAuth. ML-DSA-65 comes from busbar-conformance-mint, the rest from host openssl (tlsfuzzer.sh).
tf_map() {
  jq -n --arg s "$1" '{
  "tests/clientX509Key.pem": "\($s)/c-rsa.key", "tests/clientX509Cert.pem": "\($s)/c-rsa.pem",
  "tests/serverX509Key.pem": "\($s)/c-rsa.key", "tests/serverX509Cert.pem": "\($s)/c-rsa.pem",
  "tests/clientRSAPSSKey.pem": "\($s)/c-rsapss.key", "tests/clientRSAPSSCert.pem": "\($s)/c-rsapss.pem",
  "tests/serverECKey.pem": "\($s)/c-ec.key", "tests/serverECCert.pem": "\($s)/c-ec.pem",
  "tests/serverEd25519Key.pem": "\($s)/c-ed25519.key", "tests/serverEd25519Cert.pem": "\($s)/c-ed25519.pem",
  "tests/serverMldsa65Key.pem": "\($s)/c-mldsa65.key", "tests/serverMldsa65Cert.pem": "\($s)/c-mldsa65.pem",
  "srv:tests/serverX509Key.pem": "\($s)/s-rsa/key.pem", "srv:tests/serverX509Cert.pem": "\($s)/s-rsa/cert.pem"}'
}

# tf_entries <manifest> <table>: every test entry of upstream's tests/tlslite-ng.json, one per line:
# "<profile>\t<subject>\t<script>\t<arguments JSON>\t<its own upstream arguments, space-joined>", the subject from the
# table's profile rows. The arguments JSON is written as is (JSON text holds no raw tab or newline), never through
# @tsv, which doubles every backslash and so broke an argument holding a quote or \r\n; the own arguments keep @tsv's
# form, the form the table's entry rows are written in.
tf_entries() {
  jq -r --slurpfile a <(awk -F'\t' '$1 == "profile" { print "{\"p\":" $2 ",\"s\":\"" $3 "\"}" }' "$2") \
    'to_entries[] | .key as $p | ($a | map(select(.p == $p))[0].s) as $s | .value as $v
     | $v.tests[] | "\($p)\t\($s // "")\t\(.name)\t\(($v.common_arguments // []) + (.arguments // []) | tojson)\t\([(.arguments // []) | join(" ")] | @tsv)"' "$1"
}

# tf_reason <table> <map> <subject gaps> <profile> <subject> <script> <its upstream arguments or -> <arguments JSON>:
# the entry's NOT APPLICABLE or LAB GAP reason, or - when it runs. In order: the table's profile, script and entry rows;
# its argfile rows; a LAB GAP of the entry's subject (<subject gaps>: JSON {subject: reason}, a subject whose own
# credential could not be minted); a LAB GAP for a lab credential of the map that was not minted (its file is missing).
tf_reason() {
  local table=$1 map=$2 gaps=$3 p=$4 subj=$5 name=$6 own=$7 args=$8 why a lab
  why=$(awk -F'\t' -v p="$p" -v s="$name" -v o="$own" '($1 == "profile" && $2 == p && $3 == "-") || ($1 == "script" && $2 == s) || ($1 == "entry" && $2 == s && ($3 == "*" || $3 == p) && $4 == o) { print $5; exit }' "$table")
  [ -n "$why" ] || why=$(jq -r '.[]' <<< "$args" | while read -r a; do awk -F'\t' -v a="$a" '$1 == "argfile" && $2 == a { print $5; exit }' "$table"; done | head -1)
  [ -n "$why" ] || why=$(jq -r --arg s "$subj" '.[$s] // empty' <<< "$gaps")
  if [ -z "$why" ]; then
    while IFS=$'\t' read -r a lab; do
      [ -e "$lab" ] || { why="LAB GAP: the lab credential for $a ($lab) was not minted in this run"; break; }
    done < <(jq -r --argjson m "$map" '. as $v | range(0; length) as $i | select($i > 0 and ($v[$i - 1] | IN("-k", "-c"))) | $v[$i] | select($m[.] != null) | "\(.)\t\($m[.])"' <<< "$args")
  fi
  printf '%s\n' "${why:--}"
}

# tf_args <map> <overrides JSON [{flag, value}]> <arguments JSON>: the arguments a script runs with, as JSON: upstream's,
# minus -e/-x/-X/--exc (every probe runs) and -h/-p (the subject's), with each test credential mapped to its lab file and
# each `arg` override of the table applied (a value of - drops a valueless flag; + adds one, once). A credential the
# map lacks is refused (exit 5, named on stderr): upstream's file is never passed through.
tf_args() {
  jq -c --argjson m "$1" --argjson o "$2" 'reduce .[] as $a ({out: [], skip: false, prev: null};
      if .skip then .skip = false
      elif ($a | IN("-e", "-x", "-X", "--exc", "-h", "-p")) then .skip = true
      elif ($o | map(.flag) | index($a)) != null then (if ($o[] | select(.flag == $a) | .value) | IN("-", "+") then . else .skip = true end)
      elif (.prev | IN("-k", "-c")) then (if $m[$a] != null then .out += [$m[$a]] else error("unmapped upstream credential \($a) after \(.prev)") end)
      elif (.prev | IN("--srv-key", "--srv-cert")) then (if $m["srv:" + $a] != null then .out += [$m["srv:" + $a]] else error("unmapped upstream credential \($a) after \(.prev)") end)
      else .out += [$a] end | .prev = $a) | .out + [$o[] | select(.value != "-") | if .value == "+" then .flag else .flag, .value end]' <<< "$3"
}

# tf_deal <i> <N>: deals TLSfuzzer test entries to shard i of N (tlsfuzzer.sh i/N; 1/1 is the whole list).
# stdin, one entry per line: "<reason>\t<rest>", where <reason> is the entry's NOT APPLICABLE or LAB GAP reason from
# tlsfuzzer-applicability.tsv, or - when the entry runs; <rest> is passed through untouched.
# stdout: "<placement>\t<seq>\t<rest>\t<reason>" for every entry this shard owns:
#   not-applicable  (seq -): published by every shard; the plan is the same everywhere, and it never counts as run;
#   lab-gap         required coverage the lab cannot supply: it takes a sequence number like a runnable entry, so it
#                   is dealt to exactly ONE shard and makes only that shard red, not every shard;
#   run             a runnable entry dealt here.
# Required entries (lab gaps and runnable ones) share one sequence; entry k goes to shard ((k - 1) mod N) + 1.
tf_deal() {
  local i=$1 n=$2 seq=0 line why rest place
  while IFS= read -r line; do
    why=${line%%$'\t'*}; rest=${line#*$'\t'}
    case $why in
      -) place=run ;;
      "LAB GAP:"*) place=lab-gap ;;
      *) printf 'not-applicable\t-\t%s\t%s\n' "$rest" "$why"; continue ;;
    esac
    seq=$((seq + 1))
    [ $(( (seq - 1) % n + 1 )) -eq "$i" ] || continue
    printf '%s\t%03d\t%s\t%s\n' "$place" "$seq" "$rest" "$why"
  done
}
