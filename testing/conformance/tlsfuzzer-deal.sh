# Sourced by tlsfuzzer.sh (and its test, transport-http/tests/tlsfuzzer_deal.rs); defines tf_deal only.
#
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
