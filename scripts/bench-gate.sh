#!/usr/bin/env bash
# Benchmark regression gate (docs/BENCHMARKS.md, "Regression gate").
#
# Runs scripts/bench.sh with a baseline image A and a candidate image B
# interleaved round by round (A, B, A, B, ...: drift on the host hits both
# alike), then compares them per round:
#
#   d_i = ln(rps_B_i / rps_A_i)        throughput, paired by round
#   e_i = ln(p99_B_i / p99_A_i)        latency, paired by round
#
# A metric regresses when the median over the rounds is worse than BOTH
#   - the minimum effect (--max-drop for throughput, --max-p99-rise for
#     p99): smaller changes do not matter even when real, and
#   - K times the round-to-round noise, noise = 1.4826 * MAD of the
#     paired values (a robust standard deviation): a change inside the
#     noise of this host is not evidence.
# Medians and MAD ignore one wild round; pairing removes slow drift. Any
# request error in a B round also fails the gate.
#
# Exit: 0 no regression, 1 regression, 2 usage or setup error.
#
# Usage:
#   scripts/bench-gate.sh [options] BASELINE_IMAGE CANDIDATE_IMAGE
#   scripts/bench-gate.sh [options] --from RESULTS.jsonl
#     --rounds N        interleaved rounds (default 5, at least 3)
#     --secs S          measured seconds per run (default 10)
#     --conns C         client connections (default 64)
#     --max-drop P      tolerated throughput drop in percent (default 5)
#     --max-p99-rise P  tolerated p99 rise in percent (default 10)
#     --noise-k K       noise multiplier (default 2)
#     --candidate-cpus Q  run B with Q CPUs instead of 2 (to prove the gate
#                       catches a known regression; never for real runs)
#     --from FILE       judge an existing bench.sh results file whose
#                       proxies are exactly two (first seen = A)
# Images are given as name:tag. They are tagged ployrix-gateway:gate-<run>-a
# and -b for bench.sh (the same image may be both: an A/A run) and those
# tags are removed again; nothing else is touched.
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rounds=5 secs=10 conns=64 max_drop=5 max_p99=10 k=2 cand_cpus="" from=""
usage() { sed -n '2,/^set -E/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }
num() { [[ "$2" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$1 needs a number, got '$2'" >&2; exit 2; }; }
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rounds) num "$1" "${2:-}"; rounds="$2"; shift 2 ;;
    --secs) num "$1" "${2:-}"; secs="$2"; shift 2 ;;
    --conns) num "$1" "${2:-}"; conns="$2"; shift 2 ;;
    --max-drop) num "$1" "${2:-}"; max_drop="$2"; shift 2 ;;
    --max-p99-rise) num "$1" "${2:-}"; max_p99="$2"; shift 2 ;;
    --noise-k) num "$1" "${2:-}"; k="$2"; shift 2 ;;
    --candidate-cpus) num "$1" "${2:-}"; cand_cpus="$2"; shift 2 ;;
    --from) from="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    -*) echo "unknown option $1" >&2; usage ;;
    *) args+=("$1"); shift ;;
  esac
done
[[ "$rounds" =~ ^[0-9]+$ ]] && [ "$rounds" -ge 3 ] || { echo "--rounds must be a whole number of at least 3" >&2; exit 2; }

if [ -z "$from" ]; then
  [ ${#args[@]} -eq 2 ] || usage
  base="${args[0]}" cand="${args[1]}"
  for i in "$base" "$cand"; do
    docker image inspect "$i" >/dev/null 2>&1 || { echo "image $i not found (build it first)" >&2; exit 2; }
  done
  run="gate-$(date +%s)-$$"
  ta="ployrix-gateway:$run-a" tb="ployrix-gateway:$run-b"
  untag() {
    # Only our tags, and only while the image keeps another name.
    local t
    for t in "$ta" "$tb"; do
      if [ "$(docker image inspect -f '{{len .RepoTags}}' "$t" 2>/dev/null || echo 0)" -gt 1 ]; then
        docker image rm "$t" >/dev/null 2>&1 || true
      fi
    done
  }
  trap untag EXIT
  docker tag "$base" "$ta"
  docker tag "$cand" "$tb"
  pb="$tb"; [ -n "$cand_cpus" ] && pb="$tb%$cand_cpus"
  log="$(mktemp)"
  "$here/scripts/bench.sh" "$conns" "$secs" "$rounds" "$ta" "$pb" | tee "$log" >&2
  from=$(sed -n 's/^results: //p' "$log" | tail -1)
  rm -f "$log"
  [ -n "$from" ] && [ -f "$from" ] || { echo "bench.sh wrote no results" >&2; exit 2; }
fi
[ -f "$from" ] || { echo "no results file $from" >&2; exit 2; }

# One line per run: round proxy rps p99_us errors.
rows=$(sed -n 's/.*"round":\([0-9]*\),"proxy":"\([^"]*\)".*"errors":\([0-9]*\).*"p99_us":\([0-9]*\).*"rps":\([0-9.]*\).*/\1 \2 \5 \4 \3/p' "$from")
[ -n "$rows" ] || { echo "no runs in $from" >&2; exit 2; }

awk -v la="${base:-}" -v lb="${cand:-}${cand_cpus:+ at $cand_cpus CPUs}" -v max_drop="$max_drop" -v max_p99="$max_p99" -v k="$k" -v src="$from" '
function sort(a, n,   i, j, t) { for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j+1] = a[j]; a[j+1] = t } }
function median(a, n,   b, i) { for (i = 1; i <= n; i++) b[i] = a[i]; sort(b, n); return (n % 2) ? b[(n+1)/2] : (b[n/2] + b[n/2+1]) / 2 }
function mad(a, n, m,   b, i) { for (i = 1; i <= n; i++) b[i] = (a[i] > m) ? a[i] - m : m - a[i]; return 1.4826 * median(b, n) }
function pct(x) { return sprintf("%+.1f%%", (exp(x) - 1) * 100) }
{
  if (!($2 in seen)) { seen[$2] = ++np; name[np] = $2 }
  p = seen[$2]; rps[p, $1] = $3; p99[p, $1] = $4; err[p] += $5; got[p, $1] = 1
  if ($1 > maxr) maxr = $1
}
END {
  if (la != "") { name[1] = la; name[2] = lb }
  if (np != 2) { printf "need exactly two proxies in %s, found %d\n", src, np > "/dev/stderr"; exit 2 }
  n = 0
  for (r = 1; r <= maxr; r++) if (got[1, r] && got[2, r] && rps[1, r] > 0 && p99[1, r] > 0 && p99[2, r] > 0) {
    n++; d[n] = log(rps[2, r] / rps[1, r]); e[n] = log(p99[2, r] / p99[1, r])
    printf "round %d  A %9.0f req/s p99 %6d us   B %9.0f req/s p99 %6d us   %s req/s  %s p99\n", r, rps[1, r], p99[1, r], rps[2, r], p99[2, r], pct(d[n]), pct(e[n])
  }
  if (n < 3) { printf "only %d complete rounds; at least 3 are needed\n", n > "/dev/stderr"; exit 2 }
  md = median(d, n); nd = mad(d, n, md); me = median(e, n); ne = mad(e, n, me)
  # Thresholds on the log scale: a drop of P % is ln(1 - P/100).
  td = -log(1 - max_drop / 100); te = log(1 + max_p99 / 100)
  bad = 0
  printf "throughput: median %s, noise %.1f%% -> ", pct(md), nd * 100
  if (-md > td && -md > k * nd) { print "REGRESSION"; bad = 1 } else print "ok"
  printf "p99:        median %s, noise %.1f%% -> ", pct(me), ne * 100
  if (me > te && me > k * ne) { print "REGRESSION"; bad = 1 } else print "ok"
  if (err[2] > 0) { printf "errors in the candidate: %d -> REGRESSION\n", err[2]; bad = 1 }
  printf "gate: %s (A %s, B %s; %d rounds; limits: drop %s%%, p99 rise %s%%, %s x noise)\n", bad ? "FAIL" : "PASS", name[1], name[2], n, max_drop, max_p99, k
  exit bad
}' <<<"$rows"
