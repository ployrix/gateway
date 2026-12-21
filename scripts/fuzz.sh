#!/usr/bin/env bash
# Runs cargo-fuzz targets for a bounded time each, starting from the seeds
# in fuzz/seeds. Needs a nightly toolchain and cargo-fuzz; FUZZ_TOOLCHAIN
# names a dated one (nightly-YYYY-MM-DD), default `nightly`.
#   scripts/fuzz.sh [seconds-per-target] [target...]
#   scripts/fuzz.sh --list          the targets, one a line (runs nothing)
# Without targets: every [[bin]] of fuzz/Cargo.toml, so a new target is run
# without being added here.
#
# Every target is run, also after another one crashed. The exit status is
# 1 when any target ended with an error (a crash, a build failure) or left
# an input under fuzz/artifacts/<target> that was not there before, and the
# last lines name those targets.
set -euo pipefail
# FUZZ_DIR: another fuzz folder (tests of this script use a scratch one).
cd "${FUZZ_DIR:-$(dirname "$0")/../fuzz}"

# The names of the [[bin]] tables of Cargo.toml, in file order.
all_targets() {
  awk '
    /^\[\[bin\]\]/ { in_bin = 1; next }
    /^\[/          { in_bin = 0 }
    in_bin && /^name[ \t]*=/ {
      line = $0
      sub(/^name[ \t]*=[ \t]*"/, "", line); sub(/".*$/, "", line)
      print line
    }
  ' Cargo.toml
}

if [ "${1:-}" = --list ]; then all_targets; exit 0; fi
secs="${1:-60}"
shift || true
[[ "$secs" =~ ^[0-9]+$ ]] || { echo "fuzz: seconds per target must be a number, not '$secs'" >&2; exit 2; }
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  while IFS= read -r t; do targets+=("$t"); done < <(all_targets)
fi
[ ${#targets[@]} -gt 0 ] || { echo "fuzz: no [[bin]] target in fuzz/Cargo.toml" >&2; exit 2; }
for t in "${targets[@]}"; do
  [[ "$t" =~ ^[a-z0-9_]+$ ]] || { echo "fuzz: bad target name '$t'" >&2; exit 2; }
  [ -f "fuzz_targets/$t.rs" ] || { echo "fuzz: no such target: $t (fuzz/fuzz_targets/$t.rs)" >&2; exit 2; }
done

# FUZZ_CARGO: the cargo to run (tests of this script set it); otherwise the
# nightly toolchain's.
if [ -z "${FUZZ_CARGO:-}" ]; then
  toolchain="${FUZZ_TOOLCHAIN:-nightly}"
  [[ "$toolchain" =~ ^nightly(-[0-9]{4}-[0-9]{2}-[0-9]{2})?$ ]] \
    || { echo "fuzz: FUZZ_TOOLCHAIN must be nightly or nightly-YYYY-MM-DD, not '$toolchain'" >&2; exit 2; }
  # Two steps: a failing rustup inside a nested $(...) would not stop here.
  nightly_cargo="$(rustup which --toolchain "$toolchain" cargo)"
  nightly_bin="$(dirname "$nightly_cargo")"
  export PATH="$nightly_bin:$PATH"
  export RUSTC="$nightly_bin/rustc"
  FUZZ_CARGO=cargo
fi

# Inputs a target has left under artifacts/ (crashes, timeouts, leaks).
artifacts_of() { [ ! -d "artifacts/$1" ] || find "artifacts/$1" -type f | LC_ALL=C sort; }

failed=()
for t in "${targets[@]}"; do
  corpus="corpus/$t"
  mkdir -p "$corpus"
  echo "== $t (${secs}s)"
  before="$(artifacts_of "$t")"
  seeds=()
  [ -d "seeds/$t" ] && seeds=("seeds/$t")
  status=0
  # The fuzzer's own status, not grep's: PIPESTATUS, with errexit and
  # pipefail off for this one pipeline so that the next target still runs.
  set +e +o pipefail
  "$FUZZ_CARGO" fuzz run "$t" "$corpus" ${seeds[@]+"${seeds[@]}"} -- \
    -max_total_time="$secs" -max_len=4096 -print_final_stats=1 2>&1 \
    | grep -E "^(#[0-9]+ +DONE|stat::number_of_executed_units|stat::peak_rss|==[0-9]+==|SUMMARY|thread|panicked|Done|error|ERROR|artifact_prefix|Test unit written)"
  status="${PIPESTATUS[0]}"
  set -e -o pipefail
  new="$(comm -13 <(printf '%s\n' "$before") <(artifacts_of "$t") | sed '/^$/d')"
  if [ "$status" -ne 0 ] || [ -n "$new" ]; then
    failed+=("$t")
    echo "!! $t: the fuzzer ended with status $status${new:+; new inputs kept:}"
    [ -z "$new" ] || printf '   fuzz/%s\n' $new
  fi
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "fuzz: FAILED: ${failed[*]}" >&2
  exit 1
fi
echo "fuzz: ${#targets[@]} targets, no crash"
