#!/usr/bin/env bash
# Checks scripts/fuzz.sh without fuzzing: a scratch fuzz folder and a
# stand-in for cargo that ends as a fuzzer would (clean, crashed with an
# input kept, or with an input kept and a zero status).
#
# - the default targets are the [[bin]] names of Cargo.toml, all of them;
# - a crash makes the run fail, names the target, and the targets after it
#   still run;
# - an input left under artifacts/ fails the run even with a zero status;
# - a clean run succeeds; an input from an earlier run is not counted again.
set -Eeuo pipefail
F="$(cd "$(dirname "$0")" && pwd)/fuzz.sh"
w="$(mktemp -d)"; trap 'rm -rf -- "$w"' EXIT
fail() { echo "test-fuzz-script: $*" >&2; exit 1; }

mkdir -p "$w/fuzz/fuzz_targets" "$w/fuzz/seeds/alpha"
cat > "$w/fuzz/Cargo.toml" <<'TOML'
[package]
name = "scratch-fuzz"

[dependencies]
name = "not-a-target"

[[bin]]
name = "alpha"
path = "fuzz_targets/alpha.rs"

[[bin]]
name   =  "crashes"   # a comment
path = "fuzz_targets/crashes.rs"

[[bin]]
name = "leaves_input"
path = "fuzz_targets/leaves_input.rs"

[[bin]]
name = "omega"
path = "fuzz_targets/omega.rs"

[profile.release]
name = "not-a-target-either"
TOML
for t in alpha crashes leaves_input omega; do : > "$w/fuzz/fuzz_targets/$t.rs"; done
# cargo fuzz run <target> <corpus> [seeds] -- <options>
cat > "$w/cargo" <<'SH'
#!/usr/bin/env bash
t="$3"
echo "$t" >> "$FUZZ_RAN"
echo "#100 DONE cov: 1"
case "$t" in
  crashes) mkdir -p "artifacts/$t"; echo x > "artifacts/$t/crash-1"; echo "==1== ERROR: libFuzzer: deadly signal"; exit 77 ;;
  leaves_input) [ -n "${FUZZ_QUIET:-}" ] || { mkdir -p "artifacts/$t"; echo x > "artifacts/$t/timeout-1"; }; exit 0 ;;
esac
exit 0
SH
chmod +x "$w/cargo"
export FUZZ_DIR="$w/fuzz" FUZZ_CARGO="$w/cargo" FUZZ_RAN="$w/ran"

[ "$("$F" --list | tr '\n' ' ')" = "alpha crashes leaves_input omega " ] || fail "--list: $("$F" --list | tr '\n' ' ')"
[ "$(FUZZ_DIR="$(dirname "$F")/../fuzz" "$F" --list | wc -l | tr -d ' ')" = "$(grep -c '^\[\[bin\]\]' "$(dirname "$F")/../fuzz/Cargo.toml")" ] \
  || fail "the real fuzz folder: --list does not name every [[bin]]"

: > "$w/ran"
if "$F" 1 >"$w/out" 2>&1; then fail "a run with a crash succeeded: $(cat "$w/out")"; fi
[ "$(tr '\n' ' ' < "$w/ran")" = "alpha crashes leaves_input omega " ] || fail "not every target ran after the crash: $(tr '\n' ' ' < "$w/ran")"
grep -q '^fuzz: FAILED: crashes leaves_input$' "$w/out" || fail "the failed targets are not named: $(cat "$w/out")"
grep -q '!! crashes: the fuzzer ended with status 77; new inputs kept:' "$w/out" || fail "the crash's status is hidden: $(cat "$w/out")"
grep -q 'fuzz/artifacts/crashes/crash-1' "$w/out" || fail "the kept input is not named"
grep -q '!! leaves_input: the fuzzer ended with status 0; new inputs kept:' "$w/out" || fail "an input kept with status 0 was missed"

: > "$w/ran"
"$F" 1 alpha omega >"$w/out" 2>&1 || fail "a clean run failed: $(cat "$w/out")"
grep -q '^fuzz: 2 targets, no crash$' "$w/out" || fail "clean summary: $(cat "$w/out")"
[ "$(tr '\n' ' ' < "$w/ran")" = "alpha omega " ] || fail "named targets: $(tr '\n' ' ' < "$w/ran")"

# The input of the earlier run is still there; a run that adds none is clean.
FUZZ_QUIET=1 "$F" 1 leaves_input >"$w/out" 2>&1 || fail "an old input was counted again: $(cat "$w/out")"

if "$F" 1 nosuch >"$w/out" 2>&1; then fail "an unknown target was accepted"; fi
if "$F" abc >"$w/out" 2>&1; then fail "a time that is not a number was accepted"; fi
echo "test-fuzz-script: all checks passed"
