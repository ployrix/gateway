#!/bin/sh
# The cargo features of ployrix-gateway in the released programs and images,
# besides the default ones: the one place that names them.
#   scripts/features.sh                       prints them, comma-separated
#   scripts/features.sh release,kubernetes    prints that list with `release`
#                                             replaced by them, each name once
# POSIX sh: the Rust image Dockerfile.source builds in has no bash.
set -eu
# Not here: `kubernetes` (4 MB; it has an image of its own) and the
# `ai-gateway` preview.
release="docker http3 brotli zstd otel dns-check"
out=""
old_ifs="$IFS"; IFS=','
for f in ${1-release}; do
  IFS="$old_ifs"
  [ "$f" != release ] || f="$release"
  for x in $f; do
    case "$x" in *[!a-z0-9-]*) printf 'features.sh: bad feature name: %s\n' "$x" >&2; exit 1 ;; esac
    case ",$out," in *",$x,"*) ;; *) out="${out:+$out,}$x" ;; esac
  done
  IFS=','
done
printf '%s\n' "$out"
