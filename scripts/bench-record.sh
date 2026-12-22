# shellcheck shell=bash
# Sourced by scripts/bench.sh and scripts/bench-php.sh. Writes, next to a run's
# results (<name>.jsonl), the folder <name>.run/ with everything needed to
# publish or repeat the run: the exact configuration files each server got,
# the images resolved to digests, the host, the commit and the arguments.
#   record_run <results.jsonl> <work dir> <arguments> <image>...
# shellcheck disable=SC2154 # `here` is the sourcing script's
record_run() {
  local out="$1" work="$2" args="$3"; shift 3
  local dir="${out%.jsonl}.run"
  mkdir -p "$dir"
  find "$work" -maxdepth 2 -type f \( -name '*.json' -o -name '*.yml' -o -name '*.conf' \
    -o -name 'Caddyfile' -o -name '*.php' -o -name '*.xml' \) -size -256k -print0 \
    | while IFS= read -r -d '' f; do cp "$f" "$dir/$(basename "$f")"; done
  {
    echo "date $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit $(git -C "$here" rev-parse HEAD 2>/dev/null || echo unknown)$( [ -n "$(git -C "$here" status --porcelain -- . 2>/dev/null)" ] && echo ' (dirty)')"
    echo "arguments $args"
    docker info --format 'docker_host os={{.OperatingSystem}} kernel={{.KernelVersion}} arch={{.Architecture}} cpus={{.NCPU}} memory_bytes={{.MemTotal}} docker={{.ServerVersion}}'
    echo "client_os $(uname -srm)"
    local i
    for i in "$@"; do
      echo "image $i $(docker image inspect -f '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$i" 2>/dev/null || echo 'not present')"
    done
  } > "$dir/environment.txt"
  echo "run record: $dir"
}
