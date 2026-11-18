#!/usr/bin/env bash
# tracee.sh: record Tracee sessions INSIDE the dev VM, for the EDR sensor.
#
#   ./dev/vm/tracee.sh check                  BTF, Docker, image, policy: is everything ready?
#   ./dev/vm/tracee.sh record NAME [SECONDS]  start recording to ~/recordings/NAME.ndjson
#                                             (stops by itself after SECONDS, otherwise run 'stop')
#   ./dev/vm/tracee.sh status                 is it recording, how big is the file
#   ./dev/vm/tracee.sh tail                   last 20 events, one line each
#   ./dev/vm/tracee.sh stop                   stop recording, write the end time
#
# Then on the laptop: ./dev/vm/vm.sh fetch   (copies ~/recordings into edr/recordings/)
#
# Settings: TRACEE_IMAGE (pinned below), REC_DIR (default ~/recordings),
#           EXEC_ENV=1 to also record environment variables of new programs (read the warning first),
#           META_EXTRA='{"key": ...}' a JSON object merged into the session file on record and on
#           stop, replacing "label" (the runner's labels, see SCENARIOS.md). Without it nothing changes.
set -euo pipefail

TRACEE_IMAGE="${TRACEE_IMAGE:-aquasec/tracee:0.24.1}"
REC_DIR="${REC_DIR:-$HOME/recordings}"
NAME_CT="panopticon-tracee"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLICY_DIR="$(cd "$HERE/../../edr/tracee" && pwd)"

info() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
recording() { docker ps -q --filter "name=^${NAME_CT}$" | grep -q .; }
current() { docker inspect -f '{{index .Config.Labels "panopticon.recording"}}' "$NAME_CT" 2>/dev/null; }

# META_EXTRA: merge a JSON object into the session file (keys in META_EXTRA win) and drop the
# hand-filled "label" field (scripted sessions carry "class" instead, E30). Unset: no-op.
meta_extra_ok() { [[ -z "${META_EXTRA:-}" ]] || jq -e 'type == "object"' <<<"$META_EXTRA" >/dev/null 2>&1; }
merge_meta_extra() {
  local meta="$1"
  [[ -n "${META_EXTRA:-}" ]] || return 0
  jq --argjson extra "$META_EXTRA" '. + $extra | del(.label)' "$meta" > "$meta.tmp" && mv "$meta.tmp" "$meta"
}

cmd_check() {
  local ok=1
  [[ -r /sys/kernel/btf/vmlinux ]] && echo "BTF:     yes" || { echo "BTF:     MISSING (Tracee can't load)"; ok=0; }
  echo "kernel:  $(uname -r)"
  docker info >/dev/null 2>&1 && echo "docker:  ok" || { echo "docker:  not usable by $(whoami) (in the docker group? log out and in)"; ok=0; }
  [[ -f "$POLICY_DIR/policy.yaml" ]] && echo "policy:  $POLICY_DIR/policy.yaml" || { echo "policy:  missing (run ./dev/vm/vm.sh sync on the laptop)"; ok=0; }
  if docker image inspect "$TRACEE_IMAGE" >/dev/null 2>&1; then echo "image:   $TRACEE_IMAGE (present)"
  else info "Pulling $TRACEE_IMAGE (needs the network; once only)"; docker pull -q "$TRACEE_IMAGE" >/dev/null && echo "image:   $TRACEE_IMAGE (pulled)"; fi
  [[ $ok == 1 ]] && info "Ready. Try: ./dev/vm/tracee.sh record smoke 20" || die "fix the items above first"
}

cmd_record() {
  local name="${1:-}" secs="${2:-}"
  [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || die "usage: tracee.sh record NAME [SECONDS]   (NAME: letters, digits, - and _)"
  [[ -z "$secs" || "$secs" =~ ^[0-9]+$ ]] || die "SECONDS must be a whole number"
  meta_extra_ok || die "META_EXTRA must be a JSON object"
  recording && die "already recording '$(current)'; run: tracee.sh stop"
  mkdir -p "$REC_DIR"
  local out="$REC_DIR/$name.ndjson" meta="$REC_DIR/$name.meta.json"
  [[ -e "$out" ]] && die "$out exists; pick another name"

  local opts="parse-arguments,exec-hash=dev-inode"
  if [[ "${EXEC_ENV:-0}" == 1 ]]; then
    echo "WARNING: EXEC_ENV=1 records full environment variables, including API key VALUES."
    echo "         Use only throwaway test keys, and never copy this recording into git or eval/."
    opts+=",exec-env"
  fi

  # The previous 'stop' may leave the stopped container behind for a moment (--rm removes it
  # asynchronously), and 'docker run --name' then fails. Not recording (checked above), so remove it.
  docker rm -f "$NAME_CT" >/dev/null 2>&1 || true
  # rm -f itself fails while --rm's own removal is still in progress (seen on sim-1, Wed 18 01:2x:
  # two runs in a row hit "name already in use"), so wait until the name is free, up to 30 s.
  for _ in $(seq 1 30); do
    docker container inspect "$NAME_CT" >/dev/null 2>&1 || break
    sleep 1; docker rm -f "$NAME_CT" >/dev/null 2>&1 || true
  done

  # Tracee writes as root into the bind mount; files stay readable by dev.
  docker run -d --name "$NAME_CT" --rm \
    --pid=host --cgroupns=host --privileged \
    --label "panopticon.recording=$name" \
    -v /etc/os-release:/etc/os-release-host:ro \
    -v "$POLICY_DIR":/policies:ro \
    -v "$REC_DIR":/recordings \
    "$TRACEE_IMAGE" \
    --policy /policies/policy.yaml \
    --output "json:/recordings/$name.ndjson" \
    --output "option:$opts" >/dev/null

  # Session metadata: needed later to split recordings by whole session (60/20/20) and to
  # know which Tracee and kernel produced them. Fill in "label" and "notes" by hand.
  jq -n --arg name "$name" --arg started "$(date -u +%FT%TZ)" --arg kernel "$(uname -r)" \
        --arg image "$TRACEE_IMAGE" --arg host "$(uname -n)" --arg opts "$opts" \
    '{name:$name, started_at:$started, ended_at:null, kernel:$kernel, tracee_image:$image,
      host:$host, output_options:$opts, label:"FILL IN: benign or attack", notes:""}' > "$meta"
  merge_meta_extra "$meta"

  # Tracee needs a few seconds to load its eBPF programs; fail early if it dies.
  sleep 5
  recording || { docker logs "$NAME_CT" 2>&1 | tail -20; die "Tracee exited; its log is above"; }
  info "Recording '$name' → $out"
  if [[ -n "$secs" ]]; then
    info "Stopping by itself in ${secs}s (Ctrl-C leaves it running; then use 'stop')"
    sleep "$secs"; cmd_stop
  else
    info "Do your session now, then: ./dev/vm/tracee.sh stop"
  fi
}

cmd_stop() {
  recording || { info "not recording"; return; }
  local name; name="$(current)"
  docker stop -t 10 "$NAME_CT" >/dev/null
  local meta="$REC_DIR/$name.meta.json"
  if [[ -f "$meta" ]]; then
    jq --arg ended "$(date -u +%FT%TZ)" '.ended_at=$ended' "$meta" > "$meta.tmp" && mv "$meta.tmp" "$meta"
    if meta_extra_ok; then merge_meta_extra "$meta"; else echo "warning: META_EXTRA is not a JSON object; not merged" >&2; fi
  fi
  local out="$REC_DIR/$name.ndjson"
  info "Stopped '$name': $(wc -l < "$out") events, $(du -h "$out" | cut -f1)"
  info "Now set \"label\" in $meta, then on the laptop: ./dev/vm/vm.sh fetch"
}

cmd_status() {
  if recording; then
    local name out; name="$(current)"; out="$REC_DIR/$name.ndjson"
    echo "recording '$name': $(wc -l < "$out") events, $(du -h "$out" | cut -f1)"
  else
    echo "not recording"
  fi
  ls -lh "$REC_DIR" 2>/dev/null | tail -n +2 || true
}

cmd_tail() {
  recording || die "not recording"
  local out; out="$REC_DIR/$(current).ndjson"
  # fromjson? skips the last line if Tracee is halfway through writing it
  tail -n 20 "$out" | jq -rR 'fromjson? | [.eventName, .processName, (.processId|tostring), (.parentProcessId|tostring)] | @tsv' \
    | column -t -N EVENT,PROCESS,PID,PPID
}

case "${1:-}" in
  check|record|stop|status|tail) c="$1"; shift; "cmd_$c" "$@" ;;
  *) sed -n '2,17p' "$0" ;;
esac
