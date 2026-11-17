#!/usr/bin/env bash
# desktop-session.sh: record a normal developer session on YOUR Linux laptop, for the EDR sensor's
# false-alarm test (T53). Wraps dev/vm/tracee.sh (same Tracee, same labels); it does not copy it.
#
#   desktop-session.sh check
#   desktop-session.sh start --who NAME --apps "vscode,firefox,docker" [--minutes 60] [--agent NAME]
#                            [--notes "..."] [--yes] [--dry-run]
#   desktop-session.sh stop  [--dry-run]     stops Tracee, then packs the recording
#   desktop-session.sh pack  [NAME] [--dry-run]
#
# Why a wrapper: teammates should not have to know tracee.sh's labels (META_EXTRA) or file names.
# --dry-run prints what would run and touches nothing. REC_DIR (default ~/recordings) is where files go.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRACEE_SH="$HERE/../vm/tracee.sh"
REC_DIR="${REC_DIR:-$HOME/recordings}"
export REC_DIR

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# tracee.sh needs jq to write the session file; without it the error it gives is misleading.
need_jq() { command -v jq >/dev/null 2>&1 || die "jq is missing: install it (dnf install jq / apt install jq)"; }

usage() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }

cmd_check() {
  [[ "$(uname -s)" == Linux ]] || die "Linux only (macOS and Windows are not supported)"
  local distro
  distro="$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")" || distro=unknown
  echo "distro:  $distro"
  echo "kernel:  $(uname -r)"
  if command -v docker >/dev/null 2>&1; then echo "docker:  $(docker --version 2>&1)"
  else echo "docker:  NOT INSTALLED. Tracee cannot run without Docker."; exit 1; fi
  need_jq
  echo "jq:      ok"
  [[ -r /sys/kernel/btf/vmlinux ]] || echo "BTF:     MISSING. Tracee cannot run on this kernel."
  "$TRACEE_SH" check
}

# Minimal JSON string escape for the no-jq dry run: backslash, quote, and control characters
# (tab/newline/CR become a space). Real runs need jq anyway and use it instead.
json_escape() {
  local t="$1"
  t="${t//\\/\\\\}"; t="${t//\"/\\\"}"
  t="${t//$'\t'/ }"; t="${t//$'\n'/ }"; t="${t//$'\r'/ }"
  printf '%s' "$t"
}

cmd_start() {
  local who="" apps="" minutes=60 yes=0 dry=0 agent="" notes=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --who) who="${2:-}"; shift 2 ;;
      --apps) apps="${2:-}"; shift 2 ;;
      --minutes) minutes="${2:-}"; shift 2 ;;
      --agent) agent="${2:-}"; shift 2 ;;
      --notes) notes="${2:-}"; shift 2 ;;
      --yes) yes=1; shift ;;
      --dry-run) dry=1; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  [[ "$who" =~ ^[a-z0-9-]{1,20}$ ]] || die "--who must be 1-20 characters of a-z, 0-9 and -"
  [[ -n "$apps" ]] || die "--apps is required, e.g. --apps \"vscode,firefox,docker\""
  [[ "$apps" =~ ^[A-Za-z0-9._+-]+(,[A-Za-z0-9._+-]+)*$ ]] || die "--apps: comma-separated names, letters, digits . _ + - only"
  [[ -z "$agent" || "$agent" =~ ^[a-z0-9-]{1,20}$ ]] || die "--agent must be 1-20 characters of a-z, 0-9 and -"
  [[ "$minutes" =~ ^[0-9]+$ && "$minutes" -ge 1 && "$minutes" -le 240 ]] || die "--minutes must be 1-240"

  if [[ $yes != 1 ]]; then
    cat <<'TXT'
This records, for the WHOLE machine, until it stops:
  - every program that starts, with its arguments (so a password typed on a command line is seen)
  - every file that is opened (names, not contents)
  - every network connection
It runs Tracee in a privileged Docker container (it needs kernel access to see programs).
The recording stays on this laptop until YOU send it to Marios.
TXT
    if [[ -z "$agent" ]]; then echo "Do not run an active AI agent meanwhile (completion and chat panels are fine)."
    else echo "This is the AGENT session: use your agent ($agent) for real work. Never put prompts or code in --notes."; fi
    local answer=""
    read -r -p "Type yes to start recording: " answer || true
    [[ "$answer" == yes ]] || die "not confirmed; nothing recorded"
  fi

  local name klass="benign" ai="none" scenario="hand/desktop" mid="$who"
  if [[ -n "$agent" ]]; then klass=agent; ai="$agent"; scenario="hand/desktop-agent"; mid="${who}-agent"; fi
  name="desktop-${mid}-$(date -u +%Y-%m-%d-%H%M)"
  # JSON built by jq when present (notes are free text); otherwise by hand. Only the dry run may lack jq.
  local meta
  if command -v jq >/dev/null 2>&1; then
    meta="$(jq -cn --arg class "$klass" --arg ai "$ai" --arg scenario "$scenario" --arg apps "$apps" \
      --arg who "$who" --arg notes "$notes" \
      '{class:$class, family:"desktop", driver:"human", scenario:$scenario, ai_agent:$ai, net:"open",
        apps:($apps|split(",")), recorded_by:$who} + (if $notes != "" then {notes:$notes} else {} end)')"
  else
    local json_apps="[\"${apps//,/\",\"}\"]" extra=""
    [[ -z "$notes" ]] || extra=",\"notes\":\"$(json_escape "$notes")\""
    meta="{\"class\":\"$klass\",\"family\":\"desktop\",\"driver\":\"human\",\"scenario\":\"$scenario\",\"ai_agent\":\"$ai\",\"net\":\"open\",\"apps\":${json_apps},\"recorded_by\":\"${who}\"${extra}}"
  fi
  local secs=$((minutes * 60))

  if [[ $dry == 1 ]]; then
    echo "dry run: nothing started"
    echo "META_EXTRA=$meta"
    echo "$TRACEE_SH record $name $secs"
    return 0
  fi
  need_jq
  # tracee.sh record stays in the foreground for the whole session, so say this BEFORE calling it.
  echo "Recording $name for $minutes minutes. Work normally, in other windows."
  echo "This terminal stays busy until the time is up; the archive is packed and printed at the end."
  echo "To finish early: run '$0 stop' in another terminal. Ctrl-C here leaves Tracee running."
  META_EXTRA="$meta" "$TRACEE_SH" record "$name" "$secs"
  cmd_pack "$name"
}

cmd_pack() {
  local name="" dry=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run) dry=1; shift ;;
      -*) die "unknown option: $1" ;;
      *) name="$1"; shift ;;
    esac
  done
  if [[ -z "$name" ]]; then
    local newest
    newest="$(ls -1t "$REC_DIR"/desktop-*.ndjson 2>/dev/null | head -n1 || true)"
    [[ -n "$newest" ]] || die "no desktop-*.ndjson in $REC_DIR"
    name="$(basename "$newest" .ndjson)"
  fi
  [[ "$name" =~ ^desktop-[a-z0-9-]+$ ]] || die "bad recording name: $name"
  [[ -f "$REC_DIR/$name.ndjson" && -f "$REC_DIR/$name.meta.json" ]] || die "missing $name.ndjson or $name.meta.json in $REC_DIR"

  local ext=gz tool=(gzip -c)
  if command -v zstd >/dev/null 2>&1; then ext=zst; tool=(zstd -q -c); fi
  local archive="$REC_DIR/$name.tar.$ext"
  echo "archive: $archive"
  echo "members: $name.ndjson $name.meta.json"
  if [[ $dry == 1 ]]; then
    echo "dry run: nothing packed"
  else
    tar -C "$REC_DIR" -cf - "$name.ndjson" "$name.meta.json" | "${tool[@]}" > "$archive"
    echo "size:    $(du -h "$archive" | cut -f1)"
    echo "sha256:  $(sha256sum "$archive" | cut -d' ' -f1)"
  fi
  echo "send this file to Marios directly (not git, not a shared drive)"
}

cmd_stop() {
  local dry=0
  [[ "${1:-}" == --dry-run ]] && dry=1
  if [[ $dry == 1 ]]; then echo "dry run: $TRACEE_SH stop"; else "$TRACEE_SH" stop; fi
  cmd_pack "$@"
}

[[ $# -ge 1 ]] || usage 1
sub="$1"; shift
case "$sub" in
  check) cmd_check ;;
  start) cmd_start "$@" ;;
  stop) cmd_stop "$@" ;;
  pack) cmd_pack "$@" ;;
  -h|--help|help) usage 0 ;;
  *) usage 1 ;;
esac
