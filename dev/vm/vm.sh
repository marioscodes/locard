#!/usr/bin/env bash
# vm.sh: the team's Ubuntu 24.04 dev VM, one command per step.
# QEMU/KVM on any Linux host (Fedora, Ubuntu, Arch...). Settings are environment variables:
#   VM_NAME=panopticon CPUS=4 MEM=8G DISK=40G SSH_PORT=2222 FORWARDS="3000 3100" BIND=127.0.0.1 GUI=0 NET_RESTRICT=0
# Run ./vm.sh help for the commands.
set -euo pipefail

VM_NAME="${VM_NAME:-panopticon}"
VM_HOME="${VM_HOME:-$HOME/.local/share/panopticon-vms}"
CPUS="${CPUS:-4}"
MEM="${MEM:-8G}"
DISK="${DISK:-40G}"
SSH_PORT="${SSH_PORT:-2222}"
FORWARDS="${FORWARDS:-3000 3100}"   # host ports forwarded to the same port in the VM (dashboard, demo chat)
BIND="${BIND:-127.0.0.1}"           # 0.0.0.0 only on the shared demo VM, so other laptops can reach it
GUI="${GUI:-0}"                     # 1 = open a window (desktop VMs)
NET_RESTRICT="${NET_RESTRICT:-0}"   # 1 = no outbound network at all, not even to this laptop (agent and red-team runs)

RELEASE=noble
IMG_NAME="${RELEASE}-server-cloudimg-amd64.img"
IMG_URL="https://cloud-images.ubuntu.com/${RELEASE}/current/${IMG_NAME}"
SUMS_URL="https://cloud-images.ubuntu.com/${RELEASE}/current/SHA256SUMS"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="$VM_HOME/$VM_NAME"
CACHE="$VM_HOME/.cache"
BASE="$CACHE/$IMG_NAME"
DISK_IMG="$DIR/disk.qcow2"
SEED="$DIR/seed.iso"
PIDFILE="$DIR/qemu.pid"
LOG="$DIR/console.log"
KEY="$VM_HOME/id_ed25519"           # a key only for these VMs, never your personal one
KNOWN="$DIR/known_hosts"
SETUP_DONE="$DIR/.setup-done"   # written by `wait` once first-boot setup has finished

die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' not found. $2"; }

exists() { [[ -f "$DISK_IMG" ]] || die "no VM '$VM_NAME' yet: run ./vm.sh create"; }

running() { [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

ssh_opts() {
  printf '%s\n' -i "$KEY" -p "$SSH_PORT" -o IdentitiesOnly=yes \
    -o UserKnownHostsFile="$KNOWN" -o StrictHostKeyChecking=accept-new \
    -o LogLevel=ERROR -o ConnectTimeout=5
}

# shellcheck disable=SC2029  # commands are meant to run inside the VM
vm_ssh() { local o; mapfile -t o < <(ssh_opts); ssh "${o[@]}" dev@127.0.0.1 "$@"; }

make_seed() {
  local src="$1"
  if command -v cloud-localds >/dev/null; then
    cloud-localds "$SEED" "$src/user-data" "$src/meta-data"
  elif command -v genisoimage >/dev/null; then
    genisoimage -quiet -output "$SEED" -volid cidata -joliet -rock "$src/user-data" "$src/meta-data"
  elif command -v mkisofs >/dev/null; then
    mkisofs -quiet -output "$SEED" -volid cidata -joliet -rock "$src/user-data" "$src/meta-data"
  elif command -v xorriso >/dev/null; then
    xorriso -as mkisofs -quiet -output "$SEED" -volid cidata -joliet -rock "$src/user-data" "$src/meta-data"
  else
    die "need one of cloud-localds, genisoimage, mkisofs or xorriso. Fedora: sudo dnf install genisoimage. Ubuntu: sudo apt install cloud-image-utils"
  fi
}

cmd_create() {
  [[ -e "$DISK_IMG" ]] && die "VM '$VM_NAME' already exists in $DIR (./vm.sh destroy to start over)"
  need qemu-img "Fedora: sudo dnf install @virtualization. Ubuntu: sudo apt install qemu-system-x86 qemu-utils"
  need curl "Install curl."; need sha256sum "Install coreutils."
  need ssh-keygen "Fedora: sudo dnf install openssh-clients. Ubuntu: sudo apt install openssh-client"
  mkdir -p "$DIR" "$CACHE"

  if [[ ! -f "$BASE" ]]; then
    info "Downloading the Ubuntu 24.04 cloud image (about 600 MB, cached for every VM)"
    curl -fL --progress-bar -o "$BASE.part" "$IMG_URL"
    curl -fsSL -o "$CACHE/SHA256SUMS" "$SUMS_URL"
    info "Checking the download"
    ( cd "$CACHE" && grep " \*\?${IMG_NAME}\$" SHA256SUMS | sed "s/${IMG_NAME}\$/${IMG_NAME}.part/" | sha256sum -c --quiet ) \
      || { rm -f "$BASE.part"; die "checksum mismatch: the download is corrupt, run create again"; }
    mv "$BASE.part" "$BASE"
  fi

  if [[ ! -f "$KEY" ]]; then
    info "Creating an SSH key for the VMs ($KEY)"
    ssh-keygen -q -t ed25519 -N "" -C "panopticon-vm" -f "$KEY"
  fi

  info "Creating a $DISK disk on top of the cached image"
  qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$DISK_IMG" "$DISK"

  local tmp; tmp="$(mktemp -d)"
  local pub; pub="$(cat "$KEY.pub")"
  sed -e "s|__HOSTNAME__|$VM_NAME|" -e "s|__SSH_KEY__|$pub|" "$SCRIPT_DIR/user-data.yaml" > "$tmp/user-data"
  printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$VM_NAME" "$(date +%s)" "$VM_NAME" > "$tmp/meta-data"
  make_seed "$tmp"
  rm -rf "$tmp"

  info "Created '$VM_NAME'. Next: ./vm.sh start && ./vm.sh wait"
}

cmd_start() {
  exists
  running && die "'$VM_NAME' is already running"
  need qemu-system-x86_64 "Fedora: sudo dnf install @virtualization. Ubuntu: sudo apt install qemu-system-x86"
  [[ -w /dev/kvm ]] || die "no access to /dev/kvm. Run: sudo usermod -aG kvm \$USER, then log out and back in. (Without KVM the VM is far too slow.)"

  local net="user,id=n0,hostfwd=tcp:${BIND}:${SSH_PORT}-:22" p
  for p in $FORWARDS; do net+=",hostfwd=tcp:${BIND}:${p}-:${p}"; done
  local netinfo="full outbound access, and the VM can reach services on this laptop's localhost via 10.0.2.2"
  if [[ "$NET_RESTRICT" == 1 ]]; then
    [[ -f "$SETUP_DONE" ]] || die "first-boot setup needs the internet: start once without NET_RESTRICT, run ./vm.sh wait, then restart with NET_RESTRICT=1"
    # restrict=on: no traffic out of the VM, to the internet or to this laptop. Forwarded ports (SSH) still work.
    net+=",restrict=on"
    netinfo="restricted: no outbound traffic, forwarded ports only"
  fi

  # shellcheck disable=SC2054  # commas are QEMU option syntax, not array separators
  local args=(
    -name "$VM_NAME" -machine q35,accel=kvm -cpu host -smp "$CPUS" -m "$MEM"
    -drive "file=$DISK_IMG,if=virtio,format=qcow2"
    -drive "file=$SEED,if=virtio,format=raw,readonly=on"
    -netdev "$net" -device virtio-net-pci,netdev=n0
    -device virtio-rng-pci
    -pidfile "$PIDFILE"
  )

  if [[ "$GUI" == 1 ]]; then
    info "Starting '$VM_NAME' with a window"
    nohup qemu-system-x86_64 "${args[@]}" -device virtio-vga -display gtk -serial "file:$LOG" >/dev/null 2>&1 &
    disown
  else
    info "Starting '$VM_NAME' in the background"
    qemu-system-x86_64 "${args[@]}" -display none -serial "file:$LOG" -daemonize
  fi
  info "SSH on ${BIND}:${SSH_PORT}, forwarded ports: ${FORWARDS:-none}"
  info "Network: $netinfo. Next: ./vm.sh wait"
}

cmd_wait() {
  running || die "'$VM_NAME' isn't running: ./vm.sh start"
  info "Waiting for SSH (first boot takes 1-3 minutes)"
  local i
  for i in $(seq 1 90); do
    vm_ssh true 2>/dev/null && break
    running || die "the VM stopped while booting; see $LOG"
    sleep 2
    [[ $i == 90 ]] && die "no SSH after 3 minutes; see $LOG"
  done
  info "Waiting for first-boot setup to finish (packages, Docker)"
  # cloud-init exits non-zero for "degraded" too; report the status instead of failing silently.
  vm_ssh 'cloud-init status --wait >/dev/null 2>&1; cloud-init status --long | sed -n "s/^status: /setup: /p"' || true
  # shellcheck disable=SC2016  # expands inside the VM
  vm_ssh 'printf "kernel: %s\n" "$(uname -r)"; if [ -r /sys/kernel/btf/vmlinux ]; then echo "BTF: yes"; else echo "BTF: MISSING (Tracee will not work)"; fi'
  vm_ssh 'cloud-init status 2>/dev/null | grep -q "status: done"' && touch "$SETUP_DONE"
  info "Ready. Log in with ./vm.sh ssh"
}

cmd_ssh() { [[ -f "$KEY" ]] || die "no VM key yet: run ./vm.sh create"; vm_ssh "$@"; }

cmd_sync() {
  local src="${1:-$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null || echo "$PWD")}"
  local dest="${2:-panopticon}"
  need rsync "Install rsync on this machine."
  running || die "'$VM_NAME' isn't running"
  local o; mapfile -t o < <(ssh_opts)
  info "Copying $src → $VM_NAME:~/$dest (one way; changes made inside the VM are overwritten)"
  rsync -az --delete --exclude .venv --exclude node_modules --exclude __pycache__ --exclude '*.ndjson' \
    -e "ssh $(printf '%q ' "${o[@]}")" "$src/" "dev@127.0.0.1:$dest/"
}

cmd_tracee() {
  running || die "'$VM_NAME' isn't running"
  vm_ssh 'test -x ~/panopticon/dev/vm/tracee.sh' || die "tracee.sh isn't in the VM: run ./dev/vm/vm.sh sync first"
  # shellcheck disable=SC2029  # arguments are quoted here on purpose, expanded in the VM
  vm_ssh "cd ~/panopticon && ./dev/vm/tracee.sh $(printf '%q ' "$@")"
}

cmd_fetch() {
  local src="${1:-recordings}"
  local dest="${2:-$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null || echo "$PWD")/edr/recordings}"
  need rsync "Install rsync on this machine."
  running || die "'$VM_NAME' isn't running"
  vm_ssh "test -d ~/$(printf '%q' "$src")" || die "no ~/$src in the VM yet: nothing has been recorded (./dev/vm/tracee.sh record NAME inside the VM, as dev, not with sudo)"
  local o; mapfile -t o < <(ssh_opts)
  mkdir -p "$dest"
  info "Copying $VM_NAME:~/$src → $dest (never deletes anything here)"
  rsync -az -e "ssh $(printf '%q ' "${o[@]}")" "dev@127.0.0.1:$src/" "$dest/"
}

cmd_stop() {
  running || { info "'$VM_NAME' isn't running"; rm -f "$PIDFILE"; return; }
  info "Shutting down '$VM_NAME'"
  vm_ssh 'sudo systemctl poweroff' 2>/dev/null || true
  local pid i; pid="$(cat "$PIDFILE")"
  for i in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 2; done
  if kill -0 "$pid" 2>/dev/null; then info "No clean shutdown after 60 s, stopping QEMU"; kill "$pid"; fi
  rm -f "$PIDFILE"
}

cmd_snapshot() {
  exists
  [[ -n "${1:-}" ]] || die "usage: ./vm.sh snapshot NAME"
  running && die "stop the VM first (./vm.sh stop): snapshots of a running disk can be corrupt"
  qemu-img snapshot -c "$1" "$DISK_IMG" && info "Snapshot '$1' saved"
}

cmd_restore() {
  exists
  [[ -n "${1:-}" ]] || die "usage: ./vm.sh restore NAME"
  running && die "stop the VM first (./vm.sh stop)"
  qemu-img snapshot -a "$1" "$DISK_IMG" && info "Rolled back to '$1'"
}

cmd_snapshots() { exists; qemu-img snapshot -l "$DISK_IMG"; }

cmd_status() {
  [[ -f "$DISK_IMG" ]] || { echo "$VM_NAME: not created"; return; }
  if running; then echo "$VM_NAME: running (pid $(cat "$PIDFILE")), ssh ${BIND}:${SSH_PORT}"; else echo "$VM_NAME: stopped"; fi
  echo "disk: $(du -h "$DISK_IMG" | cut -f1) used of $DISK"
}

cmd_ssh_config() {
  cat <<EOF
# Paste into ~/.ssh/config, then: ssh $VM_NAME   (or VS Code "Remote-SSH: Connect to Host")
Host $VM_NAME
  HostName 127.0.0.1
  Port $SSH_PORT
  User dev
  IdentityFile $KEY
  IdentitiesOnly yes
  UserKnownHostsFile $KNOWN
EOF
}

cmd_destroy() {
  [[ -d "$DIR" ]] || die "no VM '$VM_NAME'"
  read -r -p "Delete VM '$VM_NAME' and all its snapshots? Type the name to confirm: " ans
  [[ "$ans" == "$VM_NAME" ]] || die "not confirmed"
  running && cmd_stop
  rm -rf "$DIR" && info "Deleted '$VM_NAME' (the cached image and the VM key are kept)"
}

cmd_clone() {
  local new_name="" snap="" rebase=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --from)
        [[ -n "${2:-}" ]] || die "usage: VM_NAME=<source> ./vm.sh clone NEW [--from SNAPSHOT] [--rebase-base]"
        snap="$2"; shift 2 ;;
      --from=*)
        snap="${1#--from=}"
        [[ -n "$snap" ]] || die "usage: VM_NAME=<source> ./vm.sh clone NEW [--from SNAPSHOT] [--rebase-base]"
        shift ;;
      --rebase-base)
        rebase=1; shift ;;
      -*)
        die "unknown option '$1' (usage: VM_NAME=<source> ./vm.sh clone NEW [--from SNAPSHOT] [--rebase-base])" ;;
      *)
        [[ -z "$new_name" ]] || die "usage: VM_NAME=<source> ./vm.sh clone NEW [--from SNAPSHOT] [--rebase-base]"
        new_name="$1"; shift ;;
    esac
  done
  [[ -n "$new_name" ]] || die "usage: VM_NAME=<source> ./vm.sh clone NEW [--from SNAPSHOT] [--rebase-base]"
  [[ "$VM_NAME" =~ ^[a-z0-9-]+$ ]] || die "invalid source VM name '$VM_NAME' (must match [a-z0-9-]+)"
  [[ "$new_name" =~ ^[a-z0-9-]+$ ]] || die "invalid clone name '$new_name' (must match [a-z0-9-]+)"
  [[ "$new_name" != "$VM_NAME" ]] || die "clone name '$new_name' must differ from source '$VM_NAME'"

  exists
  running && die "stop '$VM_NAME' first (./vm.sh stop): cannot clone a running VM"
  [[ -f "$SEED" ]] || die "source '$VM_NAME' is missing $SEED"
  need qemu-img "Fedora: sudo dnf install @virtualization. Ubuntu: sudo apt install qemu-system-x86 qemu-utils"

  local new_dir="$VM_HOME/$new_name"
  [[ -e "$new_dir" ]] && die "VM '$new_name' already exists in $new_dir"

  local clone_base="$DIR/clone-base.qcow2"
  if [[ "$rebase" == 1 || ! -f "$clone_base" ]]; then
    local convert_args=(-O qcow2)
    if [[ -n "$snap" ]]; then
      info "Building frozen clone base from '$VM_NAME' snapshot '$snap' (this takes a moment)"
      convert_args+=(-l "snapshot.name=$snap")
    else
      info "Building frozen clone base from '$VM_NAME' (this takes a moment)"
    fi
    rm -f "$clone_base.part"
    if ! qemu-img convert "${convert_args[@]}" "$DISK_IMG" "$clone_base.part"; then
      rm -f "$clone_base.part"
      die "failed to convert '$DISK_IMG' into $clone_base"
    fi
    rm -f "$clone_base"
    mv "$clone_base.part" "$clone_base"
    chmod a-w "$clone_base"
  else
    info "Reusing frozen clone base $clone_base (use --rebase-base to rebuild)"
  fi

  mkdir -p "$new_dir"
  if ! qemu-img create -q -f qcow2 -b "$clone_base" -F qcow2 "$new_dir/disk.qcow2"; then
    rm -rf "$new_dir"
    die "failed to create overlay disk for '$new_name'"
  fi
  cp "$SEED" "$new_dir/seed.iso"
  if [[ -f "$SETUP_DONE" ]]; then
    cp "$SETUP_DONE" "$new_dir/.setup-done"
  fi

  info "Cloned '$VM_NAME' -> '$new_name'"
  info "Start it with: VM_NAME=$new_name SSH_PORT=<port> FORWARDS=\"\" MEM=3G CPUS=2 ./vm.sh start"
}

cmd_destroy_clone() {
  [[ "$VM_NAME" =~ ^[a-z0-9-]+$ ]] || die "invalid VM name '$VM_NAME' (must match [a-z0-9-]+)"
  [[ -d "$DIR" ]] || die "no VM '$VM_NAME'"
  [[ -f "$DISK_IMG" ]] || die "no disk in '$DIR' (refusing to delete)"
  need qemu-img "Fedora: sudo dnf install @virtualization. Ubuntu: sudo apt install qemu-system-x86 qemu-utils"
  local backing
  backing="$(qemu-img info "$DISK_IMG" | sed -n 's/^backing file: //p' | head -n1)"
  [[ -n "$backing" && "$backing" == */clone-base.qcow2 ]] \
    || die "'$VM_NAME' is not a clone (backing file: ${backing:-none}); use ./vm.sh destroy for a real VM"
  [[ ! -e "$DIR/clone-base.qcow2" ]] \
    || die "'$VM_NAME' has a clone-base.qcow2; refusing to delete"
  running && cmd_stop
  rm -rf "$DIR" && info "Deleted clone '$VM_NAME' (source base and VM key are kept)"
}

cmd_help() {
  cat <<EOF
Usage: ./vm.sh COMMAND        (settings via environment variables, see the top of this file)

  create              download Ubuntu 24.04 once, make a disk, prepare first-boot setup
  start               boot the VM (GUI=1 for a window, NET_RESTRICT=1 to cut all outbound traffic)
  wait                wait until first-boot setup is done, then check kernel and BTF
  ssh [CMD]           log in, or run one command
  sync [SRC] [DEST]   copy a folder into the VM (default: this git repo → ~/panopticon)
  fetch [SRC] [DEST]  copy a folder out of the VM (default: ~/recordings → edr/recordings/)
  tracee ARGS         run dev/vm/tracee.sh inside the VM, e.g. tracee record smoke 20 (see TRACEE.md)
  stop                shut down cleanly
  snapshot NAME       save the stopped VM's state
  restore NAME        roll the stopped VM back
  snapshots           list snapshots
  status              running or not, disk use
  ssh-config          print a ~/.ssh/config entry (for VS Code Remote-SSH)
  clone NEW [OPTS]    make a thin copy of VM_NAME (--from SNAPSHOT, --rebase-base)
  destroy-clone       delete a clone (refuses real VMs)
  destroy             delete the VM

Several VMs: give each its own name and SSH port, e.g. VM_NAME=redteam SSH_PORT=2223 ./vm.sh create
EOF
}

case "${1:-help}" in
  create|start|wait|ssh|sync|fetch|tracee|stop|snapshot|restore|snapshots|status|clone|destroy|help)
    c="$1"; shift || true; "cmd_$c" "$@" ;;
  ssh-config) cmd_ssh_config ;;
  destroy-clone) cmd_destroy_clone ;;
  -h|--help) cmd_help ;;
  *) die "unknown command '$1' (./vm.sh help)" ;;
esac
