# Dev VMs

Use a VM for Tracee recording, privileged containers, and red-team runs. The VM keeps those workloads off your host kernel.

## Start a VM

Use an x86 Linux host with QEMU, access to `/dev/kvm`, an SSH client, `curl`, `sha256sum`, and `rsync`. The first boot needs the network. The package and KVM setup commands below come from [vm.sh](vm.sh).

```bash
# Fedora
sudo dnf install @virtualization genisoimage
# Ubuntu
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils
# If your user cannot access KVM, log out and back in after this
sudo usermod -aG kvm "$USER"
```

Run these commands from the repo root on the host.

```bash
./dev/vm/vm.sh create
./dev/vm/vm.sh start
./dev/vm/vm.sh wait
./dev/vm/vm.sh sync
./dev/vm/vm.sh tracee check
```

`create` caches the Ubuntu 24.04 cloud image and prepares the disk and first-boot seed. Cloud-init installs Docker and Compose. `wait` prints the setup status, kernel version, and BTF availability. Check for `setup: done` and `BTF: yes`. With the network open, `tracee check` checks BTF, Docker access, and the recording policy, and pulls the Tracee image if needed.

## Work in the VM

`sync` copies the checkout to `~/panopticon` in the VM. It runs one way and can overwrite or delete files there. Keep your working copy on the host. Check the source tree for secrets before syncing.

VM files live under `~/.local/share/panopticon-vms/<name>/` by default. Check `console.log` there if boot fails. The shared VM SSH key is `~/.local/share/panopticon-vms/id_ed25519`. The VM storage and sync paths keep the old project name for now.

Use `./dev/vm/vm.sh ssh` to log in as `dev`. For VS Code Remote-SSH, `./dev/vm/vm.sh ssh-config` prints an entry for `~/.ssh/config`. Use the host checkout and `sync` for red-team work so you can keep Git credentials out of the VM.

To try the standalone sensor demo, run these from `~/panopticon` inside the VM. Use a second terminal for the logs command.

```bash
cd ~/panopticon
docker compose -f edr/compose.yaml up --build
```

```bash
cd ~/panopticon
docker compose -f edr/compose.yaml logs -f edr
```

The `edr` service runs in `--dry-run` and prints one JSON line per detection to stdout. The sensor skips registration and policy fetches in this mode. Its policy stays in `monitor`, so the demo cannot freeze processes.

See [Recording with Tracee](TRACEE.md) for recording and fetching traces. See [Scripted recordings](SCENARIOS.md) for batches.

## VM commands and options

Run `./dev/vm/vm.sh help` for the command list. `status` shows the VM state and disk use. `stop` powers the VM off. With the VM stopped, use `snapshot NAME` to save a state, `restore NAME` to roll back, or `clone NEW` to make a thin copy. `snapshots` lists saved states. `destroy` deletes the VM after you confirm its name.

Give each VM its own `VM_NAME` and `SSH_PORT`. The default extra forwards bind to host loopback. Set `FORWARDS=" "` (a single space) at startup to keep only SSH forwarding. An empty value selects the default forwards.

Run `./dev/vm/post-install.sh` with an option from the synced checkout inside the VM. Keep the network open during setup. Choose `--node` for Node.js, `--ollama` for local models, `--net-tools` for network tools, `--scenarios` for batch tools, or `--desktop` for a desktop. After `--desktop`, stop the VM on the host and start it with `GUI=1` to open a window.

## Safety

- **Keep real secrets out of the VM.** Use throwaway test credentials. Keep your personal API keys, SSH keys, and logged-in accounts on the host.
- **Run agents and red-team scripts as `agent`.** From `dev`, switch with `sudo -iu agent`. Check the account with `sudo -l -U agent` and `id agent`. It should have no sudo permission or Docker group membership. Run privileged setup and recording yourself as `dev`.
- **Treat `dev` as root.** It has passwordless sudo and belongs to the Docker group. An agent running as `dev` can read anything in the VM, stop the sensor or Tracee, and change recordings.
- **Snapshot before risky work.** Stop the VM before taking or restoring a snapshot. Keep the kernel fixed during a recording campaign. Cloud-init skips package upgrades on first boot.
- **Restrict guest networking after setup.** With normal networking, the guest can reach host loopback services through `10.0.2.2`, even as `agent`. Check host listeners with `ss -ltn`. Stop the VM and restart it with `NET_RESTRICT=1` when the run can use the in-VM fake AI endpoint or work offline. QEMU blocks guest outbound traffic even to the host. Forwarded ports such as SSH still work. Finish first-boot setup and pull the Tracee image before switching.

The VM uses its own SSH key and starts without shared host folders. A hypervisor flaw could still let a guest escape.

For a deliberate escalation test as `dev`, use a snapshotted VM. Check the trace for the `sudo` process start and the sensor log for any detections. If the sensor stops, its detection output and periodic health lines stop too. Record what you observed in the evasion matrix.
