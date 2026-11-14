# Dev VMs

Ubuntu 24.04 VMs for the parts of Sentinel that need root or can damage a machine: the EDR sensor (eBPF, privileged containers), firewall and proxy work, and red-team runs. Setup is three commands and takes about 5 minutes, most of it the first download.

## Who needs one

|Person|VM?|Notes|
|---|---|---|
|EDR|Yes|Needs kernel BTF; `wait` checks it|
|Network / firewall|Yes|`post-install.sh --net-tools`|
|Red team|Yes|`--node` for terminal agents, `--ollama` for local models, `--desktop` for GUI tools. Run scenarios with `NET_RESTRICT=1` (see below)|
|Go backend|Only for integration tests|The backend runs in normal Docker|
|Dashboard / extension|No||

## Quick start (Linux host)

```bash
# once per laptop: QEMU, an ISO tool, and access to KVM
sudo dnf install @virtualization genisoimage          # Fedora
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils   # Ubuntu
sudo usermod -aG kvm $USER                            # then log out and back in

# the VM
./dev/vm/vm.sh create      # downloads Ubuntu 24.04 once (~600 MB), makes a 40 GB disk
./dev/vm/vm.sh start
./dev/vm/vm.sh wait        # first boot installs Docker etc., then checks kernel + BTF
./dev/vm/vm.sh ssh
```

No installer screens: first-boot setup comes from `user-data.yaml`. Then, inside the VM, put the code there (below) and check the environment:

```bash
cd ~/panopticon && docker compose run --rm dev ./check_env.sh
```

Windows or macOS laptop? Use VirtualBox, Hyper-V or UTM with the Ubuntu 24.04 ISO and the same specs. eBPF work needs a real Linux kernel, so not WSL.

**EDR work:** recording with Tracee is described in [TRACEE.md](TRACEE.md).

## Getting code into the VM

Pick one:

- **Edit on your laptop, copy in:** `./dev/vm/vm.sh sync` copies this repo to `~/panopticon` in the VM. One way: changes made inside the VM are overwritten. No GitHub credentials in the VM, so this is the right choice for the red-team VM.
- **Work inside the VM:** `./dev/vm/vm.sh ssh-config >> ~/.ssh/config`, then connect with VS Code Remote-SSH and clone there. Use a GitHub fine-grained token limited to this one repository and expiring after the hackathon, never your main account's credentials.

## Every command

|Command|Does|
|---|---|
|`create`|Download Ubuntu once, make the disk and first-boot setup|
|`start` / `stop`|Boot in the background / shut down cleanly|
|`wait`|Wait for first-boot setup, then print kernel and BTF status|
|`ssh [cmd]`|Log in, or run one command|
|`sync [src] [dest]`|Copy a folder in (default: this repo → `~/panopticon`)|
|`snapshot NAME` / `restore NAME` / `snapshots`|Save, roll back and list states (VM must be stopped)|
|`status` / `destroy`|Show state / delete the VM|
|`ssh-config`|Print a `~/.ssh/config` entry|

Settings are environment variables: `CPUS=4 MEM=8G DISK=40G SSH_PORT=2222 FORWARDS="3000 3100" BIND=127.0.0.1 GUI=0 NET_RESTRICT=0`.

- **Two VMs on one laptop:** give each a name and port, e.g. `VM_NAME=redteam SSH_PORT=2223 FORWARDS="" ./dev/vm/vm.sh create`.
- **Desktop VM:** `./dev/vm/post-install.sh --desktop` inside the VM, then `./dev/vm/vm.sh stop && GUI=1 MEM=10G ./dev/vm/vm.sh start`.
- **No network for agents:** `./dev/vm/vm.sh stop && NET_RESTRICT=1 ./dev/vm/vm.sh start`. Details in the next section.
- **Shared demo VM:** start it with `BIND=0.0.0.0` so other laptops can reach the dashboard on port 3000. Every other VM keeps the default, so its ports stay on your laptop only.
- **Laptop with 8 GB RAM:** use `MEM=4G` and skip local models.

## What an AI agent in the VM can do

**As `dev`, it owns the VM.** `dev` has passwordless sudo, and the `docker` group is a second route to root (`docker run -v /:/host …`). Either one gives any process running as `dev` full control, without asking.

What that means while testing:

1. **It can quietly break your results.** It can stop the EDR container, unload Tracee's eBPF programs or edit your recordings. A test that passes because the detector was blinded is worse than one that fails.
2. **It can read anything in the VM,** including a GitHub token if you put one there.
3. **It can reach services on your laptop, as any user, root or not.** QEMU's default networking lets the VM connect to `10.0.2.2`, which lands on your laptop's localhost: a dev database, a local model server, anything bound to `127.0.0.1`. Check what's listening with `ss -ltn`.

What it almost certainly can't do is break out of the VM. There are no shared folders, it has its own SSH key, and forwarded ports bind only to your laptop's localhost. Escaping QEMU/KVM takes a hypervisor exploit.

How to stay safe:

- **Run every AI agent as `agent`**, including your own coding assistant if you use one inside the VM: `sudo -iu agent`. Check it once, as `dev`: `sudo -l -U agent` should say agent is not allowed to run sudo, and `id agent` should list no `sudo` or `docker` group. (As `agent`, `sudo` still asks for a password: it always asks before checking permissions, and `agent` has none, so nothing typed can pass.) As `agent` it can still run pytest on recorded traces, which is most detector work. Anything that needs root (Tracee, the privileged containers) you run yourself as `dev`.
- **Cut the network for agent and red-team runs** once setup is done: `./dev/vm/vm.sh stop && NET_RESTRICT=1 ./dev/vm/vm.sh start`. Nothing leaves the VM, not to the internet and not to your laptop; SSH and the forwarded ports still work. Scenarios that talk to `mock-ai` inside the VM keep working. Ones that call real AI APIs, or `post-install.sh` extras, need a normal start. The script refuses a restricted start before first-boot setup has finished, because that setup needs the internet.

**Turn it into a test, not just a risk.** Real developers often have sudo and Docker, so an agent escalating that way is a realistic evasion. Run some red-team scenarios deliberately as `dev`: the agent calls `sudo`, or stops the EDR container. The EDR should flag the escalation, and the server should alert on the missing heartbeat. Each one becomes a row in the evasion matrix.

## Rules

1. **Snapshot before anything risky:** `stop`, `snapshot before-redteam`, `start`. Rolling back takes seconds.
2. **No real secrets in a VM:** no personal API keys, SSH keys or logged-in accounts. Use throwaway test keys. The VMs use their own SSH key (`~/.local/share/panopticon-vms/id_ed25519`), not yours.
3. **Run AI agents and red-team scripts as the `agent` user** (`sudo -iu agent`), unless a scenario is deliberately testing escalation. As `dev`, an agent has root (see above).
4. **Start agent and red-team VMs with `NET_RESTRICT=1`** whenever the scenario doesn't need real AI APIs.
5. **Don't upgrade the kernel mid-week.** The VM is set up not to, so the eBPF environment stays the same until Friday.

## Where things live

Each VM is a folder in `~/.local/share/panopticon-vms/<name>/`: the disk (only the changes on top of the shared Ubuntu image), the first-boot seed, a console log (`console.log`, the first place to look if boot fails) and its SSH host key list.