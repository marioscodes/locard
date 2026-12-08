#!/usr/bin/env bash
# post-install.sh: optional extras, run INSIDE the VM after ./vm.sh wait.
#   ./dev/vm/post-install.sh --node           Node.js + npm (Claude Code, Codex CLI)
#   ./dev/vm/post-install.sh --ollama         Ollama for local models (give the VM 16G of memory)
#   ./dev/vm/post-install.sh --net-tools      tcpdump, tshark, nftables, dnsutils
#   ./dev/vm/post-install.sh --desktop        minimal Ubuntu desktop (then start with GUI=1)
#   ./dev/vm/post-install.sh --scenarios      tools the scripted scenarios use (git, make, gcc, pytest, node)
# Flags combine: ./dev/vm/post-install.sh --node --desktop
set -euo pipefail
[[ $# -gt 0 ]] || { sed -n '2,8p' "$0"; exit 0; }
export DEBIAN_FRONTEND=noninteractive
APT=(sudo -E apt-get install -y --no-install-recommends)
sudo apt-get update -q

for flag in "$@"; do
  case "$flag" in
    --node)
      "${APT[@]}" nodejs npm
      echo "Node $(node --version). Install agents as the 'agent' user, e.g.: sudo -iu agent npm install --prefix ~/.local -g <package>"
      ;;
    --ollama)
      # Ollama's official installer.
      curl -fsSL https://ollama.com/install.sh | sh
      ;;
    --net-tools)
      echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections
      "${APT[@]}" tcpdump tshark nftables dnsutils
      ;;
    --desktop)
      # The desktop depends on its "recommended" packages, so install it without --no-install-recommends.
      sudo -E apt-get install -y ubuntu-desktop-minimal
      echo
      echo "Desktop installed. The desktop login needs a password for 'dev'; set one now:"
      sudo passwd dev
      echo "Then on the host: ./vm.sh stop && GUI=1 MEM=10G ./vm.sh start"
      ;;
    --scenarios)
      # What eval/edr/scenarios/ needs (T11b; dev/vm/SCENARIOS.md "Writing a scenario").
      # libc6-dev: C headers (stdio.h); only a "Recommends" of gcc, so --no-install-recommends
      # would leave it out. npm: Ubuntu packages it apart from nodejs; npm-test.sh needs it.
      # unzip, file: helper programs of benign/download-manager (T56b; maintainer, Wed 18 ~00:15).
      "${APT[@]}" git make gcc libc6-dev python3-pytest python3-venv nodejs npm curl unzip file
      echo "Scenario tools: $(git --version), $(make --version | head -n 1), gcc $(gcc -dumpversion)," \
           "pytest $(python3 -m pytest --version 2>&1 | tail -n 1), node $(node --version), npm $(npm --version)"
      ;;
    *) echo "unknown option: $flag" >&2; exit 1 ;;
  esac
done
