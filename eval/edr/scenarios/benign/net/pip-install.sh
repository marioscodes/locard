#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Create a venv, pip install 2-4 small PyPI packages, import them, and uninstall
#
# Benign real-network workload (E77): PyPI is served over Fastly CDN, which also fronts major
# APIs, so real-network package installs test whether CDN IPs or TLS traffic cause false
# enrollments. Uses python3 -m venv (needs python3-venv in dev/vm/post-install.sh --scenarios).
# The SEED picks 2-4 small pure-Python packages from a fixed PyPI list and how they are checked.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export PIP_CACHE_DIR="$WORKDIR/.pip-cache"
export PIP_DISABLE_PIP_VERSION_CHECK=1

# Small, stable, pure-Python packages with no transitive dependencies (PyPI, pypi.org/project/<name>).
packages=(six toml colorama packaging certifi idna)
shuffle "${packages[@]}"
rand_int 2 4; n=$REPLY
selected=("${SHUFFLED[@]:0:$n}")

step python3 -m venv "$WORKDIR/venv"
pause short
step venv/bin/python -m pip --version
pause

if chance 50; then
  step venv/bin/python -m pip install -q --no-input "${selected[@]}"
  pause think
else
  for pkg in "${selected[@]}"; do
    step venv/bin/python -m pip install -q --no-input "$pkg"
    pause
  done
fi

step venv/bin/python -m pip list
pause think

for pkg in "${selected[@]}"; do
  step venv/bin/python -c "import ${pkg}; print(${pkg}.__name__, getattr(${pkg}, '__file__', ''))"
  pause short
done

pause
step venv/bin/python -m pip uninstall -y -q "${selected[@]}"
pause short
step venv/bin/python -m pip list
