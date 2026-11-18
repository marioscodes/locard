#!/usr/bin/env bash
# vscode-setup.sh: install real VS Code + Python extensions + a real Python project INSIDE the VM
# for the T65 negatives (eval/edr/scenarios/benign/vscode-real/). Run once by the advisor:
#   cd ~/panopticon && sudo ./dev/vm/vscode-setup.sh
# Needs the network (start the VM WITHOUT NET_RESTRICT). NOT recorded: run it before any recording.
# Safe to run again: a step that is already done is skipped. Do not run it on the laptop.
#
# What it touches (all inside the VM):
#   packages   xvfb, xauth, git, python3-pytest, curl, ca-certificates, and `code` (Microsoft .deb)
#   dirs       /opt/vscode-ext      extensions (ms-python.python, ms-python.vscode-pylance), owned by dev
#              /opt/vscode-fixture  the Python project the scenario copies (project/), read-only for dev
#   file       ~dev/.config/Code/User/settings.json   the settings below
# What it never installs: any AI extension (no Copilot, no Copilot Chat). AI features are also
# switched off in the settings, so VS Code opens no AI connection of its own.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0 $*" >&2; exit 1; }

# ---- Pins. Every value says where it comes from and how sure we are (AGENTS.md). -----------------
# VS Code stable, 1.105.1. Source: my memory of the October 2025 release train
# (code.visualstudio.com/updates/v1_105). UNVERIFIED that 1.105.1 exists exactly like this; it is
# well over 2 weeks old. If the download fails with 404, pick another version from
# https://code.visualstudio.com/updates and change it here (the URL form below is documented at
# https://code.visualstudio.com/docs/supporting/faq#_previous-release-versions, fairly sure).
VSCODE_VERSION=1.105.1
VSCODE_URL="https://update.code.visualstudio.com/${VSCODE_VERSION}/linux-deb-x64/stable"
# ms-python.python 2025.16.0: from memory of the Marketplace version history. UNVERIFIED. Its
# engine range must include VSCODE_VERSION (it needs ^1.95 or newer, unverified).
PYTHON_EXT_VERSION=2025.16.0
# ms-python.vscode-pylance 2025.8.2: from memory of the Marketplace. UNVERIFIED.
PYLANCE_EXT_VERSION=2025.8.2
# Fixture: toolz 1.0.0 from PyPI (pure Python, no dependencies, its sdist ships toolz/tests/ and is
# collected by pytest; Apache-style BSD licence). Released Oct 2024. UNVERIFIED that the sdist
# contains the tests; the script stops below if it finds none.
FIXTURE_NAME=toolz
FIXTURE_VERSION=1.0.0
# sha256 of the sdist: unknown. UNVERIFIED. Fill in from the first run's printed value to pin it.
FIXTURE_SHA256=""

EXT_DIR=/opt/vscode-ext
FIXTURE_DIR=/opt/vscode-fixture
DEV_USER=dev
DEV_HOME="$(getent passwd "$DEV_USER" | cut -d: -f6)"
[[ -n "$DEV_HOME" ]] || { echo "vscode-setup: user $DEV_USER not found" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq xvfb xauth git python3-pytest curl ca-certificates

# ---- VS Code .deb --------------------------------------------------------------------------------
installed="$(dpkg-query -W -f='${Version}' code 2>/dev/null || true)"
if [[ "$installed" != ${VSCODE_VERSION}* ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/code.deb" "$VSCODE_URL"
  # apt resolves the libraries VS Code needs (GTK, NSS, gbm, libasound ...) from the .deb's list.
  apt-get install -y -qq "$tmp/code.deb"
  rm -rf "$tmp"; trap - EXIT
fi
echo "VS Code version: $(code --version --no-sandbox --user-data-dir /tmp/vscode-setup-ud 2>/dev/null | head -n1)"
rm -rf /tmp/vscode-setup-ud

# ---- Extensions (pinned; no AI extension) --------------------------------------------------------
mkdir -p "$EXT_DIR"
for ext in "ms-python.python@${PYTHON_EXT_VERSION}" "ms-python.vscode-pylance@${PYLANCE_EXT_VERSION}"; do
  id="${ext%@*}"
  if ! compgen -G "$EXT_DIR/${id,,}-${ext#*@}*" >/dev/null; then
    code --no-sandbox --user-data-dir /tmp/vscode-setup-ud --extensions-dir "$EXT_DIR" --install-extension "$ext"
  fi
done
rm -rf /tmp/vscode-setup-ud
chown -R "$DEV_USER": "$EXT_DIR"   # VS Code writes extensions.json there when it starts
echo "Extensions in $EXT_DIR:"; ls "$EXT_DIR"

# ---- User settings for dev -----------------------------------------------------------------------
# Sources: VS Code settings reference (code.visualstudio.com/docs/getstarted/settings). Sure about
# telemetry.telemetryLevel, update.mode, extensions.autoUpdate, git.autofetch,
# security.workspace.trust.enabled, python.testing.pytestEnabled. chat.disableAIFeatures is the
# documented switch for built-in AI features (VS Code 1.9x and later; fairly sure).
install -d -o "$DEV_USER" -g "$DEV_USER" "$DEV_HOME/.config/Code/User"
cat > "$DEV_HOME/.config/Code/User/settings.json" <<'JSON'
{
  "telemetry.telemetryLevel": "off",
  "chat.disableAIFeatures": true,
  "update.mode": "none",
  "update.showReleaseNotes": false,
  "extensions.autoUpdate": false,
  "extensions.autoCheckUpdates": false,
  "extensions.ignoreRecommendations": true,
  "git.autofetch": false,
  "security.workspace.trust.enabled": false,
  "python.testing.pytestEnabled": true,
  "python.testing.unittestEnabled": false,
  "python.defaultInterpreterPath": "/usr/bin/python3",
  "workbench.startupEditor": "none"
}
JSON
chown "$DEV_USER": "$DEV_HOME/.config/Code/User/settings.json"

# ---- Fixture project -----------------------------------------------------------------------------
if [[ ! -d "$FIXTURE_DIR/project" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  python3 -m pip download --no-deps --no-binary :all: -d "$tmp" "${FIXTURE_NAME}==${FIXTURE_VERSION}" >/dev/null
  sdist="$(ls "$tmp"/*.tar.gz)"
  got="$(sha256sum "$sdist" | cut -d' ' -f1)"
  echo "sdist sha256: $got"
  if [[ -n "$FIXTURE_SHA256" && "$got" != "$FIXTURE_SHA256" ]]; then
    echo "vscode-setup: sdist hash differs from the pin" >&2; exit 1
  fi
  mkdir -p "$FIXTURE_DIR/project"
  tar -xzf "$sdist" -C "$FIXTURE_DIR/project" --strip-components=1
  rm -rf "$tmp"; trap - EXIT
  compgen -G "$FIXTURE_DIR/project/*/tests/test_*.py" >/dev/null || compgen -G "$FIXTURE_DIR/project/tests/test_*.py" >/dev/null \
    || { echo "vscode-setup: the sdist has no tests; pick another project" >&2; rm -rf "$FIXTURE_DIR"; exit 1; }
fi
chown -R root:root "$FIXTURE_DIR"; chmod -R a+rX,go-w "$FIXTURE_DIR"
echo "Fixture: $FIXTURE_DIR/project ($(find "$FIXTURE_DIR/project" -name '*.py' | wc -l) .py files)"
