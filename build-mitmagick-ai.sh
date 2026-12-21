#!/usr/bin/env bash
# build-mitmagick-ai.sh — set up the Wizard's local Ollama backend: pull a
# STANDARD model (no custom 'wizard-ai' model is built — the Wizard persona in
# Modelfile.wizard-ai is applied to whatever model you pick, at runtime),
# prepare the Wizard's memory folder, smoke-test the model, and (optionally)
# point MitMagick's settings file at it. The knowledge base (PortSwigger) is
# bundled with the app and installed by install.sh.
#
# The Wizard works with ANY model the Ollama server has; this just gives you a
# good default. Pick a different one any time in Manage AI (after Test
# Connection lists the server's models, grouped by family).
#
# Usage:
#   ./build-mitmagick-ai.sh                 # default flow
#   ./build-mitmagick-ai.sh --no-test       # skip the smoke-test prompt
#   ./build-mitmagick-ai.sh --no-settings   # don't touch ~/.mitmagick/settings.json
#   BASE=qwen2.5:14b ./build-mitmagick-ai.sh # smaller model for a tight box (9 GB)

set -euo pipefail

# Default to a strong local coder model (Qwen3-Coder 30B). It exceeds a 4 GB GPU,
# so most layers run on CPU/RAM — stronger answers, slower than a 7B. Override
# with BASE=… for a smaller model on constrained hardware.
BASE="${BASE:-qwen3-coder:30b}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Wizard memory lives under ~/.mitmagick (same dir as settings).
WIZARD_MEMORY_DIR="$HOME/.mitmagick"
SETTINGS="$HOME/.mitmagick/settings.json"

DO_TEST=1
DO_SETTINGS=1
for arg in "$@"; do
    case "$arg" in
        --no-test)     DO_TEST=0 ;;
        --no-settings) DO_SETTINGS=0 ;;
        -h|--help)
            sed -n '2,19p' "$0"
            exit 0 ;;
        *) echo "unknown flag: $arg" >&2; exit 2 ;;
    esac
done

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
ok()  { printf '\033[1;32m✓   %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m✗   %s\033[0m\n' "$*" >&2; exit 1; }

# ─── 0. preconditions ────────────────────────────────────────────────────
command -v ollama >/dev/null 2>&1 \
    || die "ollama not installed. Try: curl -fsSL https://ollama.com/install.sh | sh"
ollama list >/dev/null 2>&1 \
    || die "ollama daemon not reachable. Start it with: sudo systemctl start ollama"

# ─── 1. pull the model ───────────────────────────────────────────────────
say "Ensuring model is present: $BASE"
if ollama list | awk '{print $1}' | grep -qx "$BASE"; then
    ok "already pulled"
else
    ollama pull "$BASE"
    ok "pulled"
fi

# Prepare the Wizard's persistent-memory folder (~/.mitmagick) so the assistant
# can store/recall conversations on first run. Migrate a legacy ~/.wizard-ai if
# one is still around (older installs kept memory + KB there).
if [[ -d "$HOME/.wizard-ai" && "$HOME/.wizard-ai" != "$WIZARD_MEMORY_DIR" ]]; then
    mkdir -p "$WIZARD_MEMORY_DIR"
    cp -an "$HOME/.wizard-ai/." "$WIZARD_MEMORY_DIR/" 2>/dev/null || true
    ok "migrated legacy ~/.wizard-ai → $WIZARD_MEMORY_DIR"
fi
mkdir -p "$WIZARD_MEMORY_DIR"
ok "memory folder ready: $WIZARD_MEMORY_DIR"

# The Wizard's knowledge base (PortSwigger — portswigger/portswigger_kb.json) is
# bundled with the app and loaded via resource_path, so install.sh carries it;
# this script no longer installs a knowledge base. The Wizard persona lives in
# $SCRIPT_DIR/Modelfile.wizard-ai and is read at runtime — it needs no build.

# ─── 2. smoke test ───────────────────────────────────────────────────────
if (( DO_TEST )); then
    say "Smoke test: $BASE (Ctrl-C to skip)"
    ollama run "$BASE" "In one line, what should I check on a login form served over http?"
    ok "$BASE smoke test returned"
fi

# ─── 3. wire MitMagick ────────────────────────────────────────────────────
if (( DO_SETTINGS )); then
    say "Pointing MitMagick at $BASE (settings: $SETTINGS)"
    mkdir -p "$(dirname "$SETTINGS")"
    python3 - "$SETTINGS" "$BASE" <<'PY'
import json, sys, pathlib
path = pathlib.Path(sys.argv[1])
model = sys.argv[2]
data = {}
if path.exists():
    try:
        data = json.loads(path.read_text())
    except Exception:
        data = {}
data['wizard_model'] = model
data.pop('model', None)   # legacy mitmagick-ai key — removed
path.write_text(json.dumps(data, indent=2) + '\n')
print(f'wrote wizard_model={model!r} to {path}')
PY
    ok "settings updated — MitMagick will use $BASE on the next AI call"
fi

say "Done."
