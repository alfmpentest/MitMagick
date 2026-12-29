#!/usr/bin/env bash
#
# MitMagick installer
# --------------------
# - installs system tools (apt) and Python deps (pip --break-system-packages)
# - installs the Claude Code CLI (optional AI backend for the Wizard)
# - installs the Wizard's local AI engines (optional): Ollama, llama.cpp
#   (llama-server + llama-gguf-split) and Strata
# - only INSTALLS: no service is left running or enabled by it. The AI engines
#   are turned on and off in the app (ON/OFF in the Wizard popup)
# - installs MitMagick to ~/.mitmagick
# - adds a permanent `mitmagick` alias to your shell rc
# - generates a Chicago95-style window-with-magnifier icon
# - adds a launcher to the applications menu
#
# Usage:  ./install.sh
#
set -u

# Resolve where this script (and mitmagick.py) live.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
INSTALL_DIR="$HOME/.mitmagick"
ICONS_DIR="$INSTALL_DIR/mitmagick-icons"
ICON_PATH="$ICONS_DIR/mitmagick-ico.png"
DESKTOP_DIR="$HOME/.local/share/applications"
DESKTOP_FILE="$DESKTOP_DIR/mitmagick.desktop"

# sudo only when not already root.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

c_info()  { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
c_ok()    { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
c_warn()  { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }

# ── 0. Mozilla APT repo (real firefox-esr .deb) ─────────────────────────────
# Ubuntu ships Firefox only as a snap and has no firefox-esr candidate, so add
# Mozilla's repo and pin it above Ubuntu's archive. Done before `apt-get update`
# below; every step is idempotent and only warns on failure.
MOZ_KEY="/etc/apt/keyrings/packages.mozilla.org.asc"
MOZ_LIST="/etc/apt/sources.list.d/mozilla.list"
MOZ_PIN="/etc/apt/preferences.d/mozilla"
if command -v apt-get >/dev/null 2>&1; then
    c_info "Configuring Mozilla APT repo for firefox-esr…"
    $SUDO install -d -m 0755 /etc/apt/keyrings || c_warn "could not create /etc/apt/keyrings"
    if [ ! -s "$MOZ_KEY" ]; then
        MOZ_KEY_URL="https://packages.mozilla.org/apt/repo-signing-key.gpg"
        if command -v wget >/dev/null 2>&1; then
            wget -q "$MOZ_KEY_URL" -O- | $SUDO tee "$MOZ_KEY" >/dev/null
        elif command -v curl >/dev/null 2>&1; then
            curl -fsSL "$MOZ_KEY_URL" | $SUDO tee "$MOZ_KEY" >/dev/null
        else
            c_warn "neither wget nor curl found — can't fetch the Mozilla key"
        fi
        if [ -s "$MOZ_KEY" ]; then
            c_ok "Mozilla signing key: $MOZ_KEY"
        else
            $SUDO rm -f "$MOZ_KEY"
            c_warn "could not download the Mozilla signing key — firefox-esr may be unavailable"
        fi
    fi
    if [ -s "$MOZ_KEY" ]; then
        if ! grep -qs "packages.mozilla.org/apt" "$MOZ_LIST"; then
            echo "deb [signed-by=$MOZ_KEY] https://packages.mozilla.org/apt mozilla main" \
                | $SUDO tee "$MOZ_LIST" >/dev/null \
                && c_ok "Mozilla repo: $MOZ_LIST" || c_warn "could not write $MOZ_LIST"
        fi
        if ! grep -qs "origin packages.mozilla.org" "$MOZ_PIN"; then
            printf 'Package: *\nPin: origin packages.mozilla.org\nPin-Priority: 1000\n' \
                | $SUDO tee "$MOZ_PIN" >/dev/null \
                && c_ok "Mozilla pin: $MOZ_PIN" || c_warn "could not write $MOZ_PIN"
        fi
    fi
fi

# ── 1. System packages (apt) ───────────────────────────────────────────────
# tkinter (GUI), Firefox (the crawler's browser), and the optional CLI probes
# the Tech Scan shells out to. Installed individually so a missing one only
# warns instead of aborting the whole batch. libnss3-tools provides certutil,
# which imports the proxy CA into Firefox's profile without sudo. tor is the
# daemon the "Route through Tor" option (Proxy ▸ Manage Tor) talks to on
# 127.0.0.1:9050. x11-xserver-utils provides xrandr, how popups read the size of
# the monitor they are on. librsvg2-bin provides rsvg-convert, which draws SVG
# images in the media previews (Pillow can't read SVG).
# hashcat + hashid power Options ▸ Crack (cracking and Identify Hash);
# pocl-opencl-icd gives hashcat a CPU OpenCL backend so it runs on a VM or
# headless box with no GPU — without it hashcat finds no device and aborts
# before trying a single candidate.
APT_PKGS="python3 python3-pip python3-tk x11-xserver-utils firefox-esr libnss3-tools whatweb nmap wafw00f httpx-toolkit tor fonts-comic-neue librsvg2-bin hashcat hashid pocl-opencl-icd"
HAD_TOR=""; command -v tor >/dev/null 2>&1 && HAD_TOR=1
HAD_OLLAMA=""; command -v ollama >/dev/null 2>&1 && HAD_OLLAMA=1
# Some packages enable and start their service on install (Debian's tor, the
# Ollama installer): undo that for one this run installed. One that was already
# here is left as the user has it.
service_off() {  # $1 = systemd service
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 || return 0
    $SUDO systemctl disable --now "$1" >/dev/null 2>&1 \
        && c_ok "$1: installed, not running" \
        || c_warn "could not turn off the $1 service: sudo systemctl disable --now $1"
}
c_info "Updating apt and installing system packages…"
$SUDO apt-get update -y || c_warn "apt update failed — continuing"
for pkg in $APT_PKGS; do
    if $SUDO apt-get install -y "$pkg" >/dev/null 2>&1; then
        c_ok "apt: $pkg"
    else
        c_warn "apt: could not install '$pkg' (skipping — it's optional)"
    fi
done

# ── 1b. websocat (WebSocket CLI — drive ws:// endpoints by hand) ─────────────
# Not reliably packaged in apt, so try apt first, then fall back to the prebuilt
# static musl binary from GitHub releases (no runtime dependencies).
if command -v websocat >/dev/null 2>&1; then
    c_ok "websocat: already installed"
elif $SUDO apt-get install -y websocat >/dev/null 2>&1; then
    c_ok "apt: websocat"
else
    c_info "Installing websocat from GitHub release (static binary)…"
    case "$(uname -m)" in
        x86_64|amd64)  WS_ASSET="websocat.x86_64-unknown-linux-musl" ;;
        aarch64|arm64) WS_ASSET="websocat.aarch64-unknown-linux-musl" ;;
        *)             WS_ASSET="" ;;
    esac
    if [ -n "$WS_ASSET" ]; then
        WS_URL="https://github.com/vi/websocat/releases/latest/download/$WS_ASSET"
        if command -v wget >/dev/null 2>&1; then
            $SUDO wget -q "$WS_URL" -O /usr/local/bin/websocat
        elif command -v curl >/dev/null 2>&1; then
            $SUDO curl -fsSL "$WS_URL" -o /usr/local/bin/websocat
        fi
        if [ -s /usr/local/bin/websocat ]; then
            $SUDO chmod +x /usr/local/bin/websocat
            c_ok "websocat: installed to /usr/local/bin/websocat"
        else
            $SUDO rm -f /usr/local/bin/websocat 2>/dev/null || true
            c_warn "websocat: download failed (install manually if you need it)"
        fi
    else
        c_warn "websocat: no prebuilt binary for '$(uname -m)' (install manually)"
    fi
fi

# ── 2. Python packages (pip, externally-managed → --break-system-packages) ──
c_info "Installing Python dependencies with pip --break-system-packages…"
PIP="python3 -m pip"
# Core (required) — abort note if these fail. No --upgrade: a package already
# present at the minimum version (requirements.txt) is left alone, so a re-run
# never bumps a shared library that Kali's own tools pin (e.g. cryptography for
# mitmproxy / pyopenssl / sslyze); only missing or too-old ones are installed.
$PIP install --break-system-packages \
    "networkx>=3.0" "matplotlib>=3.7" "selenium>=4.0" "requests>=2.28" urllib3 \
    "beautifulsoup4>=4.11" "ollama>=0.1" "cryptography>=41" "Pillow>=9" \
    || c_warn "some core pip packages failed to install"
# Optional extras — best-effort (the app guards their imports / they degrade
# gracefully): fingerprint helpers, PySocks for the Tor SOCKS route, and h2 for the race engine's
# single-packet (HTTP/2) attack — without h2 the engine falls back to last-byte.
# bcrypt lets Options ▸ Encrypt make bcrypt hashes.
for p in python-Wappalyzer dnspython python-whois PySocks h2 bcrypt; do
    $PIP install --break-system-packages "$p" >/dev/null 2>&1 \
        && c_ok "pip: $p" || c_warn "pip: optional '$p' not installed"
done

# ── 2b. Tor (client only — not started here) ────────────────────────────────
# MitMagick is only a Tor *client*: "Route through Tor" dials the SOCKS port
# (127.0.0.1:9050), it does not launch Tor. The installer does NOT enable or
# start the daemon — that is left to the user (it needs their privilege, varies
# by init system, and may already be managed). Once Tor is running, configure
# and test it from the app at Proxy ▸ Manage Tor. The control port (9051, for
# Exit country / New Identity) stays off by default — add ControlPort to
# /etc/tor/torrc to enable it.
if command -v tor >/dev/null 2>&1; then
    [ -n "$HAD_TOR" ] || service_off tor
    c_info "Tor installed (client). Start it yourself, then configure it in-app:"
    c_info "  • systemd:     sudo systemctl enable --now tor"
    c_info "  • sysv/WSL:    sudo service tor start"
    c_info "  Then set it up at Proxy ▸ Manage Tor (SOCKS 127.0.0.1:9050)."
fi

# ── 2c. Ollama server (default local AI backend for the Wizard) ─────────────
# The pip "ollama" package above is only the Python client: the Wizard also
# needs the Ollama server itself. Install it with the official installer (it
# uses sudo itself and, where systemd runs, enables and starts the `ollama`
# service, which is turned off again: the Wizard popup's ON/OFF button starts it). It's
# optional — MitMagick runs without it, only the AI features stay inert — so
# every step only warns on failure.
if command -v ollama >/dev/null 2>&1; then
    c_ok "Ollama: already installed"
else
    c_info "Installing the Ollama server (optional — the Wizard's default AI backend)…"
    c_info "  (downloads several hundred MB; this can take a few minutes)"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://ollama.com/install.sh | sh
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://ollama.com/install.sh | sh
    fi
    if command -v ollama >/dev/null 2>&1; then
        OLLAMA_VER="$(ollama --version 2>/dev/null | head -n1)"
        c_ok "Ollama installed${OLLAMA_VER:+: $OLLAMA_VER}"
        [ -n "$HAD_OLLAMA" ] || service_off ollama
    else
        c_warn "Ollama not installed — the Wizard's Ollama provider needs it."
        c_warn "  Install it later:  curl -fsSL https://ollama.com/install.sh | sh"
    fi
fi

# ── 2d. Claude Code CLI (optional AI backend for the Wizard) ────────────────
# MitMagick's Wizard can run on Claude instead of a local Ollama model: the
# "Claude" provider in Manage AI drives the `claude` CLI on its own login (no
# API key). Install it here so that provider works out of the box. It's optional
# (Ollama is the default), so every step only warns on failure. The official
# native installer drops a self-contained binary at ~/.local/bin/claude (no
# Node.js needed) and edits no PATH itself — we add ~/.local/bin to the shell rc
# in step 5 if it's missing. First-time login is a separate step the user does
# later (run `claude` once; it opens a browser sign-in).
CLAUDE_BIN="$HOME/.local/bin/claude"
if command -v claude >/dev/null 2>&1 || [ -x "$CLAUDE_BIN" ]; then
    c_ok "Claude Code CLI: already installed"
else
    c_info "Installing the Claude Code CLI (optional — powers the Wizard's Claude provider)…"
    c_info "  (the installer downloads quietly; this can take a minute)"
    CLAUDE_OK=""
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://claude.ai/install.sh | bash && CLAUDE_OK=1
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://claude.ai/install.sh | bash && CLAUDE_OK=1
    fi
    # npm fallback — same native binary via an optional dependency. No sudo: a
    # sudo-installed CLI can't auto-update (per the Claude Code docs).
    if [ -z "$CLAUDE_OK" ] && command -v npm >/dev/null 2>&1; then
        c_info "Native installer unavailable — trying npm (@anthropic-ai/claude-code)…"
        npm install -g @anthropic-ai/claude-code@latest && CLAUDE_OK=1
    fi
    if command -v claude >/dev/null 2>&1 || [ -x "$CLAUDE_BIN" ]; then
        CLAUDE_VER="$("$CLAUDE_BIN" --version 2>/dev/null || claude --version 2>/dev/null)"
        c_ok "Claude Code CLI installed${CLAUDE_VER:+: $CLAUDE_VER}"
    else
        c_warn "Claude Code CLI not installed — the Wizard's Claude provider needs it."
        c_warn "  Install it later:  curl -fsSL https://claude.ai/install.sh | bash"
        c_warn "  (Ollama is the default AI backend and still works without it.)"
    fi
fi

# ── 2e. llama.cpp (optional local engine + GGUF tools for the Wizard) ───────
# Manage AI ▸ Provider Ollama ▸ Engine can run the Wizard on llama.cpp's
# llama-server instead of Ollama (its OpenAI-style API); Install there downloads
# GGUF models to ~/.mitmagick/models. Debian/Kali package it as llama.cpp-tools
# (llama-cli, llama-server, llama-bench, llama-quantize) and llama.cpp-tools-extra
# (llama-gguf-split, which Install also needs with the OLLAMA engine: big models
# come split in parts, which Ollama can't pull, so they are merged and imported).
# Optional: only warns.
for pkg in llama.cpp-tools llama.cpp-tools-extra; do
    case "$pkg" in
        llama.cpp-tools)       bin=llama-server ;;
        llama.cpp-tools-extra) bin=llama-gguf-split ;;
    esac
    if command -v "$bin" >/dev/null 2>&1; then
        c_ok "llama.cpp: $bin already installed"
    elif $SUDO apt-get install -y "$pkg" >/dev/null 2>&1; then
        c_ok "apt: $pkg ($bin)"
    else
        c_warn "$pkg not installed (optional — $bin, for Manage AI's GGUF models)."
        c_warn "  Install it later:  sudo apt install $pkg"
    fi
done

# ── 2f. Strata (optional local engine for the Wizard) ───────────────────────
# Its official installer puts the `strata` command in ~/.local/bin: no root, and
# nothing is started. The engine for the graphics card is downloaded by Strata
# the first time it is turned on. Supported GPUs only.
if command -v strata >/dev/null 2>&1 || [ -x "$HOME/.local/bin/strata" ]; then
    c_ok "Strata: already installed"
else
    c_info "Installing Strata (optional — a local engine for large MoE models)…"
    STRATA_URL="https://github.com/Niko1221/Strata/releases/latest/download/install.sh"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 120 "$STRATA_URL" | sh
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "$STRATA_URL" | sh
    fi
    if command -v strata >/dev/null 2>&1 || [ -x "$HOME/.local/bin/strata" ]; then
        c_ok "Strata installed"
    else
        c_warn "Strata not installed (optional — see https://github.com/Niko1221/Strata#install)"
    fi
fi

# ── 3. Install MitMagick ─────────────────────────────────────────────────────
c_info "Installing MitMagick to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
cp -f "$SCRIPT_DIR/mitmagick.py" "$INSTALL_DIR/mitmagick.py"
# The mitmagick/ package — per-concern modules (style/scan/proxy/wizard/app/…)
# assembled into one namespace by mitmagick/__init__.py. Replace wholesale so a
# reinstall never leaves stale modules behind.
if [ -d "$SCRIPT_DIR/mitmagick" ]; then
    rm -rf "$INSTALL_DIR/mitmagick"
    cp -rf "$SCRIPT_DIR/mitmagick" "$INSTALL_DIR/mitmagick"
    rm -rf "$INSTALL_DIR/mitmagick/__pycache__"
    c_ok "Copied mitmagick/ package"
fi
[ -f "$SCRIPT_DIR/requirements.txt" ] && cp -f "$SCRIPT_DIR/requirements.txt" "$INSTALL_DIR/"
[ -f "$SCRIPT_DIR/mitmagick_fingerprints.json" ] && \
    cp -f "$SCRIPT_DIR/mitmagick_fingerprints.json" "$INSTALL_DIR/"
# Tips popup data (web-security learning paths, loaded via resource_path).
[ -f "$SCRIPT_DIR/mitmagick_tips.json" ] && \
    cp -f "$SCRIPT_DIR/mitmagick_tips.json" "$INSTALL_DIR/"
# Possible Attack Surface data (gitleaks secret rules + retire.js libraries,
# built by build-surface-data.py, loaded via resource_path).
[ -f "$SCRIPT_DIR/mitmagick_surface_data.json" ] && \
    cp -f "$SCRIPT_DIR/mitmagick_surface_data.json" "$INSTALL_DIR/"
# Models run raw (no Modelfile / persona): remove the instruction file and the
# model build script an older install left behind.
rm -f "$INSTALL_DIR/Modelfile.wizard-ai" "$INSTALL_DIR/build-mitmagick-ai.sh"
# Cheat-sheet payload lists (built by build-kb-data.py). The
# Wizard's knowledge base is the Tips data above + mitmagick/concepts.py.
if [ -d "$SCRIPT_DIR/kb-source" ]; then
    rm -rf "$INSTALL_DIR/kb-source"
    cp -rf "$SCRIPT_DIR/kb-source" "$INSTALL_DIR/"
fi
# Bundled icons folder — the app icon (mitmagick-ico.png, used by the toolbar
# logo and the menu launcher) and the node-type icons the graph loads as PNGs.
if [ -d "$SCRIPT_DIR/mitmagick-icons" ]; then
    cp -rf "$SCRIPT_DIR/mitmagick-icons" "$INSTALL_DIR/"
    c_ok "Copied mitmagick-icons/"
fi
# Merlin (clippy.js) Wizard assets — agent.js + map.png, found at runtime via
# resource_path('merlin-assets'). Without this the Wizard shows "Merlin assets
# not found".
if [ -d "$SCRIPT_DIR/merlin-assets" ]; then
    cp -rf "$SCRIPT_DIR/merlin-assets" "$INSTALL_DIR/"
    c_ok "Copied merlin-assets/"
fi
c_ok "Copied mitmagick.py"

# ── 4. Launcher icon ────────────────────────────────────────────────────────
# Prefer the bundled mitmagick-icons/mitmagick-ico.png; only synthesise one if
# it's absent.
if [ -f "$ICONS_DIR/mitmagick-ico.png" ]; then
    ICON_PATH="$ICONS_DIR/mitmagick-ico.png"
    c_ok "Using icon: $ICON_PATH"
else
c_info "Generating icon…"
mkdir -p "$ICONS_DIR"
MITMAGICK_ICON_OUT="$ICON_PATH" python3 - <<'PYICON' && c_ok "Icon: $ICON_PATH" || c_warn "icon generation failed (matplotlib missing?)"
import os, math
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mp

out = os.environ['MITMAGICK_ICON_OUT']
fig, ax = plt.subplots(figsize=(2.56, 2.56), dpi=100)
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.set_aspect('equal'); ax.axis('off')

# Window frame (silver) with a raised 3D bevel — same look as the page icon.
x0, y0, w, h = 0.13, 0.20, 0.72, 0.60
ax.add_patch(mp.Rectangle((x0, y0), w, h, facecolor='#c0c0c0',
                          edgecolor='#000000', lw=2, zorder=2))
ax.plot([x0, x0, x0 + w], [y0, y0 + h, y0 + h], color='#ffffff', lw=2, zorder=3)
ax.plot([x0, x0 + w, x0 + w], [y0, y0, y0 + h], color='#808080', lw=2, zorder=3)

# Blue title bar (page-icon colour) with min/max/close buttons.
b = 0.028
bar_h = h * 0.24
bar_y = y0 + h - b - bar_h
ax.add_patch(mp.Rectangle((x0 + b, bar_y), w - 2 * b, bar_h, facecolor='#4a9eff',
                          edgecolor='#000000', lw=1, zorder=4))
bs = bar_h * 0.58
bx = x0 + w - b - 0.018 - bs
for _ in range(3):
    ax.add_patch(mp.Rectangle((bx, bar_y + (bar_h - bs) / 2), bs, bs,
                              facecolor='#c0c0c0', edgecolor='#000000',
                              lw=0.8, zorder=5))
    bx -= bs + 0.012

# White client area.
cl, cb = x0 + b, y0 + b
cw, ch = w - 2 * b, bar_y - (y0 + b)
ax.add_patch(mp.Rectangle((cl, cb), cw, ch, facecolor='#ffffff',
                          edgecolor='#808080', lw=1, zorder=4))

# Magnifying glass CENTRED on the window; lens diameter ≈ 3/4 of the window
# width, semi-transparent so the window shows through it.
# Centred on the window, then nudged ~10% (≈5px-equivalent) down-right.
cx, cy = x0 + w / 2.0 + 0.10, y0 + h / 2.0 - 0.10
r = 0.75 * w / 2.0
ang = math.radians(-45)                       # handle points down-right
hx1, hy1 = cx + r * math.cos(ang), cy + r * math.sin(ang)
hx2, hy2 = cx + (r + 0.22) * math.cos(ang), cy + (r + 0.22) * math.sin(ang)
ax.plot([hx1, hx2], [hy1, hy2], color='#202020', lw=11,
        solid_capstyle='round', zorder=8)
ax.add_patch(mp.Circle((cx, cy), r, facecolor='#bfe3ff', alpha=0.35,
                       edgecolor='none', zorder=9))
ax.add_patch(mp.Circle((cx, cy), r, fill=False, edgecolor='#202020',
                       lw=7, zorder=10))
ax.plot([cx - r * 0.5, cx - r * 0.1], [cy + r * 0.5, cy + r * 0.15],
        color='#ffffff', lw=3, solid_capstyle='round', zorder=11)

fig.savefig(out, transparent=True, dpi=100)
PYICON
fi

# ── 5. Permanent `mitmagick` alias (per detected shell) ─────────────────────
ALIAS_CMD="python3 \"$INSTALL_DIR/mitmagick.py\" &"
MARK="# >>> mitmagick alias >>>"
PMARK="# >>> mitmagick PATH >>>"
add_alias() {  # $1 = rc file, $2 = alias line
    local rc="$1" line="$2"
    mkdir -p "$(dirname "$rc")"
    touch "$rc"
    if grep -qF "$MARK" "$rc"; then
        c_info "alias already present in $rc"
    else
        { printf '\n%s\n%s\n# <<< mitmagick alias <<<\n' "$MARK" "$line"; } >> "$rc"
        c_ok "alias added to $rc"
    fi
}
add_localbin() {  # $1 = rc file, $2 = PATH line — so a new shell finds `claude`
    local rc="$1" line="$2"
    case ":$PATH:" in *":$HOME/.local/bin:"*) return 0 ;; esac   # already on PATH
    mkdir -p "$(dirname "$rc")"
    touch "$rc"
    grep -qF "$PMARK" "$rc" && return 0
    { printf '\n%s\n%s\n# <<< mitmagick PATH <<<\n' "$PMARK" "$line"; } >> "$rc"
    c_ok "~/.local/bin added to PATH in $rc (so 'claude' is found)"
}
SHELL_NAME="$(basename "${SHELL:-/bin/bash}")"
case "$SHELL_NAME" in
    zsh)  add_alias "$HOME/.zshrc"  "alias mitmagick='$ALIAS_CMD'"
          add_localbin "$HOME/.zshrc" 'export PATH="$HOME/.local/bin:$PATH"' ;;
    fish) add_alias "$HOME/.config/fish/config.fish" "alias mitmagick '$ALIAS_CMD'"
          add_localbin "$HOME/.config/fish/config.fish" 'fish_add_path "$HOME/.local/bin"' ;;
    bash|*) add_alias "$HOME/.bashrc" "alias mitmagick='$ALIAS_CMD'"
          add_localbin "$HOME/.bashrc" 'export PATH="$HOME/.local/bin:$PATH"' ;;
esac

# ── 6. Applications-menu launcher ───────────────────────────────────────────
c_info "Creating applications-menu launcher…"
mkdir -p "$DESKTOP_DIR"
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=MitMagick
GenericName=Bug Bounty Recon Tool
Comment=Browser-driven recon: site graph, tech scan, repeater & fuzzer
Exec=python3 "$INSTALL_DIR/mitmagick.py"
Icon=$ICON_PATH
Terminal=false
Categories=Network;Security;Utility;
Keywords=recon;security;pentest;web;
EOF
chmod +x "$DESKTOP_FILE" 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 \
    && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
c_ok "Launcher: $DESKTOP_FILE"

echo
c_ok "MitMagick installed."
echo "    • Run from a new terminal:   mitmagick"
echo "      (or in this one:           $ALIAS_CMD )"
echo "    • Or launch it from the applications menu (search 'MitMagick')."
echo "    • Reload your shell to pick up the alias:  source your rc, or open a new terminal."
echo "    • The local AI engines (Ollama, llama.cpp, Strata) are installed but not running:"
echo "      choose one in Manage AI ▸ Engine and turn it on with the Wizard popup's ON/OFF button."
echo "    • AI models run raw (no Modelfile / persona): in Manage AI pick one under Install"
echo "      ((O) = its abliterated variant), click Install model, then Test Connection and"
echo "      set it as the Model. Temp / top_p / num_ctx are the Sampling sliders there."
echo "    • Install (Manage AI) offers every Unsloth GGUF chat model on Hugging Face (plus abliterated"
echo "      ones) for all three engines; llama.cpp / Strata get the files in"
echo "      ~/.mitmagick/models."
if command -v claude >/dev/null 2>&1 || [ -x "$HOME/.local/bin/claude" ]; then
    echo "    • Claude backend (optional): open a new terminal and run 'claude' once to log in,"
    echo "      then choose Claude as the Provider in Manage AI. Ollama is the default backend."
fi
