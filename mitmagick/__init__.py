"""MitMagick — an AI-powered bug-bounty reconnaissance tool.

The program is split into per-concern source files (styles, the data model, the
technology fingerprinter, the crawler/`scan`, the intercepting proxy, the Merlin
`wizard`, the dialogs/panels, the `app` master class, …) so each file has a single
responsibility and stays readable. Because the app is one tightly-woven Tk program
(classes reference each other freely at run time), the files share ONE namespace:
this package executes them, in dependency order, into `mitmagick`'s globals — so the
whole thing behaves exactly as the original single module while the source lives in
logical, easy-to-read files.

Import order = the layering (low-level deps/styles first, the `app` class last);
each file may use names defined by an earlier one.
"""
import os as _os
import pathlib as _pathlib
import sys as _sys

_HERE = _pathlib.Path(__file__).resolve().parent

# Bundled resources (the fingerprint corpus, mitmagick-icons/, …) live at the
# install/repo root — one level up from this package — where install.sh copies
# them. `__file__` in every submodule is really this package's __init__.py (the
# modules are exec'd into our namespace), so resource lookups must not derive
# their location from a submodule's `__file__`; they call this helper instead.
MITMAGICK_ROOT = str(_HERE.parent)


def resource_path(*parts):
    """Absolute path to a bundled resource at the install/repo root."""
    return _os.path.join(MITMAGICK_ROOT, *parts)

# Dependency order — DO NOT reorder casually; a file may use names an earlier one
# defines. Mirrors the original top-to-bottom layout of the program.
_MODULES = [
    'deps',         # third-party imports + availability flags + Tk file-dialog patch
    'style',        # the app styles + the active palette (the shared `C` dict)
    'logstyle',     # log-line colouring (pure; the splash loads it too)
    'debuglog',     # verbose diagnostic log — the deep channel behind the session log (pure)
    'settings',     # settings persistence (load/save, defaults)
    'anon',         # request anonymisation — random UA + client hints (pure)
    'model',        # data model — SiteNode
    'media',        # intercepted media detection (image/GIF/audio/video) — pure
    'surface',      # Possible Attack Surface — passive request/response heuristics — pure
    'syntax',       # ZAP-style syntax highlighting spans + colours — pure
    'deobfuscate',  # static JavaScript deobfuscation (never runs the code) — pure
    'disassemble',  # WebAssembly (.wasm) -> WAT disassembler (never runs it) — pure
    'hashgen',      # hash generation for Options ▸ Encrypt (the reverse of Crack) — pure
    'hscroll',      # stable horizontal scrolling of text boxes (pure; the splash loads it too)
    'widgets',      # Chicago-95 widgets + popup-geometry persistence
    'progresspopup',  # reusable import/export progress popup (splash-styled)
    'concepts',     # web-security concept definitions for the Wizard's knowledge base (data)
    'aiclient',     # AI client — KnowledgeBase + the Ollama wrapper
    'engines',      # start / stop the local AI engines (Ollama, llama.cpp, Strata)
    'fingerprint',  # technology fingerprinting (corpus + probes)
    'scan',         # the crawler/scanner + scan modes + API-endpoint discovery
    'icons',        # graph node icons (matplotlib vector shapes)
    'panels',       # Site-Structure graph panel + Node Inspector
    'dialogs',      # Settings / Add-Headers / Tech / Repeater / Fuzzer / Auth dialogs
    'helpers',      # stateless helpers (raw HTTP, matchers, syntax-colour + media views over syntax.py/media.py) + aliases
    'filepicker',   # MitMagick file picker — replaces Tk's file dialog in every filedialog.ask* call
    'raceengine',   # race-condition parallel-send engine (threadpool/last-byte/single-packet) — uses parse_raw_request
    'wsrepeater',   # standalone outbound WebSocket Repeater client (editable handshake) — uses ws_encode/decode_frame
    'tools',        # Encode/Decode · Sign · Crack · Encrypt tooling
    'exif',         # Metachanger — native image metadata reader/writer + popup
    'report',       # formatted report exporters (HTML/Markdown/XML/JSON)
    'shell',        # web-shell tooling
    'clickjacker',  # Clickjacking (UI-redress) PoC builder — headless render + drag-select
    'domer',        # DOMer — DOM-Invader-style DOM-vulnerability workbench (canary source→sink, prototype pollution, postMessage, augmented DOM) — headless
    'inspector',    # inspector — request/response tooling entry points
    'proxy',        # intercepting HTTP/HTTPS proxy + proxy panels
    'oast',         # Servitor (OAST) — DNS/HTTP/HTTPS capture + popup
    'tips',         # Tips popup — bundled web-security learning paths
    'wizard',       # Merlin animated assistant + animator/memory
    'gui',          # declarative (matrix-driven) widget construction
    'app',          # the app master class + run loop
]

# Startup progress → the splash (mitmagick/splash.py). The launcher loads the
# splash by file path as `mitmagick_splash` BEFORE importing this package; when
# it isn't loaded (tests, --gen-icons) `_boot` is a no-op. Exec'd modules can
# call `_boot('…')` too (deps.py reports each third-party library).
def _boot(msg, advance=1):
    _sp = _sys.modules.get('mitmagick_splash')
    if _sp is not None:
        _sp.boot(msg, advance)


for _name in _MODULES:
    _boot(f'Loading module {_name}…')
    _path = _HERE / (_name + '.py')
    exec(compile(_path.read_text(encoding='utf-8'), str(_path), 'exec'), globals())

del _name, _path
