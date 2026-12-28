# ── mitmagick/inspector.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# inspector — request/response tooling
# ─────────────────────────────────────────────
class inspector:
    """Single entry point for the per-node inspection tools. Each method opens
    the corresponding dialog implementation:
      • repeater()        — replay / edit a request and re-send it
      • fuzzer()          — replay the request with a payload list
      • shell()           — drive an uploaded web shell as a terminal
      • deobfuscator()    — statically deobfuscate the node's response code
      • disassembler()    — disassemble a .wasm response to a WAT listing
    Returns the opened dialog (useful for tests); the dialogs manage themselves."""

    @staticmethod
    def repeater(parent, node, on_save=None):
        """Open (or reuse) the single Repeater window in HTTP mode for `node` and
        return it. There is only ever one Repeater — every caller funnels through
        `open_repeater`, so a second "Send to Repeater" reuses the same window."""
        return open_repeater(parent, node, on_save=on_save)

    @staticmethod
    def fuzzer(parent, node, on_save=None):
        """Open the Fuzzer dialog for `node` and return it."""
        return FuzzerDialog(parent, node, on_save=on_save)

    @staticmethod
    def shell(parent, node, on_save=None):
        """Open the interactive Sheller terminal for a shell `node`. `on_save`
        (a graph add-node callback) powers its Save in Site Structure button."""
        return WebShellDialog(parent, node, on_save=on_save)

    @staticmethod
    def clickjacker(parent, node, on_save=None, nodes=None):
        """Open the Clickjacker (clickjacking PoC builder) and return it. `nodes`
        (a list) seeds the rendered pane with several pages — one per selected
        node/row — for a multistep attack that spans pages; `node` is the primary
        one. `on_save` is ignored (it produces no node) but kept for a uniform
        call with the other Send-to tools."""
        return ClickjackerDialog(parent, node, on_save=on_save, nodes=nodes)

    @staticmethod
    def protopolluter(parent, node, on_save=None):
        """Open the Proto-polluter (client-side prototype-pollution scanner /
        exploit builder) seeded with `node`'s URL, and return it. `on_save` is
        ignored (it produces no graph node) but kept for a uniform Send-to call."""
        return ProtoPolluterDialog(parent, node, on_save=on_save)

    @staticmethod
    def csrfer(parent, node, on_save=None):
        """Open CSRFer seeded from `node`'s request — method, target URL, query
        params and body prefilled, and a proof-of-concept already generated — and
        return it. `on_save` is ignored (CSRFer produces no graph node) but kept
        for a uniform Send-to call."""
        return _CSRFDialog(parent, node)

    @staticmethod
    def deobfuscator(parent, node, on_save=None):
        """Open the Deobfuscator on `node`'s response body and return it, or warn
        and return None when the response holds no code to work on."""
        return send_to_deobfuscator(parent, node, on_save)

    @staticmethod
    def disassembler(parent, node, on_save=None):
        """Open the WebAssembly Disassembler on `node`'s response and return it, or
        warn and return None when the response is not a .wasm binary. `on_save` is
        ignored (the disassembler produces no node) but kept for a uniform call."""
        return send_to_disassembler(parent, node, on_save)


