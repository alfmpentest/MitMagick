"""WebAssembly disassembler: a .wasm response → WAT listing, reachable from the
Site Structure, Node Inspector and History Options ▾ (Send to Disassembler).
Mirrors the picoCTF "Some Assembly Required" use case (read a hidden string out
of a WASM binary). Pure/static — it never runs the module.
"""
import struct
import time
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


# ── tiny WASM encoder (just enough to build fixtures) ──────────────────
def _u(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _s(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and not (b & 0x40)) or (n == -1 and (b & 0x40)):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _vec(items):
    return _u(len(items)) + b''.join(items)


def _name(b):
    return _u(len(b)) + b


def _sec(idn, body):
    return bytes([idn]) + _u(len(body)) + body


def _module(*sections):
    return b'\x00asm' + struct.pack('<I', 1) + b''.join(sections)


def _add_wasm():
    """A module: import env.print, one exported `add` func, memory, a data
    segment holding a flag."""
    t = bytes([0x60]) + _vec([bytes([0x7F]), bytes([0x7F])]) + _vec([bytes([0x7F])])
    typesec = _sec(1, _vec([t]))
    imp = _name(b'env') + _name(b'print') + bytes([0x00]) + _u(0)
    importsec = _sec(2, _vec([imp]))
    funcsec = _sec(3, _vec([_u(0)]))
    memsec = _sec(5, _vec([bytes([0x00]) + _u(1)]))
    exp = _name(b'add') + bytes([0x00]) + _u(1)
    exportsec = _sec(7, _vec([exp]))
    body = (bytes([0x20]) + _u(0) + bytes([0x20]) + _u(1) + bytes([0x6A])
            + bytes([0x10]) + _u(0) + bytes([0x20]) + _u(0) + bytes([0x0B]))
    code = _u(0) + body
    codesec = _sec(10, _vec([_u(len(code)) + code]))
    dataseg = (bytes([0x00]) + (bytes([0x41]) + _s(16) + bytes([0x0B]))
               + _name(b'flag{test_w4sm}'))
    datasec = _sec(11, _vec([dataseg]))
    return _module(typesec, importsec, funcsec, memsec, exportsec, codesec,
                   datasec)


def _control_wasm():
    """A module with one func exercising if/else/block nesting (for indentation
    and end-matching)."""
    t = bytes([0x60]) + _vec([]) + _vec([bytes([0x7F])])      # (func (result i32))
    typesec = _sec(1, _vec([t]))
    funcsec = _sec(3, _vec([_u(0)]))
    body = bytes([
        0x41, 0x01,           # i32.const 1
        0x04, 0x40,           # if
        0x41, 0x02,           #   i32.const 2
        0x05,                 # else
        0x41, 0x03,           #   i32.const 3
        0x0B,                 # end (if)
        0x02, 0x40,           # block
        0x01,                 #   nop
        0x0B,                 # end (block)
        0x0B,                 # end (func)
    ])
    code = _u(1) + _u(1) + bytes([0x7F]) + body[:0] + body   # 1 local i32
    codesec = _sec(10, _vec([_u(len(code)) + code]))
    return _module(typesec, funcsec, codesec)


@unittest.skipIf(_root is None, 'no display for Tk')
class DisassemblyCore(unittest.TestCase):
    def test_is_wasm(self):
        self.assertTrue(R.is_wasm(b'\x00asm\x01\x00\x00\x00'))
        self.assertFalse(R.is_wasm(b'MZ\x90\x00'))
        self.assertFalse(R.is_wasm(b''))

    def test_full_listing(self):
        wat = R.disassemble_wasm(_add_wasm())
        for token in ('(module', '(type (;0;)', '(func (param i32 i32)',
                      '(import "env" "print"', '(memory', '(export "add"',
                      'local.get 0', 'i32.add', 'call 0',
                      '(data (;0;) (i32.const 16) "flag{test_w4sm}")'):
            self.assertIn(token, wat, token)

    def test_strings_surface_the_flag(self):
        self.assertIn('flag{test_w4sm}', R.wasm_ascii_strings(_add_wasm()))
        # Also echoed as comments at the end of the listing.
        self.assertIn(';;   flag{test_w4sm}', R.disassemble_wasm(_add_wasm()))

    def test_control_flow_nesting_and_locals(self):
        wat = R.disassemble_wasm(_control_wasm())
        self.assertIn('(local i32)', wat)
        self.assertIn('if', wat)
        self.assertIn('else', wat)
        self.assertIn('block', wat)
        # Nested instruction is indented deeper than its opener.
        lines = wat.splitlines()
        if_line = next(l for l in lines if l.rstrip().endswith('if'))
        then_line = next(l for l in lines if l.rstrip().endswith('i32.const 2'))
        self.assertGreater(len(then_line) - len(then_line.lstrip()),
                           len(if_line) - len(if_line.lstrip()))

    def test_not_wasm_raises(self):
        with self.assertRaises(R.WasmError):
            R.disassemble_wasm(b'not a wasm file at all')

    def test_truncated_does_not_crash(self):
        data = _add_wasm()[:40]        # cut mid-module
        wat = R.disassemble_wasm(data)  # a bad section is noted, not fatal
        self.assertIn('(module', wat)


@unittest.skipIf(_root is None, 'no display for Tk')
class Wiring(unittest.TestCase):
    def setUp(self):
        self.gp = R.GraphPanel(_root, on_select=lambda n: None)
        self.ip = R.InfoPanel(_root, None)
        self.ip.graph_panel = self.gp
        self.gp.info_panel = self.ip

    def tearDown(self):
        self.gp.destroy()
        self.ip.destroy()
        settle()

    def test_option_present_in_all_three_menus(self):
        self.assertIn('Send to Disassembler',
                      [t for t, _c in self.gp._options_items()])
        self.assertIn('Send to Disassembler',
                      [t for t, _c in self.ip._opt_items()])
        panel = types.SimpleNamespace(history=[], _history_win=None,
                                      _import_har=lambda: None,
                                      _export_har=lambda: None)
        h = R.ProxyHistoryDialog(_root, panel)
        try:
            self.assertIn('Send to Disassembler',
                          [t for t, _c in h._history_options(True)])
        finally:
            h.destroy()

    def test_non_wasm_response_warns(self):
        n = R.SiteNode('https://h/x.js', 'script', None)
        n.resp_body = 'alert(1)'
        n.resp_headers = {}
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            res = R.send_to_disassembler(_root, n)
        self.assertIsNone(res)
        self.assertEqual(warn.call_count, 1)


class DisassembleViews(unittest.TestCase):
    """The dialog's view dispatcher (the deobfuscate() analogue): WAT, strings,
    section summary, plus Identify."""

    def test_kinds_and_wat_result(self):
        self.assertEqual([k for k, _l in R.DISASM_KINDS],
                         ['wat', 'strings', 'summary'])
        res = R.disassemble(_add_wasm(), 'wat')
        self.assertTrue(res.found)
        self.assertIn('(module', res.text)
        self.assertIn('flag{test_w4sm}', res.text)
        self.assertTrue(res.notes)

    def test_strings_and_summary_views(self):
        s = R.disassemble(_add_wasm(), 'strings')
        self.assertIn('flag{test_w4sm}', s.text)
        self.assertTrue(s.found)
        summ = R.disassemble(_add_wasm(), 'summary')
        self.assertIn('version 1', summ.text)
        self.assertIn('data', summ.text)

    def test_identify(self):
        ok, summary = R.disasm_identify(_add_wasm())
        self.assertTrue(ok)
        self.assertIn('WebAssembly module', summary)
        ok2, summary2 = R.disasm_identify(b'MZ not wasm')
        self.assertFalse(ok2)


def _all_paned(w, acc=None):
    acc = [] if acc is None else acc
    for c in w.winfo_children():
        if isinstance(c, tk.PanedWindow):
            acc.append(c)
        _all_paned(c, acc)
    return acc


def _all_labels(w, acc=None):
    acc = [] if acc is None else acc
    for c in w.winfo_children():
        if isinstance(c, tk.Label):
            acc.append(c)
        _all_labels(c, acc)
    return acc


def _under(w, ancestor):
    while w is not None:
        if w is ancestor:
            return True
        w = w.master
    return False


@unittest.skipIf(_root is None, 'no display for Tk')
class DialogMirrorsDeobfuscator(unittest.TestCase):
    """Same workbench as the Deobfuscator: a type dropdown, Identify, a run button,
    input|output panes, notes, Options, search — disassembling instead of
    deobfuscating. Nothing runs until Disassemble is clicked."""

    def _pump(self, w, secs=0.5):
        end = time.time() + secs
        while time.time() < end:
            w.update()
            time.sleep(0.005)

    def _open(self, on_save=None):
        n = R.SiteNode('https://h/app.wasm', 'file', None)
        n.resp_status = 200
        n.resp_headers = {'Content-Type': 'application/wasm'}
        n.resp_raw = _add_wasm()
        n.resp_body = ''
        return R.inspector.disassembler(_root, n, on_save=on_save)

    def test_same_widgets_as_deobfuscator(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            for attr in ('kind_btn', 'kind_var', 'identify_btn', 'run_btn',
                         'input_txt', 'output_txt', 'notes_txt', 'search_bar',
                         '_opt_btn'):
                self.assertTrue(hasattr(dlg, attr), attr)
            # input is the wasm as hex; output empty until Disassemble is clicked
            self.assertTrue(dlg.input_txt.get('1.0', 'end-1c')
                            .startswith(_add_wasm().hex()[:8]))
            self.assertEqual(dlg.output_txt.get('1.0', 'end-1c').strip(), '')
            rows = [t for t, _c in dlg._opt_btn._sm_items()]
            self.assertIn('Encoder', rows)
            self.assertIn('Decoder', rows)
        finally:
            dlg.destroy()
            settle()

    def test_vertical_sash_does_not_cross_the_labels(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            split = next(w for w in _all_paned(dlg)
                         if str(w.cget('orient')) == 'horizontal')
            labels = [c for c in _all_labels(dlg)
                      if str(c.cget('text')) in ('Input (.wasm hex)', 'Disassembly')
                      and not _under(c, split)]
            self.assertEqual(len(labels), 2)          # both labels live ABOVE
            self.assertLessEqual(max(l.winfo_rooty() + l.winfo_height()
                                     for l in labels), split.winfo_rooty() + 2)
        finally:
            dlg.destroy()
            settle()

    def test_options_menu_has_a_view_section(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            # The default settings, not the ones saved on this machine.
            with mock.patch.object(R, 'load_settings',
                                   lambda: dict(R.DEFAULT_SETTINGS)):
                rows = [t for t, _c in dlg._opt_btn._sm_items()]
            for want in ('Reset view', '☑ Show media', '☑ Decompress bodies',
                         '☑ Pretty-print bodies'):
                self.assertIn(want, rows)
            self.assertFalse(any('CRLF' in r for r in rows))   # no send side
            # Reset view re-centres the Input/Output sash.
            split = next(w for w in _all_paned(dlg)
                         if str(w.cget('orient')) == 'horizontal')
            wdt = split.winfo_width()
            split.sash_place(0, int(wdt * 0.2), 1)
            dlg.update()
            dlg._reset_view()
            self._pump(dlg, 0.15)
            self.assertAlmostEqual(split.sash_coord(0)[0], wdt // 2, delta=8)
        finally:
            dlg.destroy()
            settle()

    def test_does_not_identify_or_run_automatically_on_open(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            self.assertEqual(dlg.output_txt.get('1.0', 'end-1c').strip(), '')
            self.assertIn('click Disassemble',
                          dlg.notes_txt.get('1.0', 'end-1c'))
        finally:
            dlg.destroy()
            settle()

    def test_disassemble_button_fills_output_with_the_flag(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            dlg._run()
            self._pump(dlg)
            text = dlg.output_txt.get('1.0', 'end-1c')
            self.assertIn('(module', text)
            self.assertIn('flag{test_w4sm}', text)
        finally:
            dlg.destroy()
            settle()

    def test_identify_reports_the_format_in_notes(self):
        dlg = self._open()
        try:
            self._pump(dlg)
            dlg._identify()
            self._pump(dlg)
            self.assertIn('WebAssembly module', dlg.notes_txt.get('1.0', 'end-1c'))
        finally:
            dlg.destroy()
            settle()

    def test_send_to_graph_makes_a_disassembled_node(self):
        saved = {}
        dlg = self._open(on_save=lambda node: saved.setdefault('node', node))
        try:
            self._pump(dlg)
            dlg._run()
            self._pump(dlg)
            dlg._send_to_graph()
            self.assertIn('node', saved)
            # Body replaced with the WAT; the node is otherwise a copy (the graph
            # tags it as a numbered duplicate — see test_dup_nodes).
            self.assertIn('(module', saved['node'].resp_body)
            self.assertEqual(saved['node'].title, dlg.node.title)
        finally:
            dlg.destroy()
            settle()


if __name__ == '__main__':
    unittest.main()
