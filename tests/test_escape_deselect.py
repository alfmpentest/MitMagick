"""Esc clears the selection in the Fuzzer results, Proxy History and
Collaborator tables — every selected row — whether the table or another box
in the same window has the keyboard focus. The Node Inspector's Possible
Attack Surface list (a Listbox sharing the main window) clears on Esc too."""
import time
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root, settle
from test_repeater_sash import _node

_root = root()


def _fill(tree, n=4):
    cols = tree['columns']
    for i in range(n):
        tree.insert('', 'end', iid='r%d' % i, values=['x'] * len(cols))
    tree.selection_set(*['r%d' % i for i in range(n)])
    tree.focus('r1')


def _pump(w, secs=0.25):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.01)


def _press_escape(widget):
    _pump(widget)                  # held-back windows are placed + shown first
    widget.focus_force()
    _pump(widget, 0.1)
    widget.event_generate('<KeyPress>', keysym='Escape')
    widget.event_generate('<KeyRelease>', keysym='Escape')
    _pump(widget, 0.1)


@unittest.skipIf(_root is None, 'no display')
class EscapeDeselects(unittest.TestCase):
    def tearDown(self):
        settle()

    def check(self, win, tree, also=None):
        self.addCleanup(win.destroy)
        win.update()
        for target in (tree,) + ((also,) if also is not None else ()):
            _fill(tree) if not tree.get_children() else \
                tree.selection_set(*tree.get_children())
            self.assertEqual(len(tree.selection()), 4)
            _press_escape(target)
            self.assertEqual(tree.selection(), (), target)
            self.assertEqual(tree.focus(), '')

    def test_fuzzer_results(self):
        d = R.FuzzerDialog(_root, _node())
        _pump(d, 0.3)
        # a text box that is on screen (the result boxes sit on notebook tabs)
        box = next(b for b in (d.resp_body_txt, d.resp_txt, d.res_req_txt,
                               d.req_txt, d.body_txt) if b.winfo_ismapped())
        self.check(d, d.results_tv, also=box)

    def test_proxy_history(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, on_save_node=None, on_repeat_node=None,
            on_fuzz_node=None, _import_har=lambda: None, _export_har=lambda: None)
        w = R.ProxyHistoryDialog(_root, panel)
        self.check(w, w.tree, also=w.resp_body_txt)

    def test_collaborator(self):
        w = R.CollaboratorDialog(_root)
        self.check(w, w.tree, also=w.resp_body_txt)

    def test_attack_surface_list(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        ip = R.InfoPanel(top, None)
        ip.pack(fill='both', expand=True)
        top.update()
        lb = ip.surface_lb
        for i in range(4):
            lb.insert('end', 'surface row %d' % i)
        lb.selection_set(0, 'end')
        self.assertEqual(len(lb.curselection()), 4)
        _press_escape(lb)
        self.assertEqual(lb.curselection(), ())

    def test_escape_with_nothing_selected_is_harmless(self):
        w = R.CollaboratorDialog(_root)
        self.addCleanup(w.destroy)
        w.update()
        _press_escape(w.tree)
        self.assertEqual(w.tree.selection(), ())

    # ── Esc also blanks the request/response boxes (like the Node Inspector) ──
    def _clears_boxes(self, win, tree, box, extra=()):
        """Fill `box` (and any `extra` boxes) with a sentinel, select rows, press
        Esc, and assert every box is blanked."""
        self.addCleanup(win.destroy)
        win.update()
        _fill(tree)
        for b in (box,) + tuple(extra):
            b.set_content('STALE-SENTINEL')
        _press_escape(tree)
        for b in (box,) + tuple(extra):
            self.assertEqual(b.get('1.0', 'end').strip(), '', b)

    def test_history_esc_clears_req_resp(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, on_save_node=None, on_repeat_node=None,
            on_fuzz_node=None, _import_har=lambda: None, _export_har=lambda: None)
        w = R.ProxyHistoryDialog(_root, panel)
        self._clears_boxes(w, w.tree, w.resp_head_txt,
                           extra=(w.req_head_txt, w.resp_body_txt))

    def test_collaborator_esc_clears_req_resp(self):
        w = R.CollaboratorDialog(_root)
        self._clears_boxes(w, w.tree, w.resp_head_txt,
                           extra=(w.req_head_txt, w.resp_body_txt))

    def test_fuzzer_esc_clears_req_resp(self):
        d = R.FuzzerDialog(_root, _node())
        _pump(d, 0.3)
        self._clears_boxes(d, d.results_tv, d.resp_txt,
                           extra=(d.res_req_txt,))


if __name__ == '__main__':
    unittest.main()
