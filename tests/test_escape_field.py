"""Esc deselects the focused text box / line: no caret, no typing, until the user
selects it again — in every window, whatever the widget."""
import time
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root, settle

_root = root()


def _pump(w, secs=0.2):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.01)


def _key(w, keysym):
    """A key goes to whatever has the focus, like a real press."""
    target = w.focus_get()
    target.event_generate('<KeyPress-%s>' % keysym)
    if target.winfo_exists():
        target.event_generate('<KeyRelease-%s>' % keysym)


@unittest.skipIf(_root is None, 'no display')
class EscapeField(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        R.gui(types.SimpleNamespace(root=_root))     # installs it, as the app does

    def setUp(self):
        self.addCleanup(settle)

    def _top(self):
        top = tk.Toplevel(_root)
        self.addCleanup(lambda: top.winfo_exists() and top.destroy())
        return top

    def _focus(self, w):
        _pump(w)
        w.focus_force()
        _pump(w, 0.1)
        self.assertIs(w.focus_get(), w)

    def _click(self, w):
        w.event_generate('<Enter>')
        w.event_generate('<Button-1>', x=4, y=4)
        w.event_generate('<ButtonRelease-1>', x=4, y=4)
        _pump(w, 0.1)

    def test_every_kind_of_field(self):
        top = self._top()
        ws = [R.Entry95(top), R.EditText95(top, height=2), R.Text95(top, height=2),
              tk.Spinbox(top), tk.Entry(top), tk.Text(top, height=2),
              R.ttk.Entry(top), R.ttk.Combobox(top), R.Entry95(top, state='readonly')]
        for w in ws:
            w.pack()
        for w in ws:
            with self.subTest(w):
                self._focus(w)
                _key(top, 'Escape')
                _pump(top, 0.1)
                self.assertIs(top.focus_get(), top)      # no field has the caret

    def test_typing_after_escape_changes_nothing_until_selected_again(self):
        top = self._top()
        for w, get in ((R.Entry95(top), lambda w: w.get()),
                       (R.EditText95(top, height=2), lambda w: w.get('1.0', 'end-1c'))):
            w.pack()
            with self.subTest(w):
                self._focus(w)
                _key(top, 'a')
                self.assertEqual(get(w), 'a')
                _key(top, 'Escape')
                _pump(top, 0.1)
                _key(top, 'b')
                self.assertEqual(get(w), 'a')
                self._click(w)
                self.assertIs(top.focus_get(), w)
                _key(top, 'c')
                self.assertEqual(sorted(get(w)), ['a', 'c'])

    def test_highlight_is_cleared_and_text_kept(self):
        top = self._top()
        e, t = R.Entry95(top), R.EditText95(top, height=2)
        e.pack(); t.pack()
        e.insert(0, 'hello'); e.selection_range(0, 'end')
        self._focus(e); _key(top, 'Escape')
        self.assertFalse(e.selection_present())
        self.assertEqual(e.get(), 'hello')
        t.set_content('hello'); t.tag_add('sel', '1.0', 'end')
        self._focus(t); _key(top, 'Escape')
        self.assertEqual(t.tag_ranges('sel'), ())
        self.assertEqual(t.get('1.0', 'end-1c'), 'hello')

    def test_popup_first_escape_leaves_the_field_second_closes(self):
        d = R._CodecDialog(_root, 'base64', False)
        self.addCleanup(lambda: d.winfo_exists() and d.destroy())
        self._focus(d.inp)
        _key(d, 'Escape')
        _pump(d, 0.1)
        self.assertTrue(d.winfo_exists())
        self.assertIs(d.focus_get(), d)
        _key(d, 'Escape')
        _pump(_root, 0.1)
        self.assertFalse(d.winfo_exists())

    def test_one_field_prompt_still_cancels(self):
        d = R._TextPrompt(_root, 'T', 'Name:', 'x')
        self.addCleanup(lambda: d.winfo_exists() and d.destroy())
        self._focus(d.entry)
        _key(d, 'Escape')
        _pump(_root, 0.1)
        self.assertFalse(d.winfo_exists())

    def test_table_window_clears_table_and_leaves_the_field(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, on_save_node=None, on_repeat_node=None,
            on_fuzz_node=None, _import_har=lambda: None, _export_har=lambda: None)
        w = R.ProxyHistoryDialog(_root, panel)
        self.addCleanup(w.destroy)
        w.tree.insert('', 'end', iid='r', values=['x'] * len(w.tree['columns']))
        w.tree.selection_set('r')
        self._focus(w.resp_body_txt)
        _key(w, 'Escape')
        _pump(w, 0.1)
        self.assertEqual(w.tree.selection(), ())
        self.assertIs(w.focus_get(), w)

    def test_web_shell_terminal_even_while_busy(self):
        ev = types.SimpleNamespace(state=0, keysym='Escape', char='\x1b')
        self.assertIsNone(R.WebShellDialog._guard_key(
            types.SimpleNamespace(_busy=True), ev))


if __name__ == '__main__':
    unittest.main()
