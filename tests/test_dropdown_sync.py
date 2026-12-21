"""A styled_dropdown repaints its button when its var is set PROGRAMMATICALLY,
not only on a user pick — so Encode/Decode's Detect, which selects the matched
coding by setting the var, visibly moves the Coding dropdown to that value."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()


@unittest.skipIf(_root is None, 'no display')
class DropdownSync(unittest.TestCase):
    def setUp(self):
        self.top = R.tk.Toplevel(_root)

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_var_set_updates_button_text(self):
        var = R.tk.StringVar(value='alpha')
        b = R.styled_dropdown(self.top, var, ['alpha', 'beta', 'gamma'], width=10)
        self.assertIn('alpha', b.cget('text'))
        var.set('gamma')                      # programmatic (not a user pick)
        settle()
        self.assertIn('gamma', b.cget('text'))
        self.assertNotIn('alpha', b.cget('text'))

    def test_command_not_fired_on_programmatic_set(self):
        calls = []
        var = R.tk.StringVar(value='a')
        R.styled_dropdown(self.top, var, ['a', 'b'], width=6,
                          command=lambda v: calls.append(v))
        var.set('b')
        settle()
        self.assertEqual(calls, [])           # trace repaints text only


@unittest.skipIf(_root is None, 'no display')
class CodecDetect(unittest.TestCase):
    def setUp(self):
        self.dlg = R._CodecDialog(_root, 'base64', False)

    def tearDown(self):
        self.dlg.destroy()
        settle()

    def _coding_btn(self):
        # The Coding dropdown is the styled_dropdown bound to _kindlabel.
        for w in self._walk(self.dlg):
            if getattr(w, '_dd_var', None) is self.dlg._kindlabel:
                return w
        self.fail('coding dropdown not found')

    def _walk(self, w):
        yield w
        for c in w.winfo_children():
            yield from self._walk(c)

    def test_detect_moves_coding_dropdown(self):
        token = ('eyJ2ZXJ5X2F1dGgiOiJzbmlja2VyZG9vZGxlIn0.auoQNg.'
                 'VmHVsqkuXSvr6QKkBeV23bW4MOo')
        self.dlg.inp.set_content(token)
        self.dlg._detect()
        settle()
        self.assertEqual(self.dlg._kindlabel.get(), 'Flask cookie')
        self.assertIn('Flask cookie', self._coding_btn().cget('text'))


if __name__ == '__main__':
    unittest.main()
