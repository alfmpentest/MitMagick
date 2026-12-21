"""ProgressPopup widget (progresspopup.py): log box + progress bar + status,
used by the import/export ops. No checkbox and no Close button any more: it
ALWAYS closes itself shortly after the op ends (success OR failure); errors are
reported by the caller in a separate warning popup.

  • construct → state 'working', no Checkbutton / Close button, auto_close True;
  • log(msg, advance) appends a line and advances the bar;
  • finish(ok=True) → state 'ok' at once, window closes (scheduled via after);
  • fail(exc) → state 'fail' at once, window closes too;
  • close() is idempotent; calls after close are no-ops; WM-close closes."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class ProgressPopupTest(unittest.TestCase):
    def setUp(self):
        self.pops = []
        # A MAPPED parent (like the app's main window): the popup is transient to
        # it and stays unmapped under the withdrawn test root, so the bar has no
        # width to draw into there.
        self.parent = R.tk.Toplevel(_root)
        self.parent.geometry('600x400')
        self.parent.update()

    def tearDown(self):
        for p in self.pops:
            p.close()
        self.parent.destroy()
        settle()

    def _pop(self, **kw):
        p = R.ProgressPopup(self.parent, title='Export HAR', expected_steps=4,
                            **kw)
        self.pops.append(p)
        p.win.update()
        return p

    def _alive(self, p):
        try:
            return bool(p.win.winfo_exists())
        except Exception:
            return False

    def _closes(self, p, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end and not p._closed:
            self.parent.update()
            time.sleep(0.01)
        return p._closed and not self._alive(p)

    def _widgets(self, p, cls):
        out = []

        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, cls):
                    out.append(ch)
                walk(ch)
        walk(p.win)
        return out

    def test_initial_state(self):
        p = self._pop()
        self.assertEqual(p.state, 'working')
        self.assertEqual(str(p.win.title()), 'Export HAR')
        self.assertEqual(self._widgets(p, R.tk.Checkbutton), [])
        self.assertFalse(hasattr(p, 'close_btn'))
        self.assertFalse(hasattr(p, '_auto_var'))
        texts = [str(b.cget('text')).strip() for b in self._widgets(p, R.tk.Button)]
        self.assertNotIn('Close', texts)
        self.assertIs(p.auto_close, True)

    def test_log_advances_bar(self):
        p = self._pop()
        p.log('reading entries', advance=1)
        p.win.update()
        n1 = len(p.bar.find_all())
        p.log('writing file', advance=2)
        p.win.update()
        self.assertEqual(p._steps, 3)
        self.assertGreater(len(p.bar.find_all()), n1)
        text = p.text.get('1.0', 'end-1c')
        self.assertIn('reading entries', text)
        self.assertIn('writing file', text)

    def test_finish_ok_always_closes(self):
        p = self._pop()
        p.finish(ok=True, msg='Exported 3 transactions.')
        self.assertEqual(p.state, 'ok')                  # set synchronously
        self.assertTrue(self._closes(p))
        self.assertIn('Exported 3 transactions.', p.lines[-1])

    def test_fail_always_closes(self):
        p = self._pop()
        try:
            raise ValueError('bad HAR')
        except ValueError as e:
            p.fail(e)
        self.assertEqual(p.state, 'fail')
        self.assertTrue(self._closes(p))

    def test_close_idempotent_and_post_close_noops(self):
        p = self._pop()
        p.close()
        p.close()
        self.assertFalse(self._alive(p))
        p.log('late line')                               # no crash
        p.set_status('late')
        p.finish(ok=True)
        p.fail(RuntimeError('late'))
        self.parent.update()
        self.assertEqual(p.state, 'working')             # nothing changed

    def test_wm_close(self):
        p = self._pop()
        p._on_close()
        self.assertFalse(self._alive(p))


if __name__ == '__main__':
    unittest.main()
