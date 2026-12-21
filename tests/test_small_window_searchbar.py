"""On a small window (¼ screen and less) the action row and the Options ▾
button stay fully visible; the text boxes give up the height. (The inline
Search bars this once also covered moved into Options ▾ ▸ Search.)"""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from test_repeater_sash import _node

_root = _tk_root()


def _pump(w, secs=0.35):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.01)


def _fully_visible(win, w):
    return (w.winfo_ismapped() and w.winfo_height() >= w.winfo_reqheight()
            and w.winfo_rooty() + w.winfo_height()
            <= win.winfo_rooty() + win.winfo_height())


@unittest.skipIf(_root is None, 'no display for Tk')
class SmallWindowKeepsControls(unittest.TestCase):
    HEIGHTS = (510, 400, 350)

    def tearDown(self):
        settle()

    def test_repeater(self):
        d = R.RequestEditorDialog(_root, _node())
        self.addCleanup(d.destroy)
        d.minsize(1, 1)
        for h in self.HEIGHTS:
            d.geometry('960x%d' % h)
            _pump(d)
            self.assertTrue(_fully_visible(d, d.send_btn), h)

    def test_proxy_panel(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        pp = R.ProxyPanel(top, controller=None)
        pp.pack(fill='both', expand=True)
        top.minsize(1, 1)
        for h in self.HEIGHTS:
            top.geometry('960x%d' % h)
            _pump(top)
            self.assertTrue(_fully_visible(top, pp._codec_btn), h)


if __name__ == '__main__':
    unittest.main()
