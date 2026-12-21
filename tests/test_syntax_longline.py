"""Syntax painting bounds Tk tags on very long lines (the History freeze: a
minified 197 KB one-line CSS body took 105 s to paint, 59 s to delete). Only
the first _SYN_MAX_COL columns of each line get colour tags."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()


@unittest.skipIf(_root is None, "no display")
class LongLinePaint(unittest.TestCase):
    def setUp(self):
        self.head = R.Text95(_root)
        self.head.set_content('HTTP/1.1 200 OK\nContent-Type: text/css\n')
        self.txt = R.Text95(_root)
        R.attach_syntax(self.txt, 'body', head=self.head)

    def tearDown(self):
        self.txt.destroy()
        self.head.destroy()
        settle()

    def _tag_cols(self):
        cols = []
        for name in self.txt._syn['painted']:
            r = self.txt.tag_ranges(name)
            cols += [int(str(i).split('.')[1]) for i in r]
        return cols

    def test_minified_line_is_fast_and_bounded(self):
        css = ''.join('.c%d{color:#%06x;margin:%dpx}' % (i, i, i % 9)
                      for i in range(8000))          # ~200 KB, one line
        self.txt.insert('1.0', css)
        t = time.time()
        R._syn_paint(self.txt)
        _root.update()
        self.txt.delete('1.0', 'end')
        _root.update()
        self.assertLess(time.time() - t, 3.0)

    def test_tags_stay_in_prefix(self):
        line = ''.join('.a%d{color:red}' % i for i in range(2000))
        self.txt.insert('1.0', line + '\n.b{color:blue}\n')
        R._syn_paint(self.txt)
        cols = self._tag_cols()
        self.assertTrue(cols)                         # still coloured
        self.assertLessEqual(max(cols), R._SYN_MAX_COL)


if __name__ == '__main__':
    unittest.main()
