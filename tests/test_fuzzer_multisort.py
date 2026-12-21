"""Fuzzer results table: several column sorts at once (like the History popup),
and every sortable column — in both tables, in every style — is wide enough
for its title plus the sort mark (' ▼9'), Payload / URL giving up the rest."""
import types
import unittest
from tkinter import font as tkfont, ttk

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzerMultiSort(unittest.TestCase):
    ROWS = [  # num, status, req_size, resp_size, time, payload
        ('1', '200', '0', '10', '5', 'a'), ('2', '404', '0', '10', '9', 'b'),
        ('3', '200', '0', '30', '1', 'c'), ('4', '404', '0', '20', '9', 'd'),
        ('5', '200', '0', '10', '7', 'e')]

    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        for i, row in enumerate(self.ROWS):
            self.d.results_tv.insert('', 'end', iid=str(i), values=row)
        self.d.update()

    def tearDown(self):
        R.restyle_app(_root, 'Classic')
        self.d.destroy()
        settle()

    def nums(self):
        tv = self.d.results_tv
        return [tv.set(i, 'num') for i in tv.get_children()]

    def test_two_columns_combine(self):
        d, tv = self.d, self.d.results_tv
        d._on_result_sort('status')
        d._on_result_sort('resp_size')
        self.assertEqual(self.nums(), ['1', '5', '3', '2', '4'])
        self.assertTrue(tv.heading('status', 'text').endswith('▲1'))
        self.assertTrue(tv.heading('resp_size', 'text').endswith('▲2'))
        d._on_result_sort('resp_size')              # resp size descending
        self.assertEqual(self.nums(), ['3', '1', '5', '4', '2'])
        d._on_result_sort('resp_size')              # resp size off
        self.assertEqual(self.nums(), ['1', '3', '5', '2', '4'])
        self.assertEqual(tv.heading('resp_size', 'text'), 'Resp. Size')
        self.assertTrue(tv.heading('status', 'text').endswith(' ▲'))
        d._on_result_sort('status'); d._on_result_sort('status')   # all off
        self.assertEqual(self.nums(), ['1', '2', '3', '4', '5'])

    def test_sizes_measure_header_and_body_like_history(self):
        # (req-header, resp-header, req-body, resp-body) bytes.
        raw_req = 'POST /x HTTP/1.1\r\nHost: a\r\n\r\nabcd'
        raw_resp = 'HTTP/1.1 200 OK\r\nX: 1\r\n\r\nhello!!'
        self.assertEqual(R.FuzzerDialog._body_sizes(raw_req, raw_resp),
                         (24, 20, 4, 7))
        self.assertEqual(R.FuzzerDialog._body_sizes('', ''), (0, 0, 0, 0))

    def test_time_wider_than_before_payload_fills(self):
        tv = self.d.results_tv
        self.assertGreaterEqual(int(tv.column('time', 'width')), 100)
        self.d.geometry('1200x800'); self.d.update()
        total = sum(int(tv.column(c, 'width')) for c in tv['columns'])
        pay = int(tv.column('payload', 'width'))
        # Payload fills the remaining pane width exactly, unless it hit its
        # minimum (then the extra columns overflow onto the horizontal scrollbar).
        self.assertTrue(abs(tv.winfo_width() - total) <= 4
                        or pay == self.d._PAY_MIN, (tv.winfo_width(), total, pay))

    def test_marks_fit_in_every_style(self):
        hist = R.ProxyHistoryDialog(
            _root, types.SimpleNamespace(history=[], _history_win=None))
        self.addCleanup(hist.destroy)
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            self.d.update(); hist.update()
            fn = (ttk.Style(_root).lookup('Treeview.Heading', 'font')
                  or 'TkHeadingFont')
            f = tkfont.Font(root=_root, font=fn)
            for tv, cols, flex in (
                    (self.d.results_tv, self.d._RES_COLS, 'payload'),
                    (hist.tree, [c[:3] for c in hist._COLS], 'url')):
                for cid, txt, _w in cols:
                    if cid == flex:
                        continue
                    self.assertGreaterEqual(int(tv.column(cid, 'width')),
                                            f.measure(txt + ' ▼9') + 8,
                                            f'{style}: {cid}')


if __name__ == '__main__':
    unittest.main()
