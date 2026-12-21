"""Proxy History popup: several column sorts at once — the first clicked is the
primary key, later ones break its ties; each cycles asc → desc → off."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _rec(i, method, status, url):
    return {'id': i, 'source': 'proxy', 'method': method, 'status': status,
            'url': url, 'req_size': 0, 'resp_size': 0}


@unittest.skipIf(_root is None, 'no display')
class HistoryMultiSort(unittest.TestCase):
    def setUp(self):
        hist = [_rec(1, 'POST', 200, 'http://a/1'), _rec(2, 'GET', 404, 'http://a/2'),
                _rec(3, 'GET', 200, 'http://a/3'), _rec(4, 'POST', 404, 'http://a/4'),
                _rec(5, 'GET', 200, 'http://a/5')]
        panel = types.SimpleNamespace(history=hist, _history_win=None)
        self.win = R.ProxyHistoryDialog(_root, panel)
        self.win.update()

    def tearDown(self):
        self.win.destroy()
        settle()

    def ids(self):
        return [int(i) for i in self.win.tree.get_children()]

    def test_two_columns_combine(self):
        w = self.win
        w._on_sort('method')                      # GET first
        w._on_sort('status')                      # then by code, ascending
        self.assertEqual(self.ids(), [3, 5, 2, 1, 4])
        self.assertTrue(w.tree.heading('method', 'text').endswith('▲1'))
        self.assertTrue(w.tree.heading('status', 'text').endswith('▲2'))
        w._on_sort('status')                      # code descending
        self.assertEqual(self.ids(), [2, 3, 5, 4, 1])
        self.assertTrue(w.tree.heading('status', 'text').endswith('▼2'))
        w._on_sort('status')                      # code off: method only
        self.assertEqual(self.ids(), [2, 3, 5, 1, 4])
        self.assertTrue(w.tree.heading('method', 'text').endswith(' ▲'))
        self.assertEqual(w.tree.heading('status', 'text'), 'Code')

    def test_removing_primary_promotes_the_next(self):
        w = self.win
        w._on_sort('method')
        w._on_sort('status')
        w._on_sort('method'); w._on_sort('method')   # method desc, then off
        self.assertEqual(w._sorts, [('status', 1)])
        self.assertEqual(self.ids(), [1, 3, 5, 2, 4])


if __name__ == '__main__':
    unittest.main()
