"""RowsSearchController — Options ▾ ▸ Search over a table's rows (the Fuzzer
results, History, Collaborator, Site Structure, Tips). Search all looks in every
row's full content (e.g. a result's sent request AND response), Search in the
selected rows only; ◀ ▶ walk each hit inside the shown boxes before moving to
the next matching row. Pure/stubbed, no Tk needed.
"""
import unittest

from _bootstrap import mitmagick

Ctl = mitmagick.RowsSearchController


class _FakeText:
    """Stand-in for the TextSearchController over the detail boxes: `hits`
    says how many hits the shown row has."""
    def __init__(self, hits):
        self.hits = hits
        self.q = None
        self.cleared = 0
        self.steps = []
        self.row = None

    def search(self, q):
        self.q = q
        self.steps = []
        return self.hits.get(self.row, 0)

    def step(self, d):
        self.steps.append(d)

    def clear(self):
        self.q = None
        self.cleared += 1


# (shown, status, length, raw_response, raw_req)
RESULTS = {
    '0': ("p1", 200, 1688, "normal body", "GET / HTTP/1.1\ncookie=aaa"),
    '1': ("p2", 200, 2038, "flag picoCTF{a} picoCTF{b}", "GET / HTTP/1.1"),
    '2': ("p3", 200, 2038, "nothing", "GET / HTTP/1.1\ncookie=PICOCTF"),
}


def _make(rows=('0', '1', '2'), hits=None):
    landed = []
    ft = _FakeText(hits or {'1': 2, '2': 1})

    def select(r):
        landed.append(r)
        ft.row = r
    ctl = Ctl(lambda: list(rows), lambda r: RESULTS[r][3] + RESULTS[r][4],
              select, ft)
    return ctl, landed, ft


class RowsSearch(unittest.TestCase):
    def test_search_all_covers_request_and_response(self):
        ctl, landed, ft = _make()
        self.assertEqual(ctl.search('picoctf'), 2)     # rows 1 and 2
        self.assertEqual(landed[-1], '1')
        self.assertEqual(ft.q, 'picoctf')

    def test_search_selected_rows_only(self):
        ctl, landed, _ = _make(rows=('2',))
        self.assertEqual(ctl.search('picoctf'), 1)
        self.assertEqual(landed, ['2'])

    def test_steps_through_hits_in_a_row_then_next_row(self):
        ctl, landed, ft = _make()
        ctl.search('picoctf')                          # row 1, hit 0 of 2
        ctl.step(1)                                    # row 1, hit 1
        self.assertEqual((landed[-1], ft.steps), ('1', [1]))
        ctl.step(1)                                    # → row 2
        self.assertEqual(landed[-1], '2')
        ctl.step(1)                                    # wraps → row 1
        self.assertEqual(landed[-1], '1')
        ctl.step(-1)                                   # back → row 2, last hit
        self.assertEqual(landed[-1], '2')

    def test_back_into_a_row_lands_on_its_last_hit(self):
        ctl, landed, ft = _make()
        ctl.search('picoctf')
        ctl.step(1)
        ctl.step(1)                                    # row 2
        ctl.step(-1)                                   # row 1, its last hit
        self.assertEqual(landed[-1], '1')
        self.assertEqual(ft.steps, [1])                # 0 → 1 (= last)

    def test_no_match_clears_highlight(self):
        ctl, landed, ft = _make()
        self.assertEqual(ctl.search('absent'), 0)
        self.assertEqual(landed, [])
        self.assertGreaterEqual(ft.cleared, 1)

    def test_empty_query_matches_nothing(self):
        ctl, _, _ = _make()
        self.assertEqual(ctl.search(''), 0)

    def test_rehighlight_does_not_move_selection(self):
        ctl, landed, ft = _make()
        ctl.search('picoctf')
        ctl.step(1)
        n_sel = len(landed)
        ctl.rehighlight()                              # boxes reloaded
        self.assertEqual(len(landed), n_sel)
        self.assertEqual(ft.q, 'picoctf')
        self.assertEqual(ft.steps, [1])                # back on hit 1

    def test_bad_row_is_skipped(self):
        ctl = Ctl(lambda: ['x', '1'],
                  lambda r: RESULTS[r][3], lambda r: None)
        self.assertEqual(ctl.search('picoctf'), 1)


if __name__ == '__main__':
    unittest.main()
