"""Header-size columns (Req. Hdr / Resp. Hdr) in the Fuzzer, Proxy History and
Collaborator tables; the Node Inspector overview has no 'Sizes' line."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _hdr_cols(cols):
    return [c[0] for c in cols if c[0] in ('req_hdr', 'resp_hdr')]


class ColumnsExist(unittest.TestCase):
    def test_history_and_collaborator_have_header_size_columns(self):
        # These _COLS are class attributes, so no display is needed.
        self.assertEqual(_hdr_cols(R.ProxyHistoryDialog._COLS),
                         ['req_hdr', 'resp_hdr'])
        self.assertEqual(_hdr_cols(R.CollaboratorDialog._COLS),
                         ['req_hdr', 'resp_hdr'])

    def test_http_msg_sizes_splits_header_and_body(self):
        self.assertEqual(R.http_msg_sizes('GET / HTTP/1.1\r\nH: 1\r\n\r\nbody'),
                         (len('GET / HTTP/1.1\nH: 1'), 4))
        self.assertEqual(R.http_msg_sizes(''), (0, 0))


@unittest.skipIf(_root is None, 'no display')
class FuzzerColumns(unittest.TestCase):
    def test_fuzzer_results_have_header_size_columns(self):
        d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.addCleanup(settle)
        self.addCleanup(d.destroy)
        self.assertEqual(_hdr_cols(d._RES_COLS), ['req_hdr', 'resp_hdr'])
        self.assertIn('req_hdr', d.results_tv['columns'])
        self.assertIn('resp_hdr', d.results_tv['columns'])


@unittest.skipIf(_root is None, 'no display')
class OverviewHasNoSizesLine(unittest.TestCase):
    def test_no_sizes_field(self):
        top = tk.Toplevel(_root)
        self.addCleanup(settle)
        self.addCleanup(top.destroy)
        ip = R.InfoPanel(top, None)
        self.assertNotIn('sizes', ip.ov_vars)

        def walk(w):
            yield w
            for c in w.winfo_children():
                yield from walk(c)
        labels = [w.cget('text') for w in walk(ip) if w.winfo_class() == 'Label']
        self.assertNotIn('Sizes:', labels)


if __name__ == '__main__':
    unittest.main()
