"""Manage fuzzer-scan: fuzz subdomains (FUZZ.example.com), directories
(example.com/FUZZ) or both (FUZZ1.example.com/FUZZ2), each with its own wordlist
box side by side and its own Load button under it."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class ValuesTest(unittest.TestCase):
    def test_targets_keep_order_and_never_end_up_empty(self):
        self.assertEqual(R.fuzz_targets_value(['directory', 'subdomain']),
                         ('subdomain', 'directory'))
        self.assertEqual(R.fuzz_targets_value(['directory', 'x']), ('directory',))
        for nothing in (None, [], ['x']):
            self.assertEqual(R.fuzz_targets_value(nothing), ('subdomain', 'directory'))

    def test_subdomain_wordlist_parsing(self):
        self.assertEqual(R.fuzz_subdomains_from_text('# c\n Api.\n\napi\n.dev\n'),
                         ('api', 'dev'))
        self.assertEqual(R.fuzz_subdomains_from_text('  \n#x'), R.SUBDOMAIN_WORDLIST)
        self.assertEqual(R.fuzz_subdomains_from_text(R.DEFAULT_SUBDOMAIN_WORDLIST),
                         R.SUBDOMAIN_WORDLIST)

    def test_defaults_fuzz_both(self):
        self.assertEqual(R.DEFAULT_SETTINGS['fuzz_targets'], ['subdomain', 'directory'])
        self.assertEqual(R.DEFAULT_SETTINGS['fuzz_sub_wordlist'], '')


class _Offline(R.scan):
    """The Fuzzing run with no network: records what each step would do."""
    def __init__(self, **kw):
        super().__init__(mode='Normal', scan_type='fuzzing',
                         on_subdomain=self.found.append, **kw)
        self.running = True
        self.dir_fuzzed = False

    found = None

    def _capture_http(self, node, url):
        node.resp_status = 200

    def _throttle(self):
        pass

    def _maybe_prompt_auth(self, *_a):
        return False

    def _learn_soft404(self, _t):
        pass

    def _probe_api_endpoints(self, domain, target):
        self.dir_fuzzed = True

    def _enumerate_subdomains_crtsh(self):
        pass


class RunTest(unittest.TestCase):
    def _run(self, targets, words=('api', 'dev')):
        _Offline.found = []
        sc = _Offline(fuzz_targets=targets, fuzz_sub_words=words)
        sc.base_domain = 'example.test'
        tried = []
        import socket
        real = socket.getaddrinfo

        def fake(host, *_a, **_k):
            tried.append(host)
            return [None]
        socket.getaddrinfo = fake
        try:
            sc._run_fuzz('http://example.test/')
        finally:
            socket.getaddrinfo = real
        return sc, tried

    def test_both(self):
        sc, tried = self._run(['subdomain', 'directory'])
        self.assertTrue(sc.dir_fuzzed)
        self.assertEqual(tried, ['api.example.test', 'dev.example.test'])

    def test_subdomain_only_skips_the_paths(self):
        sc, tried = self._run(['subdomain'])
        self.assertFalse(sc.dir_fuzzed)
        self.assertEqual(tried, ['api.example.test', 'dev.example.test'])

    def test_directory_only_never_looks_for_subdomains(self):
        sc, tried = self._run(['directory'])
        self.assertTrue(sc.dir_fuzzed)
        self.assertEqual(tried, [])
        self.assertFalse(sc.subdomain_discovery)

    def test_no_user_list_keeps_the_modes_slice_of_the_default(self):
        _sc, tried = self._run(['subdomain'], words=None)
        self.assertEqual(len(tried), R.SUBDOMAIN_BRUTE_N['Normal'])


@unittest.skipIf(_root is None, 'no display')
class DialogTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.d = None

    def tearDown(self):
        if self.d is not None:
            self.d.destroy()
        self.top.destroy()
        settle()

    def _dialog(self, **settings):
        self.d = R.FuzzerScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def test_two_boxes_side_by_side_of_equal_width(self):
        d = self._dialog()
        d.deiconify()
        d.update()
        sub, dirs = d._fz_sub_txt.master, d._fz_txt.master
        self.assertLess(sub.winfo_rootx(), dirs.winfo_rootx())
        self.assertEqual(sub.winfo_rooty(), dirs.winfo_rooty())
        self.assertEqual(sub.winfo_height(), dirs.winfo_height())
        self.assertLessEqual(abs(sub.winfo_width() - dirs.winfo_width()), 2)

    def test_each_load_button_sits_under_its_box_and_matches_its_width(self):
        d = self._dialog()
        d.deiconify()
        d.update()
        for box, btn, text in ((d._fz_sub_txt, d._fz_sub_load, 'Load subdomain wordlist…'),
                               (d._fz_txt, d._fz_dir_load, 'Load directory wordlist…')):
            self.assertEqual(btn.cget('text'), text)
            self.assertEqual(btn.winfo_rootx(), box.master.winfo_rootx())
            self.assertEqual(btn.winfo_width(), box.master.winfo_width())
            self.assertGreater(btn.winfo_rooty(), box.master.winfo_rooty())
            self.assertTrue(btn.winfo_ismapped())

    def test_each_load_button_fills_only_its_box(self):
        d = self._dialog()
        d.run_child_dialog = lambda *a, **k: __file__
        words = d._fz_txt.get('1.0', 'end')
        d._fz_sub_load.invoke()
        self.assertIn('test_each_load_button', d._fz_sub_txt.get('1.0', 'end'))
        self.assertEqual(d._fz_txt.get('1.0', 'end'), words)

    def test_defaults_show_the_built_in_lists_and_store_nothing(self):
        d = self._dialog()
        self.assertIn('www', d._fz_sub_txt.get('1.0', 'end'))
        got = d._gather()
        self.assertEqual((got['fuzz_wordlist'], got['fuzz_sub_wordlist']), ('', ''))
        self.assertEqual(got['fuzz_targets'], ['subdomain', 'directory'])

    def test_saved_values_show_and_gather(self):
        d = self._dialog(fuzz_targets=['subdomain'], fuzz_sub_wordlist='mine')
        got = d._gather()
        self.assertEqual((got['fuzz_targets'], got['fuzz_sub_wordlist']),
                         (['subdomain'], 'mine'))
        self.assertEqual(str(d._fz_txt.cget('state')), 'disabled')
        self.assertEqual(str(d._fz_dir_load.cget('state')), 'disabled')

    def test_subfolders_sit_under_the_directory_load_button(self):
        d = self._dialog()
        d.deiconify()
        d.update()
        self.assertEqual(d._fz_depth_lbl.winfo_rootx(), d._fz_dir_load.winfo_rootx())
        self.assertGreater(d._fz_depth_lbl.winfo_rooty(), d._fz_dir_load.winfo_rooty())
        self.assertTrue(d._fz_depth.winfo_ismapped())

    def _labels(self, d):
        out = {}

        def walk(w):
            for c in w.winfo_children():
                if c.winfo_class() == 'Label':
                    out[c.cget('text')] = c
                walk(c)
        walk(d)
        return out

    def test_delay_shares_the_subfolders_line_under_the_subdomain_button(self):
        d = self._dialog()
        d.deiconify()
        d.update()
        delay = self._labels(d)['Delay (s):']
        self.assertEqual(delay.winfo_rooty(), d._fz_depth_lbl.winfo_rooty())
        self.assertEqual(delay.winfo_rootx(), d._fz_sub_load.winfo_rootx())
        self.assertEqual(self._labels(d)['Mode:'].master.grid_size(), (2, 2))

    def test_no_url_pattern_label(self):
        texts = ' '.join(self._labels(self._dialog()))
        self.assertNotIn('example.com', texts)

    def test_subfolders_greyed_without_directory(self):
        d = self._dialog(fuzz_targets=['subdomain'])
        self.assertEqual(str(d._fz_depth.cget('state')), 'disabled')
        d._fz_target_vars['directory'].set(True)
        d._toggle_target('directory')
        self.assertEqual(str(d._fz_depth.cget('state')), 'normal')

    def test_unticking_greys_its_box_and_the_last_one_stays_ticked(self):
        d = self._dialog()
        d._fz_target_vars['subdomain'].set(False)
        d._toggle_target('subdomain')
        self.assertEqual(str(d._fz_sub_txt.cget('state')), 'disabled')
        d._fz_target_vars['directory'].set(False)
        d._toggle_target('directory')
        self.assertTrue(d._fz_target_vars['directory'].get())
        self.assertEqual(d._gather()['fuzz_targets'], ['directory'])


if __name__ == '__main__':
    unittest.main()
