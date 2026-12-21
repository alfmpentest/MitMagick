"""Manage fuzzer-scan: Subfolders × Extensions. Depth 2 with .phps must test /a,
/a.phps, /a/b and /a/b.phps for every word, all of them, and depth 1 with no
extension must stay the scan it always was."""
import http.server
import threading
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class PathGenerationTest(unittest.TestCase):
    def test_the_requested_example(self):
        self.assertEqual(
            list(R.fuzz_paths(('a', 'b'), 2, ('.phps',))),
            ['/a', '/a.phps', '/b', '/b.phps',
             '/a/a', '/a/a.phps', '/a/b', '/a/b.phps',
             '/b/a', '/b/a.phps', '/b/b', '/b/b.phps'])

    def test_defaults_are_the_plain_wordlist(self):
        self.assertEqual(list(R.fuzz_paths(('a', 'b'))), ['/a', '/b'])

    def test_shallowest_paths_come_first(self):
        depths = [p.count('/') for p in R.fuzz_paths(('a', 'b', 'c'), 3)]
        self.assertEqual(depths, sorted(depths))

    def test_slashes_in_words_do_not_double_up(self):
        self.assertEqual(list(R.fuzz_paths(('admin/', '/admin', ''), 2)),
                         ['/admin', '/admin/admin'])

    def test_count_matches_the_generator(self):
        for words, depth, exts in ((('a', 'b', 'c'), 3, ('.x', '.y')),
                                   (('a/', 'a', 'b'), 2, ()), (('a',), 1, ('.x',))):
            self.assertEqual(R.fuzz_path_count(words, depth, exts),
                             len(list(R.fuzz_paths(words, depth, exts))))

    def test_generation_is_lazy(self):
        paths = R.fuzz_paths(tuple(map(str, range(1000))), 5, ('.x',))
        self.assertEqual(next(paths), '/0')

    def test_value_cleaning(self):
        self.assertEqual(R.fuzz_depth_value('3'), 3)
        for bad, want in (('', 1), ('x', 1), (None, 1), (0, 1), (99, R.FUZZ_MAX_DEPTH)):
            self.assertEqual(R.fuzz_depth_value(bad), want)
        self.assertEqual(R.fuzz_exts_value(['.zip', '.gone', '.php']), ('.php', '.zip'))
        self.assertEqual(R.fuzz_exts_value(None), ())

    def test_phps_is_offered_without_changing_the_mode_tiers(self):
        self.assertIn('.phps', R.FUZZ_EXTENSIONS)
        self.assertNotIn('.phps', R.FUZZ_EXTENSIONS[:R.FUZZ_EXT_MED])
        self.assertEqual(len(R.FUZZ_EXTENSIONS), len(set(R.FUZZ_EXTENSIONS)))


class _Offline(R.scan):
    """The fuzz pass with its real probe path, answering 404 without any network."""
    def __init__(self, **kw):
        super().__init__(mode='Normal', scan_type='fuzzing', **kw)
        self.running = True
        self.requested = []

    def _capture_http(self, node, url):
        self.requested.append(url.replace('http://t.test', ''))
        node.resp_status = 404

    def _throttle(self):
        pass

    def _base_is_live(self, _url):
        return False


class BudgetTest(unittest.TestCase):
    WORDS = tuple('w%03d' % i for i in range(90))

    def _run(self, **kw):
        sc = _Offline(fuzz_words=self.WORDS, **kw)
        sc._probe_api_endpoints('t.test', 'http://t.test/')
        return sc, set(sc.requested)

    def test_more_combinations_than_any_old_limit_all_run(self):
        # 90 + 8100 paths × 2 = 16380, past Normal's 5000 probes and 6000 assets.
        sc, seen = self._run(fuzz_depth=2, fuzz_exts=('.phps',))
        want = set(R.fuzz_paths(self.WORDS, 2, ('.phps',)))
        self.assertGreater(len(want), 6000)
        self.assertEqual(want - seen, set())

    def test_later_steps_keep_their_share(self):
        sc, seen = self._run(fuzz_depth=2, fuzz_exts=('.phps',))
        self.assertIn('/config.phps', seen)     # stems take the chosen extension
        self.assertIn('/' + R.API_PROBE_WORDLIST[0].lstrip('/'), seen)

    def test_chosen_extensions_replace_the_modes_on_the_stems(self):
        _sc, seen = self._run(fuzz_exts=('.phps',))
        self.assertIn('/config.phps', seen)
        self.assertNotIn('/config.zip', seen)

    def test_no_extensions_keep_the_modes_on_the_stems(self):
        _sc, seen = self._run(fuzz_depth=2)
        self.assertIn('/config.zip', seen)
        self.assertNotIn('/w000.zip', seen)
        self.assertIn('/w000/w001', seen)

    def test_defaults_grow_the_limits_by_the_wordlist_and_add_no_combinations(self):
        sc = _Offline(fuzz_words=self.WORDS)
        limit = sc.max_assets
        sc._probe_api_endpoints('t.test', 'http://t.test/')
        self.assertEqual(sc.max_assets, limit + len(self.WORDS))
        seen = set(sc.requested)
        self.assertIn('/w000', seen)
        self.assertNotIn('/w000/w001', seen)
        self.assertNotIn('/w000.php', seen)

    def test_stop_ends_the_sweep_at_once(self):
        sc = _Offline(fuzz_words=self.WORDS, fuzz_depth=5)
        real = sc._capture_http

        def stop_after_some(node, url):
            real(node, url)
            if len(sc.requested) == 20:
                sc.running = False
        sc._capture_http = stop_after_some
        sc._probe_api_endpoints('t.test', 'http://t.test/')
        self.assertEqual(len(sc.requested), 20)


class _Site(R.scan):
    """The fuzz pass against a fake site: only EXISTING paths answer 200."""
    EXISTING = {'/a', '/a/b', '/a/b/c', '/a.phps'}

    def __init__(self, **kw):
        kw.setdefault('fuzz_words', ('a', 'b', 'c'))
        super().__init__(mode='Normal', scan_type='fuzzing', **kw)
        self.running = True
        self.requested = []

    def _capture_http(self, node, url):
        path = url.replace('http://t.test', '')
        self.requested.append(path)
        node.resp_status = 200 if path in self.EXISTING else 404
        node.resp_body = 'real'

    def _throttle(self):
        pass

    def _base_is_live(self, _url):
        return False

    def sweep(self):
        self._probe_api_endpoints('t.test', 'http://t.test/')
        return set(self.requested)


class SkipModeTest(unittest.TestCase):
    def test_generator_only_goes_below_paths_not_missing(self):
        gone = {'/b'}
        self.assertEqual(
            list(R.fuzz_paths(('a', 'b'), 2, ('.x',), gone.__contains__)),
            ['/a', '/a.x', '/b', '/b.x', '/a/a', '/a/a.x', '/a/b', '/a/b.x'])

    def test_generator_asks_only_after_the_path_was_yielded(self):
        order = []

        def is_missing(path):
            order.append(('asked', path))
            return True
        for path in R.fuzz_paths(('a',), 2, ('.x',), is_missing):
            order.append(('sent', path))
        self.assertEqual(order, [('sent', '/a'), ('sent', '/a.x'), ('asked', '/a')])

    def test_same_order_as_full_sweep_when_nothing_is_missing(self):
        words = ('a', 'b', 'c')
        self.assertEqual(list(R.fuzz_paths(words, 3, ('.x',), lambda _p: False)),
                         list(R.fuzz_paths(words, 3, ('.x',))))

    def test_skip_404_goes_deeper_only_under_what_exists(self):
        seen = _Site(fuzz_mode='skip404', fuzz_depth=3).sweep()
        self.assertLessEqual({'/a', '/b', '/c', '/a/a', '/a/b', '/a/c',
                              '/a/b/a', '/a/b/b', '/a/b/c'}, seen)
        for path in ('/b/a', '/c/a', '/a/a/a', '/a/c/a'):
            self.assertNotIn(path, seen, path)

    def test_full_sweep_tries_under_404s_too(self):
        seen = _Site(fuzz_mode='full', fuzz_depth=3).sweep()
        self.assertLessEqual(set(R.fuzz_paths(('a', 'b', 'c'), 3)), seen)

    def test_an_extension_hit_alone_does_not_open_a_folder(self):
        class Site(_Site):
            EXISTING = {'/a.phps'}
        seen = Site(fuzz_mode='skip404', fuzz_depth=2, fuzz_exts=('.phps',)).sweep()
        self.assertIn('/a.phps', seen)
        self.assertNotIn('/a/a', seen)

    def test_a_path_404_earlier_in_the_scan_is_still_known_missing(self):
        sc = _Site(fuzz_mode='skip404', fuzz_depth=2)
        sc._probe_get('http://t.test/b', 'http://t.test/', confirmed=False)
        self.assertNotIn('/b/a', sc.sweep())

    def test_a_catch_all_page_counts_as_missing(self):
        sc = _Site(fuzz_mode='skip404', fuzz_depth=2)
        sc.EXISTING = {'/a', '/a/b', '/b'}
        sc._is_spa_fallback = lambda node: node.url.endswith('/b') and \
            node.url.count('/') == 3
        seen = sc.sweep()
        self.assertIn('/b', seen)
        self.assertNotIn('/b/a', seen)

    def test_a_blocked_path_does_not_count_as_missing(self):
        # Unknown isn't 404: a whitelist may still allow what is below it.
        seen = _Site(fuzz_mode='skip404', fuzz_depth=2,
                     fuzz_safety=R.SafePathList('*/a', kind='whitelist'),
                     fuzz_words=('a', 'b')).sweep()
        self.assertIn('/b/a', seen)
        self.assertNotIn('/b', seen)

    def test_constructor_cleans_the_mode(self):
        self.assertEqual(R.scan(fuzz_mode='nope').fuzz_mode, 'full')
        self.assertEqual(R.fuzz_mode_value('nope'), 'skip404')
        self.assertEqual(R.DEFAULT_SETTINGS['fuzz_mode'], 'skip404')


class NothingSkippedTest(unittest.TestCase):
    """The Fuzzing scan type requests every path, unsafe-looking or not."""
    def test_every_built_in_combination_is_requested(self):
        sc = _Offline(fuzz_words=R.FUZZ_DIRS_BUILTIN, fuzz_depth=2, fuzz_exts=('.phps',))
        sc._probe_api_endpoints('t.test', 'http://t.test/')
        want = set(R.fuzz_paths(R.FUZZ_DIRS_BUILTIN, 2, ('.phps',)))
        self.assertEqual(want - set(sc.requested), set())
        for path in ('/logout', '/admin/backup', '/backup/admin.phps'):
            self.assertIn(path, sc.requested)

    def test_a_path_disclosed_earlier_is_requested_too(self):
        # Seeding it un-sent would also make the wordlist see it as a duplicate.
        sc = _Offline(fuzz_words=('logout',))
        node = sc._probe_get('http://t.test/logout', 'http://t.test/', confirmed=True)
        self.assertIsNone(node)         # 404 from the offline stub, not a seed
        self.assertEqual(sc.requested, ['/logout'])

    def test_a_hit_on_an_unsafe_looking_path_becomes_a_node(self):
        nodes = []
        sc = _Offline(on_node=nodes.append)

        def found(node, url):
            node.resp_status = 200
            node.resp_body = 'bye'
        sc._capture_http = found
        self.assertIsNotNone(
            sc._probe_get('http://t.test/logout', 'http://t.test/', confirmed=False))
        self.assertEqual([n.url for n in nodes], ['http://t.test/logout'])

    def test_the_browser_scan_type_keeps_the_guard(self):
        sc = R.scan(mode='Normal', scan_type='browser')
        sc.running = True
        calls = []
        sc._capture_http = lambda node, url: calls.append(url)
        self.assertIsNone(
            sc._probe_get('http://t.test/logout', 'http://t.test/', confirmed=False))
        node = sc._probe_get('http://t.test/logout2/logout', 'http://t.test/')
        self.assertEqual(calls, [])
        self.assertIsNotNone(node)      # surfaced un-sent, as before
        self.assertTrue(sc._is_unsafe_get('http://t.test/logout'))


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []
    commands = []
    FOUND = {'/shop/admin.phps': b'<?php source',
             '/shop/admin': b'folder listing',
             '/shop.phps': b'<?php root'}

    def handle_one_request(self):
        super().handle_one_request()
        if getattr(self, 'command', None):
            type(self).commands.append(self.command)

    def do_GET(self):
        type(self).seen.append(self.path)
        body = self.FOUND.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(body or b'nope')

    def log_message(self, *_a):
        pass


class RealServerTest(unittest.TestCase):
    def test_combinations_reach_the_wire_and_hits_become_nodes(self):
        _Handler.seen = []
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        nodes = []
        host = '127.0.0.1:%d' % srv.server_address[1]
        sc = R.scan(on_node=nodes.append, mode='Normal', scan_type='fuzzing',
                    fuzz_words=('shop', 'admin'), fuzz_depth=2, fuzz_exts=('.phps',))
        sc.running = True
        sc._probe_api_endpoints(host, f'http://{host}/')
        self.assertLessEqual(
            set(R.fuzz_paths(('shop', 'admin'), 2, ('.phps',))), set(_Handler.seen))
        found = {n.url.replace(f'http://{host}', '') for n in nodes
                 if n.resp_status != 404}
        self.assertLessEqual(set(_Handler.FOUND), found)
        self.assertNotIn('/admin/shop.phps', found)

    def test_an_unsafe_looking_path_reaches_the_wire_as_a_plain_get(self):
        _Handler.seen, _Handler.commands = [], []
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        host = '127.0.0.1:%d' % srv.server_address[1]
        sc = R.scan(mode='Normal', scan_type='fuzzing', fuzz_words=('logout', 'install'),
                    fuzz_depth=2, fuzz_exts=('.phps',))
        sc.running = True
        sc._probe_api_endpoints(host, f'http://{host}/')
        self.assertLessEqual(
            set(R.fuzz_paths(('logout', 'install'), 2, ('.phps',))), set(_Handler.seen))
        self.assertEqual(set(_Handler.commands), {'GET'})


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
        self.d = self.top = None
        settle()

    def _dialog(self, **settings):
        self.d = R.FuzzerScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def _rows(self):
        return dict((t.split(' ', 1)[-1], c) for t, c in self.d._fz_ext_btn._sm_items())

    def test_helper_label_is_gone(self):
        d = self._dialog()

        def texts(w):
            for c in w.winfo_children():
                if c.winfo_class() == 'Label':
                    yield c.cget('text')
                yield from texts(c)
        self.assertFalse([t for t in texts(d) if 'One path per line' in t])
        self.assertIn('Directory wordlist:', list(texts(d)))
        self.assertIn('Subdomain wordlist:', list(texts(d)))

    def test_mode_defaults_to_skip_404_and_offers_both(self):
        d = self._dialog()
        self.assertEqual(d._gather()['fuzz_mode'], 'skip404')
        self.assertEqual([label for _v, label in R.FUZZ_MODES],
                         ['Full-sweep', 'Skip 404'])

    def test_mode_shows_and_gathers_the_saved_value(self):
        self.assertEqual(self._dialog(fuzz_mode='full')._gather()['fuzz_mode'], 'full')
        self.d.destroy()
        self.assertEqual(self._dialog(fuzz_mode='x')._gather()['fuzz_mode'], 'skip404')

    def test_defaults_change_nothing(self):
        got = self._dialog()._gather()
        self.assertEqual((got['fuzz_depth'], got['fuzz_extensions']), (1, []))
        self.assertEqual((R.DEFAULT_SETTINGS['fuzz_depth'],
                          R.DEFAULT_SETTINGS['fuzz_extensions']), (1, []))

    def test_shows_and_gathers_saved_values(self):
        got = self._dialog(fuzz_depth=2, fuzz_extensions=['.phps', '.gone'])._gather()
        self.assertEqual((got['fuzz_depth'], got['fuzz_extensions']), (2, ['.phps']))
        self.assertIn('.phps', self.d._fz_ext_btn.cget('text'))

    def test_a_typed_bad_depth_is_cleaned(self):
        d = self._dialog()
        d._fz_depth_var.set('nope')
        self.assertEqual(d._gather()['fuzz_depth'], 1)
        d._fz_depth_var.set('50')
        self.assertEqual(d._gather()['fuzz_depth'], R.FUZZ_MAX_DEPTH)

    def test_several_can_be_ticked_and_untick(self):
        d = self._dialog()
        self._rows()['.phps']()
        self._rows()['.zip']()
        self.assertEqual(d._gather()['fuzz_extensions'], ['.zip', '.phps'])
        self.assertTrue(any(t.startswith('☑ .phps')
                            for t, _c in d._fz_ext_btn._sm_items()))
        self._rows()['.zip']()
        self.assertEqual(d._gather()['fuzz_extensions'], ['.phps'])

    def test_select_all_toggles_everything(self):
        d = self._dialog(fuzz_extensions=['.php'])
        self._rows()['Select all']()
        self.assertEqual(d._gather()['fuzz_extensions'], list(R.FUZZ_EXTENSIONS))
        self.assertIn('All', d._fz_ext_btn.cget('text'))
        self.assertTrue(d._fz_ext_btn._sm_items()[0][0].startswith('☑'))
        self._rows()['Select all']()
        self.assertEqual(d._gather()['fuzz_extensions'], [])
        self.assertIn('None', d._fz_ext_btn.cget('text'))

    def test_every_extension_is_offered_with_select_all_first(self):
        rows = self._dialog()._fz_ext_btn._sm_items()
        self.assertTrue(rows[0][0].endswith('Select all'))
        self.assertIsNone(rows[1][1])       # divider
        offered = [t.split(' ', 1)[1] for t, _c in rows[2:]]
        self.assertEqual(offered, sorted(R.FUZZ_EXTENSIONS))

    def test_reopening_keeps_the_scroll_position(self):
        d = self._dialog()
        d._fz_ext_btn.open_menu()
        d.update()

        def listboxes(w):
            for c in w.winfo_children():
                if c.winfo_class() == 'Listbox':
                    yield c
                yield from listboxes(c)
        lb = list(listboxes(d._fz_ext_btn))[-1]
        lb.yview(15)
        d.update()
        lb.selection_set(20)
        lb.event_generate('<Return>')
        d.update()
        lb = list(listboxes(d._fz_ext_btn))[-1]
        d.update()
        self.assertEqual(lb.nearest(0), 15)

    def test_a_dialog_does_not_lift_itself_over_its_own_open_list(self):
        # Focus moving to the list can look like focus leaving the dialog; lifting
        # then buried the list under the dialog, which it overlaps.
        d = self._dialog()
        lifted = []
        d.lift = lambda *a: lifted.append(a)
        d.bell = lambda *a: None
        d.focus_displayof = lambda: None
        event = types.SimpleNamespace(widget=d)
        d._fz_ext_btn.open_menu()
        d._flash_if_outside(event)
        self.assertEqual(lifted, [])
        R._pick_pop.destroy()
        R.__dict__['_pick_pop'] = None
        d._flash_if_outside(event)      # a real focus loss still flashes
        self.assertEqual(len(lifted), 1)

    def test_button_width_does_not_depend_on_the_selection(self):
        d = self._dialog()
        widths = {d._fz_ext_btn.winfo_reqwidth()}
        for name in ('.phps', '.tar.gz', 'Select all', 'Select all'):
            self._rows()[name]()
            d.update_idletasks()
            widths.add(d._fz_ext_btn.winfo_reqwidth())
        self.assertEqual(len(widths), 1)


if __name__ == '__main__':
    unittest.main()
