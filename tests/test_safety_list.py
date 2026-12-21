"""Manage fuzzer-scan ▸ Safety and Manage browser-scan: one list whose type decides
whether it says what may be sent (whitelist) or what may not (blacklist)."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
U = 'http://t.test'


def lst(text, kind='blacklist', enabled=True):
    return R.SafePathList(text, enabled, kind=kind)


class MatchingTest(unittest.TestCase):
    def test_blacklist_blocks_a_whole_word_anywhere_in_the_path(self):
        b = lst('logout')
        for path in ('/logout', '/admin/logout', '/LOGOUT', '/doLogout', '/logout.php',
                     '/user-logout/x', '/a_logout'):
            self.assertFalse(b.allows(U + path), path)

    def test_blacklist_does_not_block_a_word_inside_another(self):
        b = lst('logout\ndrop')
        for path in ('/catalogout', '/dropdown', '/admin', '/'):
            self.assertTrue(b.allows(U + path), path)

    def test_the_query_counts_too(self):
        self.assertFalse(lst('delete').allows(U + '/x?action=delete'))

    def test_a_glob_rule_matches_the_full_path(self):
        b = lst('/old/*\n*.env')
        self.assertFalse(b.allows(U + '/old/a'))
        self.assertFalse(b.allows(U + '/x/.env'))
        self.assertTrue(b.allows(U + '/new/a'))

    def test_comments_and_blanks_are_not_rules(self):
        self.assertTrue(lst('# logout\n\n').allows(U + '/logout'))

    def test_whitelist_allows_only_what_matches(self):
        w = lst('search\n*list*', kind='whitelist')
        self.assertTrue(w.allows(U + '/api/search'))
        self.assertTrue(w.allows(U + '/userlists'))
        self.assertFalse(w.allows(U + '/admin'))

    def test_empty_lists(self):
        self.assertTrue(lst('').allows(U + '/x'))
        self.assertFalse(lst('', kind='whitelist').allows(U + '/x'))

    def test_disabled_allows_everything(self):
        self.assertTrue(lst('logout', enabled=False).allows(U + '/logout'))
        self.assertTrue(lst('x', 'whitelist', enabled=False).allows(U + '/logout'))

    def test_a_blacklisted_exact_path_never_overrides_the_destructive_veto(self):
        self.assertFalse(lst('/admin/delete').is_explicit(U + '/admin/delete'))
        self.assertTrue(lst('/admin/delete', 'whitelist').is_explicit(U + '/admin/delete'))

    def test_the_default_whitelist_behaves_as_before(self):
        w = lst(R.DEFAULT_SAFE_PATHS, 'whitelist')
        self.assertTrue(w.allows(U + '/api/search'))
        self.assertFalse(w.allows(U + '/api/purchase'))


class DefaultsTest(unittest.TestCase):
    def test_settings(self):
        self.assertEqual(R.DEFAULT_SETTINGS['fuzz_safety_type'], 'blacklist')
        self.assertEqual(R.DEFAULT_SETTINGS['browser_safety_type'], 'whitelist')

    def test_default_blacklist_blocks_actions_but_not_what_fuzzers_look_for(self):
        b = lst(R.DEFAULT_BLOCKED_PATHS)
        for path in ('/logout', '/admin/delete', '/install', '/api/shutdown', '/sair'):
            self.assertFalse(b.allows(U + path), path)
        for path in ('/admin', '/backup', '/backup.zip', '/backup.phps', '/config',
                     '/export', '/.git/config', '/phpmyadmin', '/api/users'):
            self.assertTrue(b.allows(U + path), path)

    def test_the_two_defaults_are_not_each_others_rules(self):
        self.assertFalse(R.is_default_safety_list(R.DEFAULT_SAFE_PATHS, 'blacklist'))
        self.assertTrue(R.is_default_safety_list(R.DEFAULT_SAFE_PATHS, 'whitelist'))
        self.assertTrue(R.is_default_safety_list('', 'blacklist'))
        self.assertFalse(R.is_default_safety_list('logout', 'blacklist'))

    def test_unknown_type_falls_back(self):
        self.assertEqual(R.safety_type_value('x'), 'blacklist')
        self.assertEqual(R.safety_type_value(None, 'whitelist'), 'whitelist')


class _Offline(R.scan):
    def __init__(self, **kw):
        super().__init__(mode='Normal', scan_type='fuzzing', **kw)
        self.running = True
        self.requested = []

    def _capture_http(self, node, url):
        self.requested.append(url.replace(U, ''))
        node.resp_status = 404

    def _capture_observed(self, node, rec):
        self.requested.append(rec['url'].replace(U, ''))
        node.resp_status = 404

    def _throttle(self):
        pass


class ScanGateTest(unittest.TestCase):
    WORDS = ('admin', 'logout', 'install', 'shop')

    def _run(self, safety, **kw):
        sc = _Offline(fuzz_words=self.WORDS, fuzz_safety=safety, **kw)
        sc._probe_api_endpoints('t.test', U + '/')
        return sc, set(sc.requested)

    def test_blacklist_stops_every_combination_with_a_listed_word(self):
        sc, seen = self._run(lst('logout\ninstall'), fuzz_depth=2, fuzz_exts=('.phps',))
        self.assertIn('/admin/shop.phps', seen)
        for path in R.fuzz_paths(self.WORDS, 2, ('.phps',)):
            self.assertEqual(path in seen, not ('logout' in path or 'install' in path), path)
        self.assertFalse([p for p in seen if 'logout' in p or 'install' in p])
        self.assertGreater(sc.fuzz_blocked, 0)

    def test_whitelist_sends_nothing_else(self):
        sc, seen = self._run(lst('shop', 'whitelist'), fuzz_depth=2)
        self.assertIn('/shop', seen)
        self.assertIn('/admin/shop', seen)
        self.assertNotIn('/admin', seen)
        self.assertFalse([p for p in seen if 'shop' not in p])

    def test_the_gate_covers_the_other_request_routes(self):
        sc = _Offline(fuzz_safety=lst('logout'))
        self.assertFalse(sc._base_is_live(U + '/logout/'))
        self.assertIsNone(sc._probe_get(U + '/logout', U + '/'))
        self.assertIsNone(sc._emit_spec_endpoint(
            {'url': U + '/logout', 'parent': U + '/', 'method': 'GET'}))
        self.assertEqual(sc.requested, [])
        self.assertEqual(sc.fuzz_blocked, 3)

    def test_no_list_blocks_nothing(self):
        _sc, seen = self._run(None)
        self.assertIn('/logout', seen)

    def test_the_block_is_counted_in_the_log(self):
        logs = []
        sc = _Offline(fuzz_words=self.WORDS, fuzz_safety=lst('logout'),
                      on_status=lambda *a: logs.append(str(a)))
        sc._log = lambda m: logs.append(m)
        sc._probe_api_endpoints('t.test', U + '/')
        self.assertTrue([m for m in logs if 'safety list blocked' in m])


@unittest.skipIf(_root is None, 'no display')
class DialogCase(unittest.TestCase):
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

    def _pick(self, kind):
        self.d._safety_type_var.set(kind)
        self.d._on_safety_type()


class FuzzerDialogTest(DialogCase):
    def _open(self, **settings):
        self.d = R.FuzzerScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def test_tabs(self):
        d = self._open()
        self.assertEqual([d._nb.tab(t, 'text') for t in d._nb.tabs()],
                         ['Wordlist', 'Safety'])

    def test_defaults_to_the_default_blacklist(self):
        got = self._open()._gather()
        self.assertEqual((got['fuzz_safety_type'], got['fuzz_safety_list']),
                         ('blacklist', ''))
        self.assertIn('logout', self.d._safety_text())

    def test_switching_an_untouched_default_never_leaves_risky_words_as_a_whitelist(self):
        d = self._open()
        self._pick('whitelist')
        self.assertEqual(R.safety_rules(d._safety_text()),
                         R.safety_rules(R.DEFAULT_SAFE_PATHS))
        self.assertNotIn('logout', R.safety_rules(d._safety_text()))
        self.assertEqual(d._gather()['fuzz_safety_type'], 'whitelist')
        self._pick('blacklist')
        self.assertIn('logout', R.safety_rules(d._safety_text()))

    def test_switching_keeps_an_edited_list(self):
        d = self._open(fuzz_safety_type='blacklist', fuzz_safety_list='mine\n')
        self._pick('whitelist')
        self.assertEqual(d._safety_text(), 'mine')
        got = d._gather()
        self.assertEqual((got['fuzz_safety_type'], got['fuzz_safety_list']),
                         ('whitelist', 'mine'))

    def test_bottom_load_button_is_safety_only_and_fills_that_box(self):
        d = self._open()
        self.assertEqual(d._load_btn.winfo_manager(), '')
        d._nb.select(d._safety_page)
        d.update()
        self.assertEqual(d._load_btn.winfo_manager(), 'pack')
        words = d._fz_txt.get('1.0', 'end')
        d.run_child_dialog = lambda *a, **k: __file__
        d._load_btn.invoke()
        self.assertIn('test_bottom_load_button', d._safety_text())
        self.assertEqual(d._fz_txt.get('1.0', 'end'), words)

    def test_wordlist_settings_still_gather(self):
        got = self._open(fuzz_depth=2, fuzz_extensions=['.phps'])._gather()
        self.assertEqual((got['fuzz_depth'], got['fuzz_extensions']), (2, ['.phps']))


class _ToggleChecks:
    """The section both popups share."""
    def _texts(self, widget, cls):
        for c in widget.winfo_children():
            if c.winfo_class() == cls:
                yield c
            yield from self._texts(c, cls)

    def test_on_and_off_are_the_same_size_in_every_style(self):
        self.addCleanup(R.restyle_app, _root, 'Classic')
        d = self._open()
        d.run_child_dialog = lambda *a, **k: True
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            sizes = set()
            for _ in range(2):
                d._toggle_whitelist()
                d.update_idletasks()
                sizes.add((d._wl_toggle.winfo_reqwidth(), d._wl_toggle.winfo_reqheight()))
            self.assertEqual(len(sizes), 1, style)
            self.assertEqual(d._wl_toggle.cget('text'), 'ON')

    def test_turning_it_off_asks_first(self):
        d = self._open()
        d.run_child_dialog = lambda *a, **k: False
        d._toggle_whitelist()
        self.assertTrue(d._wl_enabled.get())
        d.run_child_dialog = lambda *a, **k: True
        d._toggle_whitelist()
        self.assertFalse(d._wl_enabled.get())
        self.assertEqual(d._wl_toggle.cget('text'), 'OFF')
        self.assertTrue(d._SAFETY_OFF_WARNING)

    def test_type_label_and_toggle_share_one_line_above_the_box(self):
        # Type: (Blacklist/Whitelist) on the left, 'Safe-path list:' + ON/OFF
        # on the right of the SAME row, the text box below.
        d = self._open()
        self._show(d)
        label = next(w for w in self._texts(d, 'Label')
                     if w.cget('text') == 'Safe-path list:')
        kind = next(w for w in self._texts(d, 'Label') if w.cget('text') == 'Type:')
        self.assertIs(label.master, d._wl_toggle.master)
        self.assertIs(kind.master.master, label.master)
        mid = lambda w: w.winfo_rooty() + w.winfo_height() // 2
        self.assertLessEqual(abs(mid(label) - mid(kind)), 3)
        self.assertLessEqual(abs(mid(label) - mid(d._wl_toggle)), 3)
        radios = [w for w in self._texts(d, 'Radiobutton') if w.winfo_ismapped()]
        self.assertTrue(radios)
        for rb in radios:               # nothing overlaps: type, then label
            self.assertLessEqual(rb.winfo_rootx() + rb.winfo_width(),
                                 label.winfo_rootx())
        self.assertLess(kind.winfo_rootx(), label.winfo_rootx())
        self.assertLess(label.winfo_rootx(), d._wl_toggle.winfo_rootx())
        self.assertLess(kind.winfo_rooty(), d._wl_txt.winfo_rooty())

    def _bottom_left(self, d):
        return [w.cget('text') for w in sorted(
            (b for b in self._texts(d, 'Button')
             if b.winfo_ismapped() and b.winfo_rooty() > d._wl_txt.winfo_rooty()
             and b.cget('text') not in ('Cancel', 'Apply', 'OK')),
            key=lambda b: b.winfo_rootx())]


class FuzzerSectionTest(_ToggleChecks, DialogCase):
    def _open(self, **settings):
        self.d = R.FuzzerScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def _show(self, d):
        d._nb.select(d._safety_page)
        d.update()

    def test_reset_sits_right_of_load_on_the_safety_tab_only(self):
        d = self._open()
        self.assertEqual(d._reset_btn.winfo_manager(), '')
        self._show(d)
        self.assertEqual(self._bottom_left(d), ['Load List…', 'Reset'])
        d._nb.select(d._nb.tabs()[0])
        d.update()
        self.assertEqual(d._reset_btn.winfo_manager(), '')
        self.assertEqual(d._load_btn.winfo_manager(), '')

    def test_reset_restores_the_current_types_default(self):
        d = self._open()
        d._wl_txt.set_content('mine')
        d._reset_btn.invoke()
        self.assertIn('logout', R.safety_rules(d._safety_text()))

    def test_on_off_is_saved(self):
        self.assertIs(self._open()._gather()['fuzz_safety_enabled'], True)
        self.d.destroy()
        d = self._open(fuzz_safety_enabled=False)
        self.assertEqual(d._wl_toggle.cget('text'), 'OFF')
        self.assertIs(d._gather()['fuzz_safety_enabled'], False)

    def test_off_reaches_the_scan(self):
        app = types.SimpleNamespace(settings={'fuzz_safety_enabled': False})
        self.assertTrue(R.app._fuzz_safety_list(app).allows(U + '/logout'))
        app.settings = {}
        self.assertFalse(R.app._fuzz_safety_list(app).allows(U + '/logout'))


class BrowserSectionTest(_ToggleChecks, DialogCase):
    def _open(self, **settings):
        self.d = R.BrowserScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def _show(self, d):
        d.update()

    def test_load_and_reset_are_at_the_bottom_left(self):
        d = self._open()
        self._show(d)
        self.assertEqual(self._bottom_left(d), ['Load list…', 'Reset'])

    def test_on_off_is_saved(self):
        self.assertIs(self._open(whitelist_enabled=False)._gather()['whitelist_enabled'],
                      False)


class BrowserDialogTest(DialogCase):
    def _open(self, **settings):
        self.d = R.BrowserScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def test_defaults_to_todays_whitelist(self):
        got = self._open()._gather()
        self.assertEqual(got['browser_safety_type'], 'whitelist')
        self.assertTrue(R.is_default_safety_list(self.d._safety_text(), 'whitelist'))

    def test_a_saved_list_from_before_this_setting_stays_a_whitelist(self):
        got = self._open(whitelist_paths='*mine*', whitelist_enabled=True)._gather()
        self.assertEqual((got['browser_safety_type'], got['whitelist_paths']),
                         ('whitelist', '*mine*'))

    def test_switching_swaps_the_default_and_keeps_an_edit(self):
        d = self._open()
        self._pick('blacklist')
        self.assertIn('logout', R.safety_rules(d._safety_text()))
        d._wl_txt.set_content('mine')
        self._pick('whitelist')
        self.assertEqual(d._safety_text(), 'mine')

    def test_reset_uses_the_current_type(self):
        d = self._open()
        self._pick('blacklist')
        d._wl_txt.set_content('mine')

        def btns(w):
            for c in w.winfo_children():
                if c.winfo_class() == 'Button' and c.cget('text') == 'Reset':
                    yield c
                yield from btns(c)
        next(btns(d)).invoke()
        self.assertIn('logout', R.safety_rules(d._safety_text()))


if __name__ == '__main__':
    unittest.main()
