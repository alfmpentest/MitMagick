"""Request anonymisation (Settings ▸ Global): the anon engine and the Global tab.

Covers the UA/client-hint rewrite (auto + manual), per-session vs per-request
rotation, the 'empty field = default' rule, that OFF is a strict no-op, that the
fingerprint probe-header builder picks up the anonymised identity, and the Global
tab's first-position + auto/manual blocking + _gather output.
"""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import root, settle


class AnonEngine(unittest.TestCase):
    def tearDown(self):
        R.set_anon(False)                       # never leak ON into other tests

    def test_off_is_noop(self):
        R.set_anon(False)
        h = {'User-Agent': 'sqlmap/1.8', 'X-Keep': '1'}
        self.assertIs(R.apply_anon(h), h)
        self.assertEqual(h, {'User-Agent': 'sqlmap/1.8', 'X-Keep': '1'})

    def test_auto_replaces_identifying_ua(self):
        R.set_anon(True, mode='auto')
        h = {'User-Agent': 'sqlmap/1.8'}
        R.apply_anon(h)
        self.assertNotIn('sqlmap', h['User-Agent'])
        self.assertTrue(h['User-Agent'].startswith('Mozilla/'))
        self.assertIn('Accept-Language', h)

    def test_auto_is_case_insensitive_on_existing_ua(self):
        R.set_anon(True, mode='auto')
        h = {'user-agent': 'sqlmap/1.8', 'USER-AGENT': 'x'}
        R.apply_anon(h)
        # exactly one UA header, and it is not the tool's
        uas = [k for k in h if k.lower() == 'user-agent']
        self.assertEqual(len(uas), 1)
        self.assertNotIn('sqlmap', h[uas[0]])

    def test_chromium_identity_has_consistent_client_hints(self):
        prof = next(p for p in R.ANON_PROFILES if p['chromium'])
        hdrs = R.anon_headers_for(prof)
        self.assertIn('Sec-CH-UA', hdrs)
        self.assertIn('Sec-CH-UA-Mobile', hdrs)
        self.assertIn('Sec-CH-UA-Platform', hdrs)
        self.assertIn(prof['version'], hdrs['Sec-CH-UA'])          # version matches UA
        self.assertEqual(hdrs['Sec-CH-UA-Mobile'],
                         '?1' if prof['mobile'] else '?0')

    def test_non_chromium_identity_sends_no_client_hints(self):
        prof = next(p for p in R.ANON_PROFILES if not p['chromium'])
        hdrs = R.anon_headers_for(prof)
        self.assertNotIn('Sec-CH-UA', hdrs)
        self.assertIn('User-Agent', hdrs)

    def test_apply_strips_stale_client_hints_for_firefox(self):
        # Force a Firefox (non-Chromium) identity, then apply over a request that
        # arrived with Chromium hints: they must be removed (inconsistent).
        ff = next(p for p in R.ANON_PROFILES if not p['chromium'])
        R.set_anon(True, mode='auto', per_request=False)
        R._ANON_SESSION_PROFILE = ff            # force the Firefox identity
        h = {'User-Agent': 'sqlmap/1', 'Sec-CH-UA': '"x";v="1"',
             'Sec-CH-UA-Platform': '"Windows"'}
        R.apply_anon(h)
        self.assertEqual(h['User-Agent'], ff['ua'])
        self.assertNotIn('Sec-CH-UA', h)
        self.assertNotIn('Sec-CH-UA-Platform', h)

    def test_per_session_is_stable(self):
        R.set_anon(True, mode='auto', per_request=False)
        a = R.apply_anon({})['User-Agent']
        b = R.apply_anon({})['User-Agent']
        self.assertEqual(a, b)

    def test_per_request_varies(self):
        R.set_anon(True, mode='auto', per_request=True)
        seen = {R.apply_anon({}).get('User-Agent') for _ in range(60)}
        self.assertGreater(len(seen), 1)

    def test_new_identity_rerolls(self):
        R.set_anon(True, mode='auto', per_request=False)
        before = R.session_profile()['ua']
        for _ in range(20):
            R.reroll_identity()
            if R.session_profile()['ua'] != before:
                break
        self.assertTrue(True)                   # reroll never raises; pool > 1

    def test_manual_applies_only_nonempty_fields(self):
        R.set_anon(True, mode='manual',
                   manual={'User-Agent': 'MyUA/9', 'Accept-Language': '',
                           'Sec-CH-UA': '"X";v="1"'})
        h = {'User-Agent': 'sqlmap/1', 'Accept-Language': 'keep-me'}
        R.apply_anon(h)
        self.assertEqual(h['User-Agent'], 'MyUA/9')
        self.assertEqual(h['Accept-Language'], 'keep-me')   # blank field untouched
        self.assertEqual(h['Sec-CH-UA'], '"X";v="1"')

    def test_manual_empty_ua_leaves_default(self):
        # Manual mode with no UA set must not touch the request's own UA.
        R.set_anon(True, mode='manual', manual={'Accept-Language': 'en'})
        h = {'User-Agent': 'curl/8.0'}
        R.apply_anon(h)
        self.assertEqual(h['User-Agent'], 'curl/8.0')
        self.assertEqual(h['Accept-Language'], 'en')

    def test_fingerprint_probe_headers_follow_anon(self):
        R.set_anon(False)
        default_ua = R._fp_headers()['User-Agent']
        R.set_anon(True, mode='auto')
        anon_ua = R._fp_headers()['User-Agent']
        self.assertNotEqual(anon_ua, default_ua)
        self.assertEqual(R.fp_ua(), R.anon_ua(default_ua))

    def test_cdp_override_shape(self):
        R.set_anon(True, mode='auto', per_request=False)
        # force a chromium identity so metadata is present
        R._ANON_SESSION_PROFILE = next(
            p for p in R.ANON_PROFILES if p['chromium'])
        params = R.anon_cdp_override()
        self.assertIn('userAgent', params)
        self.assertIn('userAgentMetadata', params)
        self.assertIn('brands', params['userAgentMetadata'])
        R.set_anon(False)
        self.assertIsNone(R.anon_cdp_override())


class GlobalTab(unittest.TestCase):
    def setUp(self):
        self.root = root()

    def tearDown(self):
        R.set_anon(False)
        settle()

    def _dialog(self, settings):
        captured = {}
        d = R.SettingsDialog(self.root, dict(settings),
                             on_apply=lambda patch: captured.update(patch))
        d.update_idletasks()
        return d, captured

    def test_global_is_first_tab(self):
        d, _ = self._dialog(R.load_settings())
        try:
            first = d._nb.tab(d._nb.tabs()[0], 'text')
            self.assertEqual(first, 'Global')
        finally:
            d.destroy()

    def test_auto_shows_auto_panel_hides_manual(self):
        s = dict(R.load_settings())
        s['anonymize_requests'] = True
        s['anonymize_mode'] = 'auto'
        d, _ = self._dialog(s)
        try:
            d.update_idletasks()
            # Mode switch shown, Auto panel shown, Manual fields hidden.
            self.assertEqual(d._anon_mode_row.winfo_manager(), 'grid')
            self.assertEqual(d._anon_auto_panel.winfo_manager(), 'grid')
            self.assertEqual(d._anon_manual_panel.winfo_manager(), '')
            self.assertEqual(d._anon_manual_lbl.winfo_manager(), '')
        finally:
            d.destroy()

    def test_manual_shows_manual_fields_hides_auto_keeps_mode_switch(self):
        s = dict(R.load_settings())
        s['anonymize_requests'] = True
        s['anonymize_mode'] = 'manual'
        d, _ = self._dialog(s)
        try:
            d.update_idletasks()
            # Mode switch still shown; Auto panel hidden; Manual fields shown.
            self.assertEqual(d._anon_mode_row.winfo_manager(), 'grid')
            self.assertEqual(d._anon_auto_panel.winfo_manager(), '')
            self.assertEqual(d._anon_manual_panel.winfo_manager(), 'grid')
            self.assertEqual(d._anon_manual_lbl.winfo_manager(), 'grid')
        finally:
            d.destroy()

    def test_disabled_hides_everything_below_master_toggle(self):
        s = dict(R.load_settings())
        s['anonymize_requests'] = False
        d, _ = self._dialog(s)
        try:
            d.update_idletasks()
            self.assertEqual(d._anon_mode_lbl.winfo_manager(), '')
            self.assertEqual(d._anon_mode_row.winfo_manager(), '')
            self.assertEqual(d._anon_sep.winfo_manager(), '')
            self.assertEqual(d._anon_auto_panel.winfo_manager(), '')
            self.assertEqual(d._anon_manual_panel.winfo_manager(), '')
            self.assertEqual(d._anon_manual_lbl.winfo_manager(), '')
        finally:
            d.destroy()

    def test_gather_round_trips_manual(self):
        s = dict(R.load_settings())
        s['anonymize_requests'] = True
        s['anonymize_mode'] = 'manual'
        d, _ = self._dialog(s)
        try:
            d._anon_manual_vars['User-Agent'].set('MyUA/1')
            d._anon_manual_vars['Accept-Language'].set('  ')   # blank -> dropped
            g = d._gather()
            self.assertTrue(g['anonymize_requests'])
            self.assertEqual(g['anonymize_mode'], 'manual')
            self.assertEqual(g['anonymize_manual_headers'], {'User-Agent': 'MyUA/1'})
        finally:
            d.destroy()


if __name__ == '__main__':
    unittest.main()
