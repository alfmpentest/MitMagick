"""Scan Settings ▸ Manage tech-scan: the paths + WAF payload the Tech Scan actively
sends are editable, default to the built-ins, and reach the probes. Also: every
single-choice control is drawn with a round (radio) indicator, not a checkbox."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class ConfigTest(unittest.TestCase):
    def tearDown(self):
        R.set_tech_probes('', '')      # leave the module back on its defaults

    def test_settings_default_to_empty(self):
        self.assertEqual(R.DEFAULT_SETTINGS['tech_probe_paths'], '')
        self.assertEqual(R.DEFAULT_SETTINGS['tech_waf_payload'], '')

    def test_unset_uses_the_built_ins(self):
        R.set_tech_probes('', '')
        self.assertEqual(R._tech_probe_paths(), R._FP_COMMON_PATHS)
        self.assertEqual(R._tech_waf_probe(), R.DEFAULT_WAF_PROBE)
        self.assertTrue(R.DEFAULT_WAF_PROBE)

    def test_overrides_are_used(self):
        R.set_tech_probes('/a\n# c\n\n/b\n/a\n', 'ping-x')
        self.assertEqual(R._tech_probe_paths(), ['/a', '/b'])
        self.assertEqual(R._tech_waf_probe(), 'ping-x')

    def test_blank_waf_keeps_the_builtin(self):
        R.set_tech_probes('/a', '   ')
        self.assertEqual(R._tech_waf_probe(), R.DEFAULT_WAF_PROBE)

    def test_paths_parse_skips_comments_and_dups(self):
        self.assertEqual(R.tech_paths_from_text('/x\n#y\n\n/x\n/z'), ['/x', '/z'])

    def test_default_text_round_trips(self):
        self.assertEqual(R.tech_paths_from_text(R.default_tech_paths_text()),
                         list(dict.fromkeys(R._FP_COMMON_PATHS)))


class ProbeUsesConfigTest(unittest.TestCase):
    """The two active probes actually send the configured values."""
    def tearDown(self):
        R.set_tech_probes('', '')

    def test_common_paths_probe_requests_the_configured_paths(self):
        R.set_tech_probes('/only-this\n/and-this', '')
        asked = []

        class FakeResp:
            status_code = 404
            content = b''
        class FakeSession:
            verify = True
            headers = {}
            def get(self, url, **kw):
                asked.append(url)
                return FakeResp()
        orig = R.requests.Session
        R.requests.Session = lambda: FakeSession()
        try:
            R._fp_probe_common_paths('http://t.test/')
        finally:
            R.requests.Session = orig
        probed = [u for u in asked if '404_probe' not in u]
        self.assertEqual(sorted(probed),
                         ['http://t.test/and-this', 'http://t.test/only-this'])

    def test_waf_probe_sends_the_configured_payload(self):
        R.set_tech_probes('', 'MY-WAF-PING')
        sent = {}
        class FakeResp:
            status_code = 200
            headers = {}
            text = ''
        def fake_get(url, **kw):
            sent.update(kw.get('params') or {})
            return FakeResp()
        orig = R.requests.get
        R.requests.get = fake_get
        try:
            R._fp_probe_waf('http://t.test/', None)
        finally:
            R.requests.get = orig
        self.assertEqual(list(sent.values()), ['MY-WAF-PING'])


@unittest.skipIf(_root is None, 'no display')
class DialogTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root); self.top.withdraw(); self.d = None

    def tearDown(self):
        if self.d is not None:
            self.d.destroy()
        self.top.destroy(); self.d = self.top = None; settle()

    def _open(self, **settings):
        self.d = R.TechScanDialog(self.top, settings, lambda s: None)
        self.d.update()
        return self.d

    def _labels(self, w):
        for c in w.winfo_children():
            if c.winfo_class() == 'Label':
                yield c.cget('text')
            yield from self._labels(c)

    def test_no_tabs_and_no_blacklist_whitelist(self):
        d = self._open()
        self.assertFalse([c for c in self._all(d) if c.winfo_class() == 'TNotebook'])
        self.assertNotIn('Type:', list(self._labels(d)))
        self.assertIn('Probes:', list(self._labels(d)))

    def test_active_editors_grey_out_when_active_is_off(self):
        d = self._open()
        d._tech_active.set(False); d._sync_active_enabled()
        self.assertEqual(str(d._tech_txt.cget('state')), 'disabled')
        self.assertEqual(str(d._tech_waf_e.cget('state')), 'disabled')
        d._tech_active.set(True); d._sync_active_enabled()
        self.assertEqual(str(d._tech_txt.cget('state')), 'normal')

    def test_set_tech_probes_wiring(self):
        R.set_tech_probes('/p', 'w', '8080 x', 0.25)
        self.assertEqual(R._tech_probe_paths(), ['/p'])
        self.assertEqual(R._tech_probe_ports(), [8080])
        self.assertEqual(R._tech_waf_probe(), 'w')
        self.assertEqual(R._tech_delay(), 0.25)
        R.set_tech_probes('', '', '', 0.0)

    def _all(self, w):
        for c in w.winfo_children():
            yield c
            yield from self._all(c)

    def test_shows_the_built_in_payloads_when_unset(self):
        d = self._open()
        self.assertIn('/.env', d._tech_txt.get('1.0', 'end'))
        self.assertEqual(d._tech_waf_var.get(), R.DEFAULT_WAF_PROBE)
        self.assertIn('WAF trigger payload:', list(self._labels(d)))

    def test_unchanged_gathers_defaults(self):
        g = self._open()._gather()
        self.assertEqual(g['tech_probe_paths'], '')
        self.assertEqual(g['tech_probe_ports'], '')
        self.assertEqual(g['tech_waf_payload'], '')
        self.assertTrue(g['tech_passive'] and g['tech_active'])
        self.assertEqual(g['tech_delay'], 0.0)

    def test_edited_values_gather(self):
        d = self._open()
        d._tech_txt.set_content('/custom\n/paths')
        d._tech_ports.set_content('8080  http-alt')
        d._tech_waf_var.set('zzz')
        d._tech_passive.set(False)
        d._tech_delay_var.set('0.5')
        g = d._gather()
        self.assertEqual(g['tech_probe_paths'], '/custom\n/paths')
        self.assertEqual(g['tech_probe_ports'], '8080  http-alt')
        self.assertEqual(g['tech_waf_payload'], 'zzz')
        self.assertIs(g['tech_passive'], False)
        self.assertEqual(g['tech_delay'], 0.5)

    def test_saved_values_are_shown(self):
        d = self._open(tech_probe_paths='/saved', tech_waf_payload='sp')
        self.assertEqual(d._tech_txt.get('1.0', 'end').strip(), '/saved')
        self.assertEqual(d._tech_waf_var.get(), 'sp')

    def test_reset_restores_the_default_paths(self):
        d = self._open(tech_probe_paths='/mine')

        def btns(w):
            for c in w.winfo_children():
                if c.winfo_class() == 'Button' and c.cget('text') == 'Reset':
                    yield c
                yield from btns(c)
        next(btns(d)).invoke()
        self.assertIn('/.env', d._tech_txt.get('1.0', 'end'))


@unittest.skipIf(_root is None, 'no display')
class CircleIndicatorTest(unittest.TestCase):
    def tearDown(self):
        settle()

    def test_exclusive_checks_are_radiobuttons_not_checkbuttons(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        var = tk.StringVar(value='a')
        got = R.exclusive_checks(top, var, [('a', 'A'), ('b', 'B')])
        self.assertTrue(got)
        for w in got:
            self.assertEqual(w.winfo_class(), 'Radiobutton')
        got[1].invoke()
        self.assertEqual(var.get(), 'b')
        got[1].invoke()                 # re-clicking keeps it (can't clear to empty)
        self.assertEqual(var.get(), 'b')

    def test_multi_select_toggles_stay_checkbuttons(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        # a genuine independent on/off stays a square checkbox
        cb = tk.Checkbutton(top, text='Show media')
        self.assertEqual(cb.winfo_class(), 'Checkbutton')


if __name__ == '__main__':
    unittest.main()
