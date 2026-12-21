"""Force fresh responses (Manage Proxy popup ▸ Send-side options, under WS
Intercept):

  • apply_force_fresh ON — drops If-None-Match / If-Modified-Since
    (case-insensitive) and sets Cache-Control / Pragma: no-cache (overwriting an
    existing Cache-Control), in place; OFF — headers untouched.
  • the popup checkbox (_toggle_fresh) flips force_fresh_enabled() through
    set_force_fresh and keeps _fresh_var in sync both ways.

A live settings dict stands in for the app's (_LIVE_APP) and load/save_settings
are mocked, so nothing is written to disk."""
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class _LiveSettings(unittest.TestCase):
    def setUp(self):
        self.live = {'force_fresh': False}
        self.saved = []
        patches = [
            unittest.mock.patch.object(
                R, '_LIVE_APP', types.SimpleNamespace(settings=self.live),
                create=True),
            unittest.mock.patch.object(R, 'load_settings',
                                       lambda *a, **k: dict(self.live)),
            unittest.mock.patch.object(R, 'save_settings',
                                       lambda s, *a, **k: self.saved.append(
                                           dict(s))),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class ApplyForceFresh(_LiveSettings):
    HDRS = {'Host': 'a.test', 'if-none-match': '"abc"',
            'If-Modified-Since': 'Tue, 01 Jan 2030 00:00:00 GMT',
            'Cache-Control': 'max-age=0', 'Accept': '*/*'}

    def test_default_off(self):
        self.assertIs(R.DEFAULT_SETTINGS['force_fresh'], False)

    def test_on_strips_validators_and_sets_no_cache(self):
        R.set_force_fresh(True)
        self.assertIs(R.force_fresh_enabled(), True)
        h = dict(self.HDRS)
        out = R.apply_force_fresh(h)
        self.assertIs(out, h)                           # in place
        self.assertEqual(h, {'Host': 'a.test', 'Accept': '*/*',
                             'Cache-Control': 'no-cache',
                             'Pragma': 'no-cache'})

    def test_on_adds_no_cache_when_absent(self):
        R.set_force_fresh(True)
        h = {'Host': 'a.test'}
        R.apply_force_fresh(h)
        self.assertEqual(h, {'Host': 'a.test', 'Cache-Control': 'no-cache',
                             'Pragma': 'no-cache'})

    def test_off_untouched(self):
        R.set_force_fresh(False)
        self.assertIs(R.force_fresh_enabled(), False)
        h = dict(self.HDRS)
        out = R.apply_force_fresh(h)
        self.assertIs(out, h)
        self.assertEqual(h, self.HDRS)

    def test_set_persists_live_and_file(self):
        R.set_force_fresh(True)
        self.assertIs(self.live['force_fresh'], True)
        self.assertIs(self.saved[-1]['force_fresh'], True)
        R.set_force_fresh(False)
        self.assertIs(self.live['force_fresh'], False)
        self.assertIs(self.saved[-1]['force_fresh'], False)


@unittest.skipIf(_root is None, 'no display for Tk')
class PopupToggle(_LiveSettings):
    def setUp(self):
        super().setUp()
        self.d = R.ProxySettingsDialog(_root, {}, lambda patch: None)
        self.d.update_idletasks()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _side_children(self):
        lbl = self._find(tk.Label, ' Send-side options:')
        return lbl.master, lbl

    def _find(self, cls, text):
        out = []

        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, cls) and str(ch.cget('text')) == text:
                    out.append(ch)
                walk(ch)
        walk(self.d)
        self.assertEqual(len(out), 1, text)
        return out[0]

    def test_toggle_both_ways(self):
        self.assertIs(self.d._fresh_var.get(), False)
        self.d._toggle_fresh()
        self.assertIs(R.force_fresh_enabled(), True)
        self.assertIs(self.d._fresh_var.get(), True)
        self.d._toggle_fresh()
        self.assertIs(R.force_fresh_enabled(), False)
        self.assertIs(self.d._fresh_var.get(), False)

    def test_checkbox_click(self):
        cb = self._find(tk.Checkbutton, 'Force fresh responses')
        cb.invoke()
        self.assertIs(R.force_fresh_enabled(), True)
        self.assertIs(self.d._fresh_var.get(), True)
        cb.invoke()
        self.assertIs(R.force_fresh_enabled(), False)

    def test_seeded_from_live_state(self):
        self.live['force_fresh'] = True
        d2 = R.ProxySettingsDialog(_root, {}, lambda patch: None)
        try:
            self.assertIs(d2._fresh_var.get(), True)
        finally:
            d2.destroy()

    def test_placement_under_ws_intercept(self):
        side, _lbl = self._side_children()
        cb = self._find(tk.Checkbutton, 'Force fresh responses')
        ws = self._find(tk.Checkbutton, 'WS Intercept')
        self.assertIs(cb.master, side)
        self.assertIs(ws.master, side)
        self.d.update()
        self.assertGreater(cb.winfo_rooty(), ws.winfo_rooty())
        # Next checkbutton in the Send-side frame after WS Intercept.
        cbs = sorted((w for w in side.winfo_children()
                      if isinstance(w, tk.Checkbutton)),
                     key=lambda w: w.winfo_rooty())
        self.assertIs(cbs[cbs.index(ws) + 1], cb)
        # No empty band between them when idle (scan-lock note unpacked).
        gap = cb.winfo_rooty() - (ws.winfo_rooty() + ws.winfo_height())
        self.assertLessEqual(gap, 4, gap)


if __name__ == '__main__':
    unittest.main()
