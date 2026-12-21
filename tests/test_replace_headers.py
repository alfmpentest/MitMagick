"""Replace headers (Manage Proxy popup, sibling of Add headers):

  • inject_replace_headers — case-insensitive, in place: a present header is
    overwritten; an absent one is added only when add_if_absent is ON, left out
    when OFF; no rules = no-op.
  • ProxySettingsDialog's 'Replace headers' box + 'Add if not present' checkbox
    are seeded from settings (default unticked) and Apply hands them to
    on_apply_replace → app._apply_replace_headers, which persists both settings
    keys (save_settings mocked — nothing written) and activates the rules."""
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class _RestoreRules(unittest.TestCase):
    def setUp(self):
        self._saved = R.replace_headers()

    def tearDown(self):
        rules, add = self._saved
        R.set_replace_headers('\n'.join('%s: %s' % kv for kv in rules.items()),
                              add)


class InjectReplaceHeaders(_RestoreRules):
    def test_present_overwritten_case_insensitive(self):
        for add in (False, True):
            R.set_replace_headers('user-agent: Evil/1', add)
            h = {'User-Agent': 'Mozilla', 'Accept': '*/*'}
            out = R.inject_replace_headers(h)
            self.assertIs(out, h)                       # in place
            self.assertEqual(h, {'User-Agent': 'Evil/1', 'Accept': '*/*'})

    def test_absent_added_only_when_add_on(self):
        R.set_replace_headers('X-Forwarded-For: 127.0.0.1', True)
        h = {'Accept': '*/*'}
        R.inject_replace_headers(h)
        self.assertEqual(h, {'Accept': '*/*', 'X-Forwarded-For': '127.0.0.1'})

    def test_absent_untouched_when_add_off(self):
        R.set_replace_headers('X-Forwarded-For: 127.0.0.1', False)
        h = {'Accept': '*/*'}
        R.inject_replace_headers(h)
        self.assertEqual(h, {'Accept': '*/*'})

    def test_mixed_rules(self):
        R.set_replace_headers('Cookie: a=1\nX-New: y\n# comment\nnocolon', False)
        h = {'COOKIE': 'old', 'Host': 'h'}
        R.inject_replace_headers(h)
        self.assertEqual(h, {'COOKIE': 'a=1', 'Host': 'h'})
        self.assertEqual(R.replace_headers(), ({'Cookie': 'a=1', 'X-New': 'y'},
                                               False))

    def test_empty_is_noop(self):
        for add in (False, True):
            R.set_replace_headers('', add)
            h = {'User-Agent': 'Mozilla'}
            R.inject_replace_headers(h)
            self.assertEqual(h, {'User-Agent': 'Mozilla'})


@unittest.skipIf(_root is None, 'no display for Tk')
class PopupToApp(_RestoreRules):
    def setUp(self):
        super().setUp()
        self.d = None

    def tearDown(self):
        if self.d is not None:
            self.d.destroy()
        settle()
        super().tearDown()

    def _open(self, settings, on_apply_replace=None):
        self.d = R.ProxySettingsDialog(_root, settings, lambda patch: None,
                                       on_apply_replace=on_apply_replace)
        self.d.update_idletasks()
        return self.d

    def _apply(self):
        # Skip the base popup's settings-patch Apply; test only the callbacks.
        with unittest.mock.patch.object(R._SettingsPopup, '_apply',
                                        lambda self: None):
            self.d._apply()

    def test_defaults(self):
        self.assertEqual(R.DEFAULT_SETTINGS['replace_headers'], '')
        self.assertIs(R.DEFAULT_SETTINGS['replace_headers_add'], False)
        d = self._open(dict(R.DEFAULT_SETTINGS))
        self.assertEqual(d._replace_txt.get('1.0', 'end-1c'), '')
        self.assertIs(d._replace_add_var.get(), False)

    def test_seeded_from_saved_settings(self):
        d = self._open({'replace_headers': 'User-Agent: X',
                        'replace_headers_add': True})
        self.assertEqual(d._replace_txt.get('1.0', 'end-1c'), 'User-Agent: X')
        self.assertIs(d._replace_add_var.get(), True)

    def test_checkbox_present(self):
        d = self._open({})
        texts = []

        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, tk.Checkbutton):
                    texts.append(str(ch.cget('text')))
                walk(ch)
        walk(d)
        self.assertIn('Add if not present', texts)

    def test_layout(self):
        d = self._open({})
        d.update()
        found = []

        def walk(w):
            for ch in w.winfo_children():
                found.append(ch)
                walk(ch)
        walk(d)
        self.assertFalse([w for w in found if isinstance(w, R.ttk.Separator)])
        cb = next(w for w in found if isinstance(w, tk.Checkbutton)
                  and str(w.cget('text')) == 'Add if not present')
        lbl = next(w for w in found if isinstance(w, tk.Label)
                   and str(w.cget('text')) == 'Replace headers:')
        self.assertIs(cb.master, lbl.master)            # same label row
        mid = lambda w: w.winfo_rooty() + w.winfo_height() // 2
        self.assertLess(abs(mid(cb) - mid(lbl)), 4)
        self.assertGreater(cb.winfo_rootx(), lbl.winfo_rootx())
        self.assertEqual(d._headers_txt.winfo_height(),
                         d._replace_txt.winfo_height())  # equal editors
        # Width auto-fits the two columns (clamped 420–600): nothing clips.
        self.assertTrue(420 <= d.winfo_width() <= 600, d.winfo_width())
        right = d.winfo_rootx() + d.winfo_width()
        for w in found:
            if isinstance(w, (tk.Checkbutton, tk.Button)) and w.winfo_ismapped():
                self.assertLessEqual(w.winfo_rootx() + w.winfo_reqwidth(),
                                     right, str(w.cget('text')))
        self.assertIn('Export CA', [str(w.cget('text')).strip() for w in found
                                    if isinstance(w, tk.Button)
                                    or w.winfo_class() == 'Button'])

    def test_apply_through_app_hook(self):
        app = types.SimpleNamespace(settings={}, status=[])
        app._status = app.status.append
        hook = lambda text, add: R.app._apply_replace_headers(app, text, add)
        for add in (True, False):
            with unittest.mock.patch.object(R, 'save_settings') as save:
                self._open({}, on_apply_replace=hook)
                self.d._replace_txt.insert('1.0', 'Authorization: Bearer t')
                self.d._replace_add_var.set(add)
                self._apply()
                self.d.destroy()
                self.d = None
            self.assertEqual(app.settings['replace_headers'],
                             'Authorization: Bearer t')
            self.assertIs(app.settings['replace_headers_add'], add)
            save.assert_called_once_with(app.settings)
            self.assertEqual(R.replace_headers(),
                             ({'Authorization': 'Bearer t'}, add))
            self.assertIn('add-if-absent %s' % ('ON' if add else 'OFF'),
                          app.status[-1])
            # Now active on requests: absent header added only when ON.
            h = {}
            R.inject_replace_headers(h)
            self.assertEqual(h, {'Authorization': 'Bearer t'} if add else {})


if __name__ == '__main__':
    unittest.main()
