"""The product is MitMagick (pure rename of the previous name).

Pinned here:
- App icon = mitmagick-icons/mitmagick-ico.png (its own image, a valid PNG);
  `_icon_file()` points at it (the window icon uses `_app_icon_photo`).
- Toolbar: the Merlin status-bar button is gone and there is no banner/logo;
  it is one action row with no text fields — the target URL and the scope are
  set in popups from Scan Settings ▸ Set target (the Wizard opens from the AI-Helper row in the
  Guidance section of every Options ▾ menu).
- Window title, About, report defaults, Web Shell banner and the CA messages
  say 'MitMagick'; nothing rendered at runtime carries the old name.
- Identity: CA CN / certutil nickname 'MitMagick Proxy CA' (PROXY_CA_CN), the
  package `mitmagick`, the data dir ~/.mitmagick, env vars MITMAGICK_*.
install.sh: test_install_script.py; About: test_about_tab.py; the old name
anywhere in the repo's files: test_no_old_name.py (the old name is never
spelled out in tests — built from pieces as OLD_RE)."""
import os
import re
import types
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
REPO = Path(__file__).resolve().parent.parent
ICONS = REPO / 'mitmagick-icons'
_G = R.ai_badge_state.__globals__
OLD_RE = re.compile('rec' + 'onner', re.I)   # see test_no_old_name.py


def _src(name):
    return (REPO / 'mitmagick' / name).read_text(encoding='utf-8')


class IconFileTest(unittest.TestCase):
    def test_icon_is_a_png(self):
        ico = ICONS / 'mitmagick-ico.png'
        self.assertTrue(ico.is_file(), ico)
        with open(ico, 'rb') as f:
            self.assertEqual(f.read(8), b'\x89PNG\r\n\x1a\n',
                             'mitmagick-ico.png is not a PNG')

    def test_icon_file_points_at_it(self):
        self.assertEqual(os.path.basename(_G['_icon_file']()), 'mitmagick-ico.png')
        self.assertTrue(os.path.isfile(_G['_icon_file']()))

    def test_window_icon_uses_app_icon(self):
        src = _src('app.py')
        self.assertRegex(src, r"_win_icon\s*=\s*_app_icon_photo\(")
        self.assertIn('iconphoto(True, self._win_icon)', src)


class _StubApp:
    """Any action the toolbar wires (`app._scan_start`, …) is a recorder."""

    def __init__(self, top):
        self.root = top
        self.settings = {}
        self.calls = []

    def __getattr__(self, name):
        if name.startswith('__'):
            raise AttributeError(name)
        return lambda *a, **k: self.calls.append(name)


@unittest.skipIf(_root is None, 'no display for Tk')
class BannerTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('1300x200')
        self.app = _StubApp(self.top)
        self.gui = _G['gui'](self.app)
        self.gui.build_toolbar()
        self.gui.build_statusbar()
        self.top.update()

    def tearDown(self):
        self.top.destroy()
        self.app = self.gui = None
        settle()

    def _all_widgets(self, w=None):
        w = w or self.top
        out = [w]
        for c in w.winfo_children():
            out.extend(self._all_widgets(c))
        return out

    def test_no_banner(self):
        self.assertNotIn('banner', vars(self.app))
        self.assertNotIn('_logo_img', vars(self.app))
        for w in self._all_widgets():
            if isinstance(w, tk.Label):
                self.assertNotEqual(str(w.cget('text')).strip(), 'MITMAGICK')
                self.assertFalse(w.cget('image'), 'toolbar label has an image')

    def test_toolbar_is_one_row_without_fields(self):
        self.assertEqual(len(self.gui.toolbar.pack_slaves()), 1)
        self.assertFalse([w for w in self._all_widgets()
                          if isinstance(w, tk.Entry)])
        texts = [str(w.cget('text')) for w in self._all_widgets()
                 if isinstance(w, tk.Label)]
        self.assertNotIn('Target URL:', texts)
        self.assertNotIn('Scope:', texts)

    def test_set_target_section(self):
        items = self.gui._scan_settings_btn._sm_items()
        labels = [t for t, _c in items]
        i = labels.index(R.divider('Set target'))
        self.assertEqual(labels[i + 1:i + 3], ['Set target URL', 'Set scope'])
        dict(items)['Set target URL']()
        dict(items)['Set scope']()
        self.assertEqual(self.app.calls[-2:], ['_set_target_url', '_set_scope'])

    def test_set_target_popups(self):
        A, seen, status = _G['app'], [], []
        answer = [None]
        a = types.SimpleNamespace(
            root=self.top, target_var=self.app.target_var,
            scope_var=self.app.scope_var, _status=status.append,
            _wizard_react=lambda *_a: None,
            proxy=types.SimpleNamespace(set_scope=lambda s: seen.append(s)))
        a._apply_scope = lambda: A._apply_scope(a)

        def fake(_title, label, initial='', parent=None):
            asked.append((label, initial))
            return answer[0]
        asked = []
        with mock.patch.object(R, 'ask_text', fake):
            a.target_var.set('https://old.example')
            A._set_target_url(a)                        # cancelled
            A._set_scope(a)
            self.assertEqual(a.target_var.get(), 'https://old.example')
            self.assertEqual((seen, status), ([], []))
            answer[0] = ' https://new.example '
            A._set_target_url(a)
            answer[0] = '*.new.example/*'
            A._set_scope(a)
            answer[0] = ''                              # emptied: no limit
            A._set_scope(a)
        self.assertEqual(asked[0], ('Target URL:', 'https://old.example'))
        self.assertEqual(asked[1], ('Scope:', ''))
        self.assertEqual(asked[4], ('Scope:', '*.new.example/*'))
        self.assertEqual(a.target_var.get(), 'https://new.example')
        self.assertEqual(seen, ['*.new.example/*', ''])
        self.assertIn('Target URL: https://new.example', status)

    def test_merlin_button_gone(self):
        self.assertNotIn('merlin_btn', vars(self.app))
        self.assertNotIn('_merlin_icon', vars(self.app))
        for row in self.gui.statusbar_matrix():
            self.assertNotEqual(row.get('command'), '_open_wizard')
            self.assertNotEqual(row.get('attr'), 'merlin_btn')
        # No other widget anywhere in the toolbar/status bar opens the Wizard.
        self.app.calls.clear()
        for w in self._all_widgets():
            if isinstance(w, tk.Button) and w.cget('command'):
                try:
                    w.invoke()
                except Exception:
                    pass
        self.assertNotIn('_open_wizard', self.app.calls)

    def test_no_old_name_in_toolbar(self):
        for w in self._all_widgets():
            try:
                text = w.cget('text')
            except (tk.TclError, AttributeError):
                continue
            self.assertNotRegex(str(text), OLD_RE)


class UserFacingStringsTest(unittest.TestCase):
    def test_window_title(self):
        self.assertIn("self.root.title('MitMagick')", _src('app.py'))

    def test_report_defaults(self):
        meta = R.report_build({'generated': 'x'})['meta']
        self.assertEqual(meta['tool'], 'MitMagick')
        self.assertEqual(meta['title'], 'MitMagick reconnaissance report')
        html = R.report_to_html(R.report_build({'generated': 'x'}))
        self.assertIn('MitMagick', html)
        self.assertNotRegex(html, OLD_RE)
        dlg = _src('dialogs.py')                                  # dialog defaults
        self.assertIn("StringVar(value='MitMagick reconnaissance report')", dlg)
        self.assertIn("initialfile='mitmagick-report' + ext", dlg)

    def test_shell_banner(self):
        lines = []
        stub = types.SimpleNamespace(
            _configured=True, shell_url='http://h/s.php', param='cmd',
            method='GET',
            txt=types.SimpleNamespace(insert=lambda i, t, *tags: lines.append(t)))
        R.WebShellDialog._banner(stub)
        self.assertTrue(lines[0].startswith('MitMagick Sheller'))

    def test_ca_trust_hint(self):
        for plat in ('linux', 'darwin', 'win32'):
            hint = R.ca_trust_hint(plat)
            self.assertIn('MitMagick', hint, plat)
            self.assertNotRegex(hint, OLD_RE, plat)

    def test_ca_status_messages(self):
        src = _src('app.py')
        self.assertIn('MitMagick CA installed into the OS trust store.', src)
        self.assertIn("'Trust the MitMagick CA'", src)

    def test_port_hijack_message(self):
        """last_error is shown in the status bar — user-facing."""
        src = _src('proxy.py')
        i = src.index('another program answers on 127.0.0.1')
        msg = src[i:src.index('self.note_status', i)]
        self.assertNotRegex(msg, OLD_RE)
        self.assertIn('MitMagick', msg)


class RenamedIdentityTest(unittest.TestCase):
    """The identity is renamed too: CA CN/nickname, package, data dir and env
    vars (no migration, no fallback — pure rename)."""

    def test_ca_cn_and_nickname(self):
        # The CN/nickname is now the PROXY_CA_CN constant; assert its value and
        # that both the minted cert and the certutil import use it.
        src = _src('proxy.py')
        self.assertEqual(_G['PROXY_CA_CN'], 'MitMagick Proxy CA')
        self.assertIn("NameAttribute(NameOID.COMMON_NAME, PROXY_CA_CN)", src)
        self.assertIn("certutil, '-A', '-n', PROXY_CA_CN", src)

    def test_package_and_data_dir(self):
        self.assertEqual(R.__name__, 'mitmagick')
        self.assertEqual(_G['SETTINGS_DIR'], Path.home() / '.mitmagick')
        self.assertTrue(hasattr(R, 'MITMAGICK_ROOT'))

    def test_env_vars(self):
        self.assertIn("os.environ.get('MITMAGICK_FP_DB')", _src('fingerprint.py'))
        self.assertIn('MITMAGICK_ICON_OUT', (REPO / 'install.sh').read_text())


if __name__ == '__main__':
    unittest.main()
