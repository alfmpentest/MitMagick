"""Status-bar badges Ollama (+ the Proxy badge) — ai_badge_state still answers
for Selenium too.

- Selenium: ON iff its library is available, else ERR.
- Ollama follows the last Test Connection of the SAVED host:
  OFF (grey) while untested — app start included —, ERR (red) only after a
  test that failed, ON (green) after one that passed (ERR if the library is
  gone). A test of another host counts as untested.
- A result is session-only: every launch starts untested (badges OFF), since
  seed_ai_tested never restores a saved result (it could be stale).

Plus Manage AI: the label shows the saved result, resets to 'Not tested' when
the host is edited, and a passed test fills the model dropdown. The Claude
backend was removed: no Claude badge, its saved keys are dropped on load.
"""
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

# The module-level session state the badge logic reads (shared by the process).
_G = R.ai_badge_state.__globals__
C = _G['C']
ON = ('ON', C['ok'])
ERR = ('ERR', C['err'])
OFF = ('OFF', C['shadow'])
HOST = 'http://localhost:11434'


def rec(ok=True, host=HOST, models=('qwen3:4b', 'llama3.1:8b')):
    return {'host': host, 'ok': ok,
            'msg': ('●  Connected — %d model(s)' % len(models)) if ok
            else '✗  Could not connect',
            'models': list(models) if ok else []}


def _reset():
    _G['AI_TESTED'].update(ollama=None, claude=None)


class BadgeStateTest(unittest.TestCase):
    setUp = tearDown = staticmethod(_reset)

    def state(self, name, settings=None, available=True, tested=None):
        return R.ai_badge_state(name, settings or {}, available, tested)

    def test_selenium_follows_library(self):
        self.assertEqual(self.state('Selenium', available=True), ON)
        self.assertEqual(self.state('Selenium', available=False), ERR)

    def test_app_start_ollama_off(self):
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST}), OFF)
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST},
                                    available=False), OFF)

    def test_ollama_ok_after_test_of_saved_host(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST}), ON)

    def test_ollama_default_host_and_trailing_slash(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Ollama', {}), ON)
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST + '/'}), ON)

    def test_ollama_err_without_library(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST},
                                    available=False), ERR)

    def test_host_changed_after_test_is_off(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Ollama', {'ollama_host': 'http://other:1'}),
                         OFF)

    def test_failed_test_is_err(self):
        R.mark_ai_tested('ollama', rec())
        R.mark_ai_tested('ollama', rec(ok=False))
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST}), ERR)

    def test_explicit_tested_dict(self):
        s = {'ollama_host': HOST}
        self.assertEqual(self.state('Ollama', s, tested={'ollama': rec()}), ON)
        self.assertEqual(self.state('Ollama', s), OFF)   # global untouched

    def test_seed_ignores_saved_results(self):
        # A session always starts untested: seed_ai_tested never restores a saved
        # Test Connection result, so the badge reads OFF until this run is tested.
        R.seed_ai_tested({'ollama_test': rec(), 'claude_test': rec()})
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST}), OFF)
        self.assertIsNone(_G['AI_TESTED']['ollama'])
        self.assertIsNone(_G['AI_TESTED']['claude'])
        R.seed_ai_tested({'ollama_test': rec(ok=False)})
        self.assertEqual(self.state('Ollama', {'ollama_host': HOST}), OFF)

    def test_default_setting_is_untested(self):
        self.assertIsNone(R.DEFAULT_SETTINGS['ollama_test'])

    def test_set_ollama_test_updates_live_and_file(self):
        live, saved = {}, {}
        g = R.set_ollama_test.__globals__
        with mock.patch.dict(g, load_settings=lambda: {'font_size': 9},
                             save_settings=saved.update):
            R.set_ollama_test(rec(), live)
        self.assertEqual(live['ollama_test'], rec())
        self.assertEqual(saved, {'font_size': 9, 'ollama_test': rec()})

    def test_mark_tested_triggers_refresh(self):
        calls = []
        with mock.patch.dict(_G, _AI_BADGE_REFRESH=[lambda: calls.append(1)]):
            R.mark_ai_tested('ollama', rec())
        self.assertEqual(calls, [1])

    def test_refresh_is_noop_before_statusbar(self):
        with mock.patch.dict(_G, _AI_BADGE_REFRESH=[None]):
            R.refresh_ai_badges()       # must not raise


@unittest.skipIf(_root is None, 'no display for Tk')
class ConfigAiDialogTest(unittest.TestCase):
    def setUp(self):
        _reset()
        self.saved = []
        # Never touch the real settings file.
        p = mock.patch.dict(_G, set_ollama_test=self.saved.append)
        p.start()
        self.addCleanup(p.stop)
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.d = self._dialog({'ollama_host': HOST})

    def _dialog(self, settings):
        d = R.AISettingsDialog(self.top, settings, lambda s: None)
        d.withdraw()
        return d

    def tearDown(self):
        _reset()
        try:
            self.d.destroy()
        except tk.TclError:
            pass
        self.top.destroy()
        self.d = self.top = None
        settle()

    def test_no_status_text_in_dialog(self):
        # The OFF/ON/ERR status text was removed from Manage AI entirely — the
        # result lives only in the status-bar badge and the Model dropdown.
        self.assertFalse(hasattr(self.d, '_conn_lbl'))

    def test_successful_test_flips_badge_to_ok_and_persists(self):
        s = {'ollama_host': HOST}
        self.assertEqual(R.ai_badge_state('Ollama', s, True), OFF)
        self.d._conn_result(rec())
        self.assertEqual(R.ai_badge_state('Ollama', s, True), ON)   # badge → ON
        self.assertEqual(self.saved, [rec()])

    def test_failed_test_flips_badge_to_err(self):
        s = {'ollama_host': HOST}
        self.d._conn_result(rec())
        self.d._conn_result(rec(ok=False))
        # The failure shows only in the Model dropdown and the badge.
        self.assertEqual(self.d._model_btn._dd_options, ['ERR: not connected'])
        self.assertEqual(R.ai_badge_state('Ollama', s, True), ERR)

    def test_reopened_dialog_shows_saved_result(self):
        self.d._conn_result(rec())
        self.d.destroy()
        self.d = self._dialog({'ollama_host': HOST})
        # The in-session result survives a reopen: badge ON, Model dropdown lists
        # the saved models (not the placeholder).
        self.assertEqual(R.ai_badge_state('Ollama', {'ollama_host': HOST}, True), ON)
        self.assertIn('qwen3:4b', self.d._model_btn._dd_options)

    def test_editing_host_resets_to_not_tested(self):
        self.d._conn_result(rec())
        self.d._host_var.set('http://10.0.0.9:11434')
        self.assertEqual(R.ai_badge_state('Ollama',
                         {'ollama_host': 'http://10.0.0.9:11434'}, True), OFF)
        self.d._host_var.set(HOST)
        self.assertEqual(R.ai_badge_state('Ollama', {'ollama_host': HOST}, True), ON)

    def _picks(self):
        # the selectable (non-divider) options of the Ollama model dropdown
        divs = self.d._model_btn._dd_dividers
        return [o for o in self.d._model_btn._dd_options if o not in divs]

    def test_model_dropdown_lists_tested_models(self):
        # Before a test: just the placeholder. After: the server's models, each
        # under its family header (Llama / Qwen), the custom 'wizard-ai' gone.
        self.assertEqual(self.d._model_btn._dd_options, [self.d._NO_MODEL])
        self.d._conn_result(rec())
        self.assertEqual(self._picks(), ['llama3.1:8b', 'qwen3:4b'])
        self.assertIn(R.divider('Llama'), self.d._model_btn._dd_options)
        self.assertIn(R.divider('Qwen'), self.d._model_btn._dd_options)
        self.d._wizard_model_var.set('qwen3:4b')
        self.assertEqual(self.d._gather()['wizard_model'], 'qwen3:4b')

    def test_placeholder_gathers_as_empty_model(self):
        # The untested placeholder is not stored as a model name.
        self.assertEqual(self.d._wizard_model_var.get(), self.d._NO_MODEL)
        self.assertEqual(self.d._gather()['wizard_model'], '')

    def test_saved_model_not_on_server_stays_listed(self):
        self.d.destroy()
        self.d = self._dialog({'ollama_host': HOST, 'wizard_model': 'mine'})
        self.d._conn_result(rec())
        # 'mine' is kept and sectioned (family 'Mine') alongside the server's.
        self.assertEqual(self._picks(), ['llama3.1:8b', 'mine', 'qwen3:4b'])
        self.assertEqual(self.d._wizard_model_var.get(), 'mine')

    def test_no_temperature_control(self):
        # The temperature control was removed: no slider/var, and _gather does
        # not touch the saved temperature.
        self.assertFalse(hasattr(self.d, '_temp_var'))
        self.assertNotIn('temperature', self.d._gather())

    def test_model_and_host_on_one_line(self):
        # Model dropdown and Host entry share one frame (one line), with the Model
        # dropdown FIRST; the row's col-0 label is 'Model:'.
        self.assertIs(self.d._model_btn.master, self.d._orow)
        self.assertIs(self.d._host_entry.master, self.d._orow)
        slaves = self.d._orow.pack_slaves()
        self.assertLess(slaves.index(self.d._model_btn),
                        slaves.index(self.d._host_entry))     # model before host
        self.assertEqual(int(self.d._orow.grid_info()['column']), 1)
        self.assertEqual(self.d._omodel_lbl.cget('text'), 'Model:')
        self.assertEqual(self.d._host_inline_lbl.cget('text'), 'Host:')

    def test_field_widths(self):
        # Provider / Host / Ollama-model / Claude-model all share one width.
        pw = int(self.d._provider_btn.cget('width'))
        self.assertEqual(int(self.d._host_entry.cget('width')), pw)
        self.assertEqual(int(self.d._model_btn.cget('width')), pw)       # Ollama model
        self.assertEqual(int(self.d._claude_model_btn.cget('width')), pw)

    def _button_bar(self):
        for w in self.d.winfo_children():
            if isinstance(w, tk.Frame):
                texts = [c.cget('text') for c in w.winfo_children()
                         if 'text' in c.keys()]
                if 'Test Connection' in texts and 'Apply' in texts:
                    return w
        return None

    def test_test_connection_on_the_apply_line(self):
        # Test Connection sits in the bottom button bar — the same line as Apply —
        # as the bottom-left control, not in a separate body row.
        bar = self._button_bar()
        self.assertIsNotNone(bar)
        byname = {w.cget('text'): w for w in bar.winfo_children()
                  if 'text' in w.keys()}
        self.assertEqual(byname['Test Connection'].pack_info()['side'], 'left')
        self.assertEqual(byname['Apply'].pack_info()['side'], 'right')

    def test_wizard_block_above_provider(self):
        # The Wizard animation line sits at the top (row 0, spanning both columns);
        # the Provider row is pushed down past the separator.
        page = self.d._prow.master
        self.assertTrue(page.grid_slaves(row=0, column=0))      # wizard line at top
        self.assertGreater(int(self.d._prow.grid_info()['row']), 0)

    def test_missing_library_test_fails(self):
        with mock.patch.dict(_G, REQUESTS_AVAILABLE=True, OLLAMA_AVAILABLE=False):
            self.d._test_connection()
        self.assertEqual(self.d._model_btn._dd_options, ['ERR: not connected'])
        self.assertEqual(R.ai_badge_state('Ollama', {'ollama_host': HOST}, True),
                         ERR)

    def test_install_cluster_on_provider_line_ollama_only(self):
        # 2×2 layout: the install cluster (Install: dropdown + button) shares the
        # PROVIDER line (packed into _prow, to the right of the provider dropdown),
        # and the model+host share the next line. Install is hidden for Claude.
        self.assertEqual(self.d._install_go.cget('text'), 'Install model')
        self.assertEqual(self.d._install_lbl.cget('text'), 'Install:')
        self.assertIs(self.d._irow.master, self.d._prow)            # on provider line
        self.assertIs(self.d._provider_btn.master, self.d._prow)
        provider_row = int(self.d._prow.grid_info()['row'])
        model_row = int(self.d._orow.grid_info()['row'])
        self.assertLess(provider_row, model_row)            # provider line above model
        self.assertEqual(self.d._irow.winfo_manager(), 'pack')      # shown for Ollama
        self.d._provider_var.set('Claude')
        self.d._sync_provider()
        self.assertEqual(self.d._irow.winfo_manager(), '')          # hidden for Claude

    def _login_in_install_slot(self):
        # With Claude, the login button takes the Install-model button's exact
        # slot on the Provider line: same x, width and height.
        self.d._provider_var.set('Claude')
        self.d._sync_provider()
        self.d.update_idletasks()
        self.d._align_wizard_buttons()
        btn = self.d._claude_login_btn
        self.assertEqual(btn.winfo_manager(), 'place')
        _chat, (mx, mw, mh) = self.d._wizard_button_slots()
        info = btn.place_info()
        x = (self.d._wrow.winfo_rootx() + mx) - self.d._prow.winfo_rootx()
        self.assertEqual(int(info['x']), x)
        self.assertEqual(int(info['width']), max(mw, btn.winfo_reqwidth()))
        self.assertEqual(int(info['height']), mh)

    def test_login_button_on_provider_line_in_install_slot(self):
        # The Claude login button shares the Provider line (in _prow), in the
        # Install-model button's slot.
        self.assertIs(self.d._claude_login_btn.master, self.d._prow)
        self._login_in_install_slot()

    def test_install_dropdown_width_fits_longest_and_host_aligns(self):
        # Install dropdown is sized to the longest installable name (+▾/pad) so it
        # never resizes as the selection changes; and its left border aligns with
        # the Host textline's left border.
        self.d.update_idletasks()
        self.d._install_var.set('qwen2.5-coder:7b')            # the longest name
        self.d.update_idletasks()
        wide = self.d._install_btn.winfo_reqwidth()
        self.d._install_var.set('phi4')                       # a short one
        self.d.update_idletasks()
        self.assertEqual(self.d._install_btn.winfo_reqwidth(), wide)   # no resize
        self.assertEqual(self.d._install_btn.winfo_rootx(),
                         self.d._host_entry.winfo_rootx())    # left borders align

    def test_wizard_and_data_on_one_line(self):
        # Wizard animation toggle + the two Clear buttons live on ONE line (the
        # top row, columns 0-1), and the label reads 'Wizard animation:'.
        page = self.d._prow.master
        frame = page.grid_slaves(row=0, column=0)[0]
        texts = [w.cget('text') for w in frame.winfo_children() if 'text' in w.keys()]
        self.assertIn('Wizard animation:', texts)
        self.assertIn('Clear chat history', texts)
        self.assertIn('Clear AI memory', texts)

    def test_install_model_pulls_selected_onto_host(self):
        calls, done = [], []

        def run_now(target=None, **_k):     # run the "thread" body synchronously
            class _T:
                daemon = True

                def start(self_):
                    target()
            return _T()

        class _Inbox:                       # run posted callbacks immediately
            def post(self_, fn):
                fn()

        with mock.patch.dict(
                _G, OLLAMA_AVAILABLE=True,
                ollama_pull=lambda h, m: (calls.append((h, m)) or (True, 'ok'))), \
             mock.patch.object(R.threading, 'Thread', run_now), \
             mock.patch.object(R.UiInbox, 'of',
                               classmethod(lambda cls, w: _Inbox())), \
             mock.patch.object(self.d, '_test_connection',
                               side_effect=lambda: done.append(1)):
            self.d._install_var.set('qwen3:4b')
            self.d._install_model()
        self.assertEqual([m for _h, m in calls], ['qwen3:4b'])   # the chosen model
        self.assertEqual(self.d._install_go.cget('text'), 'Install model')  # restored
        self.assertEqual(done, [1])                      # Model list refreshed on ok

    def apply(self):
        """_apply without touching the real settings file."""
        g = R.SettingsDialog._apply.__globals__
        with mock.patch.dict(g, save_settings=lambda s: None):
            self.d._apply()
        return self.d.settings

    def test_change_host_and_apply_reverts_to_off(self):
        self.d._conn_result(rec())
        self.assertEqual(R.ai_badge_state('Ollama', self.apply(), True), ON)
        self.d._host_var.set('http://10.0.0.9:11434')
        self.assertEqual(R.ai_badge_state('Ollama', self.apply(), True), OFF)

    def test_apply_refreshes_badges(self):
        calls = []
        g = R.SettingsDialog._apply.__globals__
        with mock.patch.dict(g, save_settings=lambda s: None,
                             refresh_ai_badges=lambda: calls.append(1)):
            self.d._apply()
        self.assertEqual(calls, [1])

    def test_provider_picker_and_claude_model(self):
        # The provider picker and the Claude model dropdown are present…
        for attr in ('_provider_var', '_provider_btn', '_claude_model_var',
                     '_claude_model_btn'):
            self.assertTrue(hasattr(self.d, attr), attr)
        # …but the old API-token backend's fields stay gone.
        for attr in ('_claude_token_var', '_claude_modelfile_var'):
            self.assertFalse(hasattr(self.d, attr), attr)
        self.assertEqual(set(self.d._gather()),
                         {'ai_provider', 'wizard_model', 'ollama_host',
                          'claude_model', 'wizard_enabled'})

    def test_picking_provider_swaps_fields(self):
        # Only the selected provider's field row is shown (grid-managed); the
        # other's is removed. Ollama's host+model live in one frame (_orow).
        self.d._provider_var.set('Claude')
        self.d._sync_provider()
        self.assertEqual(self.d._orow.winfo_manager(), '')               # hidden
        self.assertEqual(self.d._omodel_lbl.winfo_manager(), '')         # hidden
        self.assertEqual(self.d._claude_model_btn.winfo_manager(), 'grid')
        self.d._provider_var.set('Ollama')
        self.d._sync_provider()
        self.assertEqual(self.d._claude_model_btn.winfo_manager(), '')
        self.assertEqual(self.d._orow.winfo_manager(), 'grid')
        self.assertEqual(self.d._omodel_lbl.winfo_manager(), 'grid')

    def test_login_button_is_claude_only_and_no_ellipsis(self):
        # The "Log in to Claude" button (no ellipsis) shows only for Claude, in
        # the Install-model button's slot on the Provider line.
        self.assertEqual(self.d._claude_login_btn.cget('text'), 'Log in to Claude')
        self._login_in_install_slot()
        self.d._provider_var.set('Ollama')
        self.d._sync_provider()
        self.assertEqual(self.d._claude_login_btn.winfo_manager(), '')

    def test_login_launches_claude_auth_login_silently(self):
        # Clicking it starts `claude auth login` with NO terminal — a detached
        # background process (the CLI opens the browser itself).
        calls = []
        with mock.patch.dict(_G, claude_cli_available=lambda: True), \
             mock.patch.object(R.subprocess, 'Popen',
                               side_effect=lambda argv, *a, **k: calls.append((argv, k))):
            self.d._provider_var.set('Claude')
            self.d._sync_provider()
            self.d._claude_login()
        self.assertEqual(len(calls), 1)
        argv, kw = calls[0]
        self.assertEqual(argv, ['claude', 'auth', 'login'])      # no terminal wrapper
        self.assertEqual(kw.get('start_new_session'), True)      # detached
        self.assertEqual(kw.get('stdin'), R.subprocess.DEVNULL)  # silent stdio

    def test_login_reports_when_cli_missing(self):
        with mock.patch.dict(_G, claude_cli_available=lambda: False):
            ok, msg = R.launch_claude_login()
        self.assertFalse(ok)
        self.assertIn('install', msg.lower())

    def test_gather_claude_provider(self):
        self.d._provider_var.set('Claude')
        self.d._claude_model_var.set('Opus 5.5')          # display label
        g = self.d._gather()
        self.assertEqual(g['ai_provider'], 'claude')
        self.assertEqual(g['claude_model'], 'claude-opus-5-5')  # stored CLI arg

    def test_claude_dropdown_sectioned_by_family(self):
        self.d._provider_var.set('Claude')
        self.d._sync_provider()
        opts = self.d._claude_model_btn._dd_options
        self.assertIn('Default', opts)
        self.assertIn(R.divider('Opus'), opts)
        # EVERY version of a family is listed, not just the latest.
        self.assertIn('Opus 5.5', opts)
        self.assertIn('Opus 4.8', opts)
        self.assertIn(R.divider('Sonnet'), opts)
        self.assertIn('Sonnet 4.6', opts)
        self.assertIn(R.divider('Haiku'), opts)
        self.assertIn(R.divider('Fable'), opts)
        # Each family divider appears once, even with several versions under it.
        self.assertEqual(opts.count(R.divider('Opus')), 1)
        self.assertEqual(R.claude_model_arg('Opus 4.8'), 'claude-opus-4-8')

    def test_claude_model_label_arg_roundtrip(self):
        self.assertEqual(R.claude_model_arg('Opus 5.5'), 'claude-opus-5-5')
        self.assertEqual(R.claude_model_label('claude-opus-5-5'), 'Opus 5.5')
        self.assertEqual(R.claude_model_label('mystery'), 'Default')  # fallback
        self.assertEqual(R.claude_model_arg('mystery'), 'default')

    def test_saved_claude_arg_shows_its_label(self):
        self.d.destroy()
        self.d = self._dialog({'ai_provider': 'claude',
                               'claude_model': 'claude-sonnet-5-5'})
        self.assertEqual(self.d._claude_model_var.get(), 'Sonnet 5.5')

    def test_ollama_model_sections_group_by_family(self):
        opts, divs = R.ollama_model_sections(
            ['qwen3:4b', 'qwen2.5:7b', 'llama3.1:8b'])
        self.assertEqual([o for o in opts if o not in divs],
                         ['llama3.1:8b', 'qwen2.5:7b', 'qwen3:4b'])
        self.assertIn(R.divider('Llama'), opts)
        self.assertIn(R.divider('Qwen'), opts)


@unittest.skipIf(_root is None, 'no display for Tk')
class StatusBarRefreshTest(unittest.TestCase):
    """Both live AI badges (gui.refresh_ai_badges) render
    '<Provider>: OFF|ON|ERR'; each is scored on its own."""

    def setUp(self):
        _reset()
        self.frame = tk.Frame(_root)
        self.app = types.SimpleNamespace(settings={'ollama_host': HOST})
        self.app.ollama_badge = tk.Label(self.frame)   # both badges are shown
        self.app.claude_badge = tk.Label(self.frame)
        gui_cls = _G['gui']
        self.gui = gui_cls.__new__(gui_cls)     # no window: only the badge logic
        self.gui.app = self.app

    def tearDown(self):
        _reset()
        self.frame.destroy()
        settle()

    def ollama(self):
        return self.app.ollama_badge.cget('text')

    def claude(self):
        return self.app.claude_badge.cget('text')

    def test_start_then_tests_flip_to_ok(self):
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=True,
                             claude_cli_available=lambda: False):
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Ollama: OFF')
            self.assertEqual(str(self.app.ollama_badge.cget('fg')), C['shadow'])
            # Claude is a separate badge, scored on its own (CLI absent → ERR only
            # after a failed test; untested → OFF).
            self.assertEqual(self.claude(), 'Claude: OFF')
            R.mark_ai_tested('ollama', rec())
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Ollama: ON')
            self.assertEqual(str(self.app.ollama_badge.cget('fg')), C['ok'])
            self.assertEqual(self.claude(), 'Claude: OFF')     # untouched by Ollama

    def test_missing_library_is_err(self):
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=False):
            R.mark_ai_tested('ollama', rec())
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Ollama: ERR')
            self.assertEqual(str(self.app.ollama_badge.cget('fg')), C['err'])

    def test_claude_badge_scored_independently(self):
        # The Claude badge: OFF until tested, ERR only on a failed test, ON on a
        # passed one — all while Ollama stays OFF.
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=True,
                             claude_cli_available=lambda: True):
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: OFF')
            self.assertEqual(self.ollama(), 'Ollama: OFF')
            R.mark_ai_tested('claude', {'ok': True, 'msg': 'x', 'models': []})
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: ON')
            R.mark_ai_tested('claude', {'ok': False, 'msg': 'x', 'models': []})
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: ERR')
            self.assertEqual(self.ollama(), 'Ollama: OFF')


class _FakeProxy:
    def __init__(self, running, port=8080):
        self._running, self.port = running, port

    def running(self):
        return self._running


class ProxyBadgeStateTest(unittest.TestCase):
    """The Proxy badge (in the old Selenium slot): ON :port while the listener
    runs, OFF otherwise."""

    def test_running_shows_port(self):
        self.assertEqual(R.proxy_badge_state(_FakeProxy(True, 8081)),
                         ('Proxy: ON :8081', C['ok']))

    def test_stopped_or_missing_is_off(self):
        self.assertEqual(R.proxy_badge_state(_FakeProxy(False)),
                         ('Proxy: OFF', C['err']))
        self.assertEqual(R.proxy_badge_state(None), ('Proxy: OFF', C['err']))

    def test_refresh_is_noop_before_statusbar(self):
        with mock.patch.dict(_G, _PROXY_BADGE_REFRESH=[None]):
            R.refresh_proxy_badge()       # must not raise


class StatusBarMatrixTest(unittest.TestCase):
    """Status bar = the log line + Proxy badge + both AI badges (Ollama on the
    left, Claude on its right); no Nodes counter, no Selenium badge."""

    def test_rows(self):
        gui_cls = _G['gui']
        g = gui_cls.__new__(gui_cls)
        g.app = types.SimpleNamespace(settings={}, proxy=_FakeProxy(True, 8080))
        rows = g.statusbar_matrix()
        attrs = [r.get('attr') for r in rows]
        # side='right' packs first-appended rightmost, so Claude is appended
        # before Ollama → Ollama renders to the left of Claude.
        self.assertEqual(attrs, ['status_lbl', 'claude_badge', 'ollama_badge',
                                 'proxy_badge'])
        self.assertFalse(any(r.get('var') == 'count_var' for r in rows))
        self.assertEqual(rows[-1]['text'], 'Proxy: ON :8080')

    def test_both_ai_badges_present(self):
        gui_cls = _G['gui']
        g = gui_cls.__new__(gui_cls)
        g.app = types.SimpleNamespace(settings={}, proxy=_FakeProxy(False))
        rows = {r['attr']: r for r in g.statusbar_matrix() if 'badge' in str(r.get('attr'))}
        self.assertTrue(rows['ollama_badge']['text'].startswith('Ollama:'))
        self.assertTrue(rows['claude_badge']['text'].startswith('Claude:'))


class ClaudeCliBackendTest(unittest.TestCase):
    """The Claude backend is back as a CLI-driven provider (no API key): a
    `claude_cli` client class and a model list exist, and 'ai_provider' /
    'claude_model' are real settings. The old Anthropic-SDK/API backend stays
    gone, and its token/modelfile/system keys are still dropped on load."""

    def test_claude_cli_backend_present(self):
        self.assertIn('claude_cli', _G)
        self.assertIn('CLAUDE_MODELS', _G)
        self.assertEqual(_G['CLAUDE_MODELS'][0], 'default')
        # The old Anthropic-SDK/API backend is still gone.
        for name in ('parse_modelfile', 'ANTHROPIC_AVAILABLE', 'anthropic_lib'):
            self.assertNotIn(name, _G, name)
        self.assertEqual(R.DEFAULT_SETTINGS.get('ai_provider'), 'ollama')
        self.assertIn('claude_model', R.DEFAULT_SETTINGS)
        self.assertEqual(set(_G['AI_TESTED']), {'ollama', 'claude'})

    def test_old_api_keys_dropped_but_provider_kept_on_load(self):
        import json, tempfile, pathlib
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / 'settings.json'
            f.write_text(json.dumps({'claude_token': 'sk-ant-x',
                                     'ai_provider': 'claude',
                                     'claude_model': 'opus', 'font_size': 11}))
            g = R.load_settings.__globals__
            with mock.patch.dict(g, SETTINGS_FILE=f):
                s = R.load_settings()
        for k in R.RETIRED_SETTINGS:
            self.assertNotIn(k, s)             # retired API keys erased
        self.assertNotIn('claude_token', s)
        self.assertEqual(s['ai_provider'], 'claude')   # real settings kept
        self.assertEqual(s['claude_model'], 'opus')
        self.assertEqual(s['font_size'], 11)


if __name__ == '__main__':
    unittest.main()
