"""Status-bar badges Local (+ the Proxy badge) — ai_badge_state still answers
for Selenium too.

- Selenium: ON iff its library is available, else ERR.
- Local follows the last Test Connection of the SAVED host:
  OFF (grey) while untested — app start included —, ERR (red) only after a
  test that failed, ON (green) after one that passed (ERR if the library is
  gone). A test of another host counts as untested.
- A result is session-only: every launch starts untested (badges OFF), since
  seed_ai_tested never restores a saved result (it could be stale).

Plus Manage AI: the label shows the saved result, resets to 'Not tested' when
the host is edited, and a passed test fills the model dropdown. The Claude
backend was removed: no Claude badge, its saved keys are dropped on load.
"""
import json
import types
import unittest
from unittest import mock

import _bootstrap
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
        self.assertEqual(self.state('Local', {'ollama_host': HOST}), OFF)
        self.assertEqual(self.state('Local', {'ollama_host': HOST},
                                    available=False), OFF)

    def test_ollama_ok_after_test_of_saved_host(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Local', {'ollama_host': HOST}), ON)

    def test_ollama_default_host_and_trailing_slash(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Local', {}), ON)
        self.assertEqual(self.state('Local', {'ollama_host': HOST + '/'}), ON)

    def test_ollama_err_without_library(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Local', {'ollama_host': HOST},
                                    available=False), ERR)

    def test_host_changed_after_test_is_off(self):
        R.mark_ai_tested('ollama', rec())
        self.assertEqual(self.state('Local', {'ollama_host': 'http://other:1'}),
                         OFF)

    def test_failed_test_is_err(self):
        R.mark_ai_tested('ollama', rec())
        R.mark_ai_tested('ollama', rec(ok=False))
        self.assertEqual(self.state('Local', {'ollama_host': HOST}), ERR)

    def test_explicit_tested_dict(self):
        s = {'ollama_host': HOST}
        self.assertEqual(self.state('Local', s, tested={'ollama': rec()}), ON)
        self.assertEqual(self.state('Local', s), OFF)   # global untouched

    def test_seed_ignores_saved_results(self):
        # A session always starts untested: seed_ai_tested never restores a saved
        # Test Connection result, so the badge reads OFF until this run is tested.
        R.seed_ai_tested({'ollama_test': rec(), 'claude_test': rec()})
        self.assertEqual(self.state('Local', {'ollama_host': HOST}), OFF)
        self.assertIsNone(_G['AI_TESTED']['ollama'])
        self.assertIsNone(_G['AI_TESTED']['claude'])
        R.seed_ai_tested({'ollama_test': rec(ok=False)})
        self.assertEqual(self.state('Local', {'ollama_host': HOST}), OFF)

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
        self.assertEqual(R.ai_badge_state('Local', s, True), OFF)
        self.d._conn_result(rec())
        self.assertEqual(R.ai_badge_state('Local', s, True), ON)   # badge → ON
        self.assertEqual(self.saved, [rec()])

    def test_failed_test_flips_badge_to_err(self):
        s = {'ollama_host': HOST}
        self.d._conn_result(rec())
        self.d._conn_result(rec(ok=False))
        # The failure shows only in the Model dropdown and the badge.
        self.assertEqual(self.d._model_btn._dd_options, ['ERR: not connected'])
        self.assertEqual(R.ai_badge_state('Local', s, True), ERR)

    def test_reopened_dialog_shows_saved_result(self):
        self.d._conn_result(rec())
        self.d.destroy()
        self.d = self._dialog({'ollama_host': HOST})
        # The in-session result survives a reopen: badge ON, Model dropdown lists
        # the saved models (not the placeholder).
        self.assertEqual(R.ai_badge_state('Local', {'ollama_host': HOST}, True), ON)
        self.assertIn('qwen3:4b', self.d._model_btn._dd_options)

    def test_editing_host_resets_to_not_tested(self):
        self.d._conn_result(rec())
        self.d._host_var.set('http://10.0.0.9:11434')
        self.assertEqual(R.ai_badge_state('Local',
                         {'ollama_host': 'http://10.0.0.9:11434'}, True), OFF)
        self.d._host_var.set(HOST)
        self.assertEqual(R.ai_badge_state('Local', {'ollama_host': HOST}, True), ON)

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
        self.assertIn(R.divider('llama3.1'), self.d._model_btn._dd_options)
        self.assertIn(R.divider('qwen3'), self.d._model_btn._dd_options)
        self.d._wizard_model_var.set('qwen3:4b')
        self.assertEqual(self.d._gather()['wizard_model'], 'qwen3:4b')

    def test_connected_server_with_no_models_says_so(self):
        # A passed test on a server with no model at all: the dropdown reads
        # '(no models installed)', not '(run Test first)', and it is not
        # stored as a model name.
        self.d._conn_result(rec(models=()))
        self.assertEqual(self.d._model_btn._dd_options, ['(no models installed)'])
        self.assertEqual(self.d._wizard_model_var.get(), '(no models installed)')
        self.assertEqual(self.d._gather()['wizard_model'], '')
        # Models installed later: the next test lists them.
        self.d._conn_result(rec())
        self.assertEqual(self._picks(), ['llama3.1:8b', 'qwen3:4b'])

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

    def test_sampling_sliders_side_by_side(self):
        # temperature, top_p and num_ctx: three sliders on ONE line (the row
        # under Engine/Quant + Hardware), saved by _gather.
        cells = self.d._srow.pack_slaves()
        self.assertEqual(len(cells), 3)
        self.assertTrue(all(c.pack_info()['side'] == 'left' for c in cells))
        self.d._temp_var.set(0.3)
        self.d._top_p_var.set(0.8)
        self.d._ctx_var.set(R.NUM_CTX_STEPS.index(32768))
        g = self.d._gather()
        self.assertEqual((g['temperature'], g['top_p'], g['num_ctx']),
                         (0.3, 0.8, 32768))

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
        self.assertEqual(R.ai_badge_state('Local', {'ollama_host': HOST}, True),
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
                ollama_pull=lambda h, m, *a, **k: (calls.append((h, m))
                                                    or (True, 'ok'))), \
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
        self.assertEqual(R.ai_badge_state('Local', self.apply(), True), ON)
        self.d._host_var.set('http://10.0.0.9:11434')
        self.assertEqual(R.ai_badge_state('Local', self.apply(), True), OFF)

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
                          'ollama_engine', 'engine_hosts', 'gguf_quant', 'gguf_install',
                          'temperature', 'top_p', 'num_ctx',
                          'claude_model', 'wizard_enabled'})

    def test_picking_provider_swaps_fields(self):
        # Only the selected provider's field row is shown (grid-managed); the
        # other's is removed. Ollama's host+model live in one frame (_orow).
        self.d._provider_var.set('Claude')
        self.d._sync_provider()
        self.assertEqual(self.d._orow.winfo_manager(), '')               # hidden
        self.assertEqual(self.d._omodel_lbl.winfo_manager(), '')         # hidden
        self.assertEqual(self.d._claude_model_btn.winfo_manager(), 'grid')
        self.d._provider_var.set('Local')
        self.d._sync_provider()
        self.assertEqual(self.d._claude_model_btn.winfo_manager(), '')
        self.assertEqual(self.d._orow.winfo_manager(), 'grid')
        self.assertEqual(self.d._omodel_lbl.winfo_manager(), 'grid')

    def test_login_button_is_claude_only_and_no_ellipsis(self):
        # The "Log in to Claude" button (no ellipsis) shows only for Claude, in
        # the Install-model button's slot on the Provider line.
        self.assertEqual(self.d._claude_login_btn.cget('text'), 'Log in to Claude')
        self._login_in_install_slot()
        self.d._provider_var.set('Local')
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

    def test_ollama_model_sections_group_by_model(self):
        # One section per model (no generic 'Qwen' family), all its versions in it.
        opts, divs = R.ollama_model_sections(
            ['qwen3:4b', 'qwen2.5:7b', 'llama3.1:8b', 'qwen3:8b',
             'qwen2.5-coder:7b'])
        self.assertEqual(opts, [
            R.divider('llama3.1'), 'llama3.1:8b',
            R.divider('qwen2.5'), 'qwen2.5:7b',
            R.divider('qwen2.5-coder'), 'qwen2.5-coder:7b',
            R.divider('qwen3'), 'qwen3:4b', 'qwen3:8b'])
        self.assertNotIn(R.divider('Qwen'), opts)


@unittest.skipIf(_root is None, 'no display for Tk')
class StatusBarRefreshTest(unittest.TestCase):
    """Both live AI badges (gui.refresh_ai_badges) render
    '<Provider>: OFF|ON|ERR'; each is scored on its own."""

    def setUp(self):
        _reset()
        self.frame = tk.Frame(_root)
        self.app = types.SimpleNamespace(settings={'ollama_host': HOST})
        self.app.local_badge = tk.Label(self.frame)   # both badges are shown
        self.app.claude_badge = tk.Label(self.frame)
        gui_cls = _G['gui']
        self.gui = gui_cls.__new__(gui_cls)     # no window: only the badge logic
        self.gui.app = self.app

    def tearDown(self):
        _reset()
        self.frame.destroy()
        settle()

    def ollama(self):
        return self.app.local_badge.cget('text')

    def claude(self):
        return self.app.claude_badge.cget('text')

    def test_start_then_tests_flip_to_ok(self):
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=True,
                             claude_cli_available=lambda: False):
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Local: OFF')
            self.assertEqual(str(self.app.local_badge.cget('fg')), C['shadow'])
            # Claude is a separate badge, scored on its own (CLI absent → ERR only
            # after a failed test; untested → OFF).
            self.assertEqual(self.claude(), 'Claude: OFF')
            R.mark_ai_tested('ollama', rec())
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Local: ON')
            self.assertEqual(str(self.app.local_badge.cget('fg')), C['ok'])
            self.assertEqual(self.claude(), 'Claude: OFF')     # untouched by Ollama

    def test_missing_library_is_err(self):
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=False):
            R.mark_ai_tested('ollama', rec())
            self.gui.refresh_ai_badges()
            self.assertEqual(self.ollama(), 'Local: ERR')
            self.assertEqual(str(self.app.local_badge.cget('fg')), C['err'])

    def test_claude_badge_scored_independently(self):
        # The Claude badge: OFF until tested, ERR only on a failed test, ON on a
        # passed one — all while Ollama stays OFF.
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=True,
                             claude_cli_available=lambda: True):
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: OFF')
            self.assertEqual(self.ollama(), 'Local: OFF')
            R.mark_ai_tested('claude', {'ok': True, 'msg': 'x', 'models': []})
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: ON')
            R.mark_ai_tested('claude', {'ok': False, 'msg': 'x', 'models': []})
            self.gui.refresh_ai_badges()
            self.assertEqual(self.claude(), 'Claude: ERR')
            self.assertEqual(self.ollama(), 'Local: OFF')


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
    """Status bar = the log line + Proxy badge + both AI badges (Local on the
    left, Claude on its right); no Nodes counter, no Selenium badge."""

    def test_rows(self):
        gui_cls = _G['gui']
        g = gui_cls.__new__(gui_cls)
        g.app = types.SimpleNamespace(settings={}, proxy=_FakeProxy(True, 8080))
        rows = g.statusbar_matrix()
        attrs = [r.get('attr') for r in rows]
        # side='right' packs first-appended rightmost, so Claude is appended
        # before Local → Local renders to the left of Claude.
        self.assertEqual(attrs, ['status_lbl', 'claude_badge', 'local_badge',
                                 'proxy_badge'])
        self.assertFalse(any(r.get('var') == 'count_var' for r in rows))
        self.assertEqual(rows[-1]['text'], 'Proxy: ON :8080')

    def test_both_ai_badges_present(self):
        gui_cls = _G['gui']
        g = gui_cls.__new__(gui_cls)
        g.app = types.SimpleNamespace(settings={}, proxy=_FakeProxy(False))
        rows = {r['attr']: r for r in g.statusbar_matrix() if 'badge' in str(r.get('attr'))}
        self.assertTrue(rows['local_badge']['text'].startswith('Local:'))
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


class EngineAndGgufTest(unittest.TestCase):
    """Manage AI ▸ Ollama: the Engine (Ollama / llama.cpp / Strata) and the GGUF
    Quant used to install a Hugging Face GGUF (Unsloth Qwen4-35B-A3B)."""

    def setUp(self):
        _reset()
        import tempfile, pathlib
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.catalog = pathlib.Path(tmp.name) / 'gguf_catalog.json'
        self.catalog.write_text(json.dumps([
            'unsloth/Qwen4-35B-A3B-GGUF', 'unsloth/Qwen3-8B-GGUF',
            'unsloth/Qwen3-14B-GGUF', 'unsloth/gemma-4-E4B-it-GGUF',
            'unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF']))
        # No real settings file, no real catalog cache, no network.
        p = mock.patch.dict(_G, set_ollama_test=lambda rec: None,
                            GGUF_CATALOG_FILE=self.catalog,
                            fetch_gguf_catalog=lambda *a, **k: [])
        p.start()
        self.addCleanup(p.stop)
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.d = R.AISettingsDialog(self.top, {'ollama_host': HOST},
                                    lambda s: None)
        self.d.withdraw()

    def tearDown(self):
        _reset()
        try:
            self.d.destroy()
        except tk.TclError:
            pass
        self.top.destroy()
        settle()

    def test_install_name_appends_quant(self):
        self.assertEqual(R.ollama_install_name('Qwen4-35B-A3B', 'UD-IQ4_XS'),
                         'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-IQ4_XS')
        # an unknown quant falls back to the default (never a 3-bit one)
        self.assertEqual(R.ollama_install_name('Qwen4-35B-A3B', 'Q3_K_M'),
                         'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M')
        self.assertEqual(R.ollama_install_name('qwen3:4b', 'UD-IQ4_XS'),
                         'qwen3:4b')
        self.assertEqual(R.DEFAULT_INSTALL, 'Qwen4-35B-A3B')
        self.assertFalse([q for q in R.GGUF_QUANTS if 'Q3' in q or 'Q2' in q])

    def test_hf_models_group_by_repo_family(self):
        opts, _divs = R.ollama_model_sections(
            ['hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M', 'qwen3:4b',
             'qwen4-35b-a3b:ud-q4_k_m'])
        self.assertEqual(opts, [
            R.divider('qwen3'), 'qwen3:4b',
            R.divider('Qwen4'), 'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M',
            'qwen4-35b-a3b:ud-q4_k_m'])
        self.assertEqual(R.short_model_name(
            'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M'), 'Qwen4-35B-A3B:UD-Q4_K_M')

    def test_available_quants(self):
        files = {'x/a-GGUF': ['a-Q5_1.gguf'], 'x/b-GGUF': ['b.Q4_K_M.gguf'],
                 'x/c-GGUF': ['c.IQ4_XS.gguf']}
        alts = {'m (O)': ['x/a-GGUF'], 'n (O)': ['x/a-GGUF', 'x/b-GGUF'],
                'p (O)': ['x/c-GGUF']}
        with mock.patch.dict(_G, hf_gguf_files=lambda r, q: [
                (f, 1) for f in files[r]]), \
                mock.patch.dict(_G['_GGUF_ALTS'], alts), \
                mock.patch.dict(_G['_GGUF_NAMES'],
                                {n: r[0] for n, r in alts.items()}):
            get = _bootstrap.REAL_GGUF_AVAILABLE_QUANTS
            self.assertEqual(get('m (O)'), [])
            # Q4_K_XL falls back to Q4_K_M, as the install does
            self.assertEqual(get('13 GB · n (O)'), ['UD-Q4_K_M', 'UD-Q4_K_XL'])
            self.assertEqual(get('p (O)'), ['UD-IQ4_XS'])

    def test_quant_none_available(self):
        d = self.d
        d._sync_engine_state()
        d._quant_var.set('UD-Q4_K_M')
        d._quants_known.update({'Qwen3-8B': [], 'Qwen3-14B': ['UD-IQ4_XS'],
                                'Qwen4-35B-A3B': list(R.GGUF_QUANTS)})

        def pick(name):
            d._install_var.set(name)
            d._check_quants()
            return (d._quant_var.get(), d._quant_btn._dd_options,
                    str(d._install_go.cget('state')))
        none = R.NO_GGUF_QUANT
        self.assertEqual(none, 'None available')
        self.assertEqual(pick('Qwen3-8B'), (none, [none], 'disabled'))
        with _sync_install() as (dl, _pop):
            d._install_model()
        dl.assert_not_called()
        self.assertEqual(d._gather()['gguf_quant'], 'UD-Q4_K_M')  # kept
        d._sync_engine_state()                                    # and stable
        self.assertEqual(d._quant_var.get(), none)
        self.assertEqual(pick('Qwen3-14B'),
                         ('UD-IQ4_XS', ['UD-IQ4_XS'], 'normal'))
        self.assertEqual(pick('Qwen4-35B-A3B'),
                         ('UD-Q4_K_M', list(R.GGUF_QUANTS), 'normal'))

    def test_quants_looked_up_again_after_catalog_refresh(self):
        d, posted, ran = self.d, [], []
        found = {'quants': []}

        class Thread:                      # runs when the test says so
            def __init__(self, target, daemon=None):
                self.start = lambda: ran.append(target)
        with mock.patch.dict(_G, gguf_available_quants=lambda n: found['quants'],
                             UiInbox=mock.Mock(**{'of.return_value.post':
                                                  posted.append})), \
                mock.patch.object(_G['threading'], 'Thread', Thread):
            def step():
                ran.pop(0)()
                posted.pop(0)()
            d._quants_known, d._quants_asked = {}, set()
            d._gguf_fetching = False
            d._fetch_gguf_catalog()
            d._install_var.set('Qwen3-8B')
            d._check_quants()
            refresh, stale = ran.pop(0), ran.pop(0)
            stale()                        # looked up on the old catalog…
            refresh()
            posted.pop(1)()                # …the refresh lands first
            posted.pop(0)()                # …the old result is dropped
            self.assertNotIn('Qwen3-8B', d._quants_known)
            found['quants'] = ['UD-Q4_K_M']
            step()
        self.assertEqual(d._quants_known, {'Qwen3-8B': ['UD-Q4_K_M']})
        self.assertEqual(d._quant_btn._dd_options, ['UD-Q4_K_M'])

    def test_quant_always_enabled(self):
        self.d._install_var.set('qwen3:4b')
        self.assertEqual(str(self.d._quant_btn.cget('state')), 'normal')
        self.d._quant_var.set('UD-IQ4_XS')
        self.assertEqual(self.d._gather()['gguf_quant'], 'UD-IQ4_XS')

    def test_each_engine_has_its_own_host(self):
        self.d._host_var.set('http://10.0.0.9:11434/')
        self._switch('Strata')
        self.d._host_var.set('http://10.0.0.9:9000')
        self._switch('llama.cpp')
        self.assertEqual(self.d._host_var.get(), 'http://localhost:8081')
        self._switch('Strata')
        self.assertEqual(self.d._host_var.get(), 'http://10.0.0.9:9000')
        g = self.d._gather()
        self.assertEqual(g['ollama_host'], 'http://10.0.0.9:9000')
        self.assertEqual(g['engine_hosts'], {
            'ollama': 'http://10.0.0.9:11434',
            'llamacpp': 'http://localhost:8081',
            'strata': 'http://10.0.0.9:9000'})
        self.assertEqual(R.engine_hosts(g), g['engine_hosts'])   # a restart
        self.d._host_var.set('')                   # blank = the engine's default
        self.assertEqual(self.d._gather()['ollama_host'], 'http://localhost:8082')

    def test_old_settings_get_engine_hosts(self):
        h = R.engine_hosts({'ollama_host': HOST, 'ollama_engine': 'llamacpp'})
        self.assertEqual((h['ollama'], h['llamacpp']),
                         (HOST, 'http://localhost:8081'))
        h = R.engine_hosts({'ollama_host': 'http://x:1', 'ollama_engine': 'strata'})
        self.assertEqual((h['ollama'], h['strata']), (HOST, 'http://x:1'))

    def test_engine_switch_sets_host_and_keeps_install(self):
        for label, key in (('llama.cpp', 'llamacpp'), ('Strata', 'strata'),
                           ('Ollama', 'ollama')):
            self.d._engine_var.set(label)
            self.d._sync_engine()
            self.assertEqual(self.d._host_var.get(), R.ENGINE_HOSTS[key])
            self.assertEqual(str(self.d._install_go.cget('state')), 'normal')
            self.assertEqual(self.d._gather()['ollama_engine'], key)

    def _picks(self):
        divs = self.d._model_btn._dd_dividers
        return [o for o in self.d._model_btn._dd_options if o not in divs]

    def _switch(self, label):
        self.d._engine_var.set(label)
        self.d._sync_engine()

    def test_model_list_only_of_selected_engine(self):
        self.d._conn_result(rec())
        self.d._wizard_model_var.set('qwen3:4b')
        # untested engine: nothing of Ollama's is listed or saved
        self._switch('llama.cpp')
        self.assertEqual(self.d._model_btn._dd_options, [self.d._NO_MODEL])
        self.assertEqual(self.d._gather()['wizard_model'], '')
        # tested: its own models only
        self.d._conn_result(dict(
            rec(host=R.ENGINE_HOSTS['llamacpp'], models=('mine.gguf',)),
            engine='llamacpp'))
        self.assertEqual(self._picks(), ['mine.gguf'])
        self._switch('Strata')
        self.assertEqual(self.d._model_btn._dd_options, [self.d._NO_MODEL])
        # each engine gets its own pick back
        self._switch('llama.cpp')
        self.assertEqual(self._picks(), ['mine.gguf'])
        self._switch('Ollama')
        self.assertEqual(self._picks(), ['qwen3:4b'])
        self.assertEqual(self.d._gather()['wizard_model'], 'qwen3:4b')

    def test_ollama_server_is_not_another_engine(self):
        # Ollama answers /v1/models too: its models must not be listed.
        self._switch('llama.cpp')

        class Now:
            def __init__(self, target, **_k):
                self.start = target
        inbox = types.SimpleNamespace(post=lambda f: f())
        with mock.patch.object(_G['threading'], 'Thread', Now), \
                mock.patch.object(_G['UiInbox'], 'of', lambda _w: inbox), \
                mock.patch.dict(_G, is_ollama_server=lambda h: True,
                                openai_list_models=lambda h: ['qwen3:4b']):
            self.d._test_connection()
        self.assertEqual(self.d._model_btn._dd_options, [self.d._ERR_MODEL])

    def test_install_list_per_engine(self):
        # llama.cpp / Strata: the whole GGUF catalog, one section per model
        # (no generic 'Qwen' family), every version under it.
        self.d._engine_var.set('llama.cpp')
        self.d._sync_engine()
        self.assertEqual(self.d._install_btn._dd_options, [
            R.divider('gemma-4'), 'gemma-4-E4B-it',
            R.divider('Qwen3'), 'Qwen3-8B', 'Qwen3-14B',
            R.divider('Qwen3-Coder'), 'Qwen3-Coder-30B-A3B-Instruct',
            R.divider('Qwen4'), 'Qwen4-35B-A3B'])
        self.assertNotIn(R.divider('Qwen'), self.d._install_btn._dd_options)
        self.assertEqual(self.d._install_var.get(), 'Qwen4-35B-A3B')
        self.assertEqual(R.gguf_repo('Qwen3-14B'), 'unsloth/Qwen3-14B-GGUF')
        # …and Ollama gets the very same catalog.
        opts = list(self.d._install_btn._dd_options)
        self.d._engine_var.set('Ollama')
        self.d._sync_engine()
        self.assertEqual(self.d._install_btn._dd_options, opts)

    def test_rows_rated_against_hardware_and_quant(self):
        self.catalog.write_text(json.dumps([
            ['unsloth/Qwen4-35B-A3B-GGUF', 56376690560],
            ['unsloth/Qwen3-8B-GGUF', 8190735360]]))
        saved = _G['HW_INFO'][0]
        _G['HW_INFO'][0] = HardwareFitTest.GTX
        self.addCleanup(_G['HW_INFO'].__setitem__, 0, saved)
        if True:
            self.d._quant_var.set('UD-Q4_K_M')
            self.d._sync_engine_state()
            self.assertEqual(self.d._install_var.get(), '✗ 35 GB · Qwen4-35B-A3B')
            self.assertIn('◐ 5.1 GB · Qwen3-8B', self.d._install_btn._dd_options)
            self.assertEqual(R.gguf_repo('✗ 35 GB · Qwen4-35B-A3B'),
                             'unsloth/Qwen4-35B-A3B-GGUF')
            # a quant change re-rates the rows and keeps the picked model
            self.d._quant_var.set('UD-IQ4_XS')
            self.d._sync_engine_state()
            self.assertEqual(self.d._install_var.get(), '✗ 32 GB · Qwen4-35B-A3B')
            self.assertEqual(self.d._hw_text.cget('text'),
                             'GeForce GTX 1650 · 4 GB VRAM · 16 GB RAM')
            self.d._engine_var.set('Strata')
            self.d._sync_engine()
            self.assertIn('not a Strata-supported GPU', self.d._hw_text.cget('text'))
            # installing a ✗ model warns first; No = nothing starts…
            with mock.patch.object(self.d, 'run_child_dialog',
                                   return_value=False) as ask, \
                    mock.patch.dict(_G, free_disk_gb=lambda p: 500.0), \
                    _sync_install() as (dl, pop):
                self.d._install_model()
            ask.assert_called_once()
            # a MoE model too big for the GPU still runs on Strata from the SSD
            self.assertIn('streaming its idle experts off the SSD',
                          ask.call_args[0][2])
            self.assertIn('Strata does not list your GPU', ask.call_args[0][2])
            dl.assert_not_called()
            pop.assert_not_called()
            # …Yes = it installs anyway (never blocked), with the log popup
            with mock.patch.object(self.d, 'run_child_dialog', return_value=True), \
                    mock.patch.dict(_G, free_disk_gb=lambda p: 500.0), \
                    _sync_install() as (dl, pop):
                self.d._install_model()
            dl.assert_called_once()
            self.assertFalse(pop.call_args.kwargs['banner'])
            # a model that fits installs without any warning
            self.d._install_var.set('◐ 4.7 GB · Qwen3-8B')
            with mock.patch.object(self.d, 'run_child_dialog') as ask, \
                    mock.patch.dict(_G, free_disk_gb=lambda p: 500.0), \
                    _sync_install() as (dl, pop), \
                    mock.patch.dict(_G['HW_INFO'][0], gpu='NVIDIA RTX 4090'):
                self.d._install_model()
            ask.assert_not_called()
            dl.assert_called_once()

    def test_gguf_sections(self):
        for name, sec in (('Qwen3-Coder-30B-A3B-Instruct', 'Qwen3-Coder'),
                          ('gemma-4-E4B-it', 'gemma-4'),
                          ('LFM2-350M', 'LFM2'), ('gpt-oss-120b', 'gpt-oss'),
                          ('DeepSeek-V3.1-Terminus', 'DeepSeek-V3.1'),
                          ('granite-4.0-h-micro', 'granite-4.0'),
                          ('Qwen4-35B-A3B', 'Qwen4')):
            self.assertEqual(R.gguf_section(name), sec, name)

    def test_catalog_keeps_chat_models_only(self):
        api = [{'id': 'unsloth/Qwen4-35B-A3B-GGUF', 'gguf': {'total': 56376690560},
                'pipeline_tag': 'image-text-to-text'},
               {'id': 'unsloth/Qwen3-8B-GGUF', 'pipeline_tag': 'text-generation'},
               {'id': 'unsloth/Kimi-K2.5-GGUF'},
               {'id': 'unsloth/FLUX.2-dev-GGUF', 'pipeline_tag': 'image-to-image'},
               {'id': 'unsloth/bge-small-en-v1.5-GGUF',
                'pipeline_tag': 'feature-extraction'},
               {'id': 'unsloth/DeepSeek-R1-GGUF-UD'}]
        resp = mock.MagicMock()
        resp.json.return_value = api
        # (fetch_gguf_catalog is stubbed in setUp: call the real one)
        with mock.patch.object(_G['requests'], 'get', return_value=resp):
            repos = _bootstrap.REAL_FETCH_GGUF_CATALOG()
        self.assertEqual(repos, [('unsloth/Kimi-K2.5-GGUF', None),
                                 ('unsloth/Qwen3-8B-GGUF', None),
                                 ('unsloth/Qwen4-35B-A3B-GGUF', 56376690560)])
        # cached as [repo, params] pairs; the older bare-id cache still loads
        self.assertEqual(R.load_gguf_catalog(), repos)
        self.catalog.write_text(json.dumps(['unsloth/Qwen3-8B-GGUF']))
        self.assertEqual(R.load_gguf_catalog(), [('unsloth/Qwen3-8B-GGUF', None)])

    def test_gguf_download_picks_quant_files(self):
        import tempfile, pathlib
        tree = [{'type': 'file', 'path': 'Qwen4-35B-A3B-UD-Q4_K_M.gguf', 'size': 3},
                {'type': 'file', 'path': 'Qwen4-35B-A3B-UD-Q4_K_XL.gguf', 'size': 3},
                {'type': 'file', 'path': 'mmproj-BF16.gguf', 'size': 3},
                {'type': 'file', 'path': 'README.md', 'size': 3}]
        urls = []

        def get(url, **kw):
            urls.append(url)
            r = mock.MagicMock()
            r.__enter__.return_value = r
            r.json.return_value = tree
            r.iter_content.return_value = [b'abc']
            return r
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(_G['requests'], 'get', side_effect=get):
            ok, path = R.gguf_download('Qwen4-35B-A3B', 'UD-Q4_K_M', tmp)
            self.assertTrue(ok, path)
            self.assertEqual(pathlib.Path(path).read_bytes(), b'abc')
        self.assertEqual(urls[1], 'https://huggingface.co/unsloth/Qwen4-35B-A3B-'
                         'GGUF/resolve/main/Qwen4-35B-A3B-UD-Q4_K_M.gguf')
        self.assertEqual(len(urls), 2)

    def test_test_result_counts_only_for_its_engine(self):
        rec_ = dict(rec(), engine='llamacpp')
        _G['AI_TESTED']['ollama'] = rec_
        s = {'ollama_host': HOST, 'ollama_engine': 'llamacpp'}
        self.assertEqual(R.ai_badge_state('Local', s, False), ON)
        self.assertEqual(R.ai_badge_state('Local', dict(s, ollama_engine='ollama'),
                                          True), OFF)
        # an old record without an engine is an Ollama one
        _G['AI_TESTED']['ollama'] = rec()
        self.assertEqual(R.ai_badge_state('Local', {'ollama_host': HOST}, True),
                         ON)


class HardwareFitTest(unittest.TestCase):
    """GPU / VRAM / RAM detection and the install list's fit marks."""
    GTX = {'gpu': 'NVIDIA GeForce GTX 1650', 'vendor': 'nvidia', 'vram_gb': 4.0,
           'ram_gb': 15.5, 'gpus': []}

    def test_detect_nvidia_and_ram(self):
        import tempfile, pathlib
        with tempfile.TemporaryDirectory() as tmp:
            mem = pathlib.Path(tmp, 'meminfo')
            mem.write_text('MemTotal:       16203928 kB\nMemFree: 1 kB\n')
            real_path = _G['Path']

            def fake_path(p, *a):
                return mem if str(p) == '/proc/meminfo' else (
                    pathlib.Path(tmp) if str(p) == '/sys/class/drm'
                    else real_path(p, *a))
            out = mock.Mock(stdout='NVIDIA GeForce GTX 1650, 4096\n')
            with mock.patch.dict(_G, Path=fake_path), \
                    mock.patch.object(_G['shutil'], 'which', return_value='x'), \
                    mock.patch.object(_G['subprocess'], 'run', return_value=out):
                hw = _bootstrap.REAL_DETECT_HARDWARE()
        self.assertEqual(hw['gpu'], 'NVIDIA GeForce GTX 1650')
        self.assertEqual(hw['vram_gb'], 4.0)
        self.assertEqual(hw['ram_gb'], 15.5)
        self.assertEqual(R.hardware_summary(hw),
                         'GeForce GTX 1650 · 4 GB VRAM · 16 GB RAM')

    def test_size_estimates_match_unsloth_files(self):
        # Qwen4-35B-A3B UD-Q4_K_M is 35.18 GB on Hugging Face; Llama-3.1-8B
        # Q4_K_M is 4.92 GB.
        self.assertAlmostEqual(R.gguf_size_gb(56376690560, 'UD-Q4_K_M'), 35.2,
                               delta=0.5)
        self.assertAlmostEqual(R.gguf_size_gb(8030261312, 'Q4_K_M'), 4.92,
                               delta=0.15)
        self.assertIsNone(R.gguf_size_gb(None, 'UD-Q4_K_M'))

    def test_fit_marks(self):
        hw = self.GTX
        self.assertEqual(R.gguf_label('Qwen3-0.6B', 751632384, 'UD-Q4_K_M', hw),
                         '✓ 0.5 GB · Qwen3-0.6B')
        self.assertEqual(R.gguf_label('Qwen3-8B', 8190735360, 'UD-Q4_K_M', hw),
                         '◐ 5.1 GB · Qwen3-8B')
        self.assertEqual(R.gguf_label('Qwen4-35B-A3B', 56376690560, 'UD-Q4_K_M',
                                      hw), '✗ 35 GB · Qwen4-35B-A3B')
        self.assertEqual(R.gguf_label('Kimi-K2.5', None, 'UD-Q4_K_M', hw),
                         'Kimi-K2.5')
        self.assertEqual(R.gguf_label_name('✗ 35 GB · Qwen4-35B-A3B'),
                         'Qwen4-35B-A3B')

    def test_strata_gpu_list(self):
        self.assertFalse(R.strata_supports(self.GTX))
        self.assertTrue(R.strata_supports(dict(self.GTX,
                                               gpu='NVIDIA GeForce RTX 4090')))
        self.assertTrue(R.strata_supports(dict(self.GTX, gpu='Radeon RX 7900 XTX')))
        self.assertIsNone(R.strata_supports(dict(self.GTX, gpu='')))


import contextlib


@contextlib.contextmanager
def _sync_install():
    """Run Manage AI's install worker inline: (gguf_download mock, ProgressPopup
    mock); the worker's UI posts are dropped."""
    class _Thread:
        def __init__(self, target=None, daemon=None):
            self.target = target

        def start(self):
            self.target()
    with mock.patch.dict(_G, gguf_download=mock.Mock(return_value=(True, '/m.gguf')),
                         ProgressPopup=mock.Mock()), \
            mock.patch.object(_G['threading'], 'Thread', _Thread):
        yield _G['gguf_download'], _G['ProgressPopup']


class InstallLogPopupTest(unittest.TestCase):
    """The Install popup: no banner, byte progress, the startup popup's
    close-on-success / stay-on-failure."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.withdraw()

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_no_banner_and_progress(self):
        pop = R.ProgressPopup(self.top, title='Install model — X', banner=False,
                              expected_steps=100, close_ms=1500,
                              keep_on_fail=True)
        labels = [w for w in pop.win.winfo_children() if isinstance(w, tk.Label)
                  and w.cget('text') == 'Install model — X']
        self.assertEqual(labels, [])
        self.assertEqual(pop.win.title(), 'Install model — X')
        pop.set_progress(0.5)
        self.assertEqual(pop._steps, 50)
        pop.finish(ok=False, msg='Failed: boom')
        settle()
        self.assertFalse(pop._closed)          # a failure stays open…
        self.assertIn('Failed: boom', pop.lines[-1])
        pop.close()

    def test_success_closes(self):
        pop = R.ProgressPopup(self.top, banner=False, close_ms=1,
                              keep_on_fail=True)
        pop.finish(ok=True, msg='Installed')
        import time
        for _ in range(50):
            _root.update()                     # runs the close timer
            if pop._closed:
                break
            time.sleep(0.02)
        self.assertTrue(pop._closed)

    def test_pull_progress_events(self):
        got = []
        t = _G['_PullTracker'](lambda m=None, f=None: got.append((m, f)))
        for ev in ({'status': 'pulling manifest'},
                   {'status': 'pulling abc', 'digest': 'abc', 'total': 100,
                    'completed': 0},
                   {'status': 'pulling abc', 'digest': 'abc', 'total': 100,
                    'completed': 50},
                   {'status': 'verifying sha256 digest'},
                   {'status': 'success'}):
            t.event(ev)
        msgs = [m for m, _f in got if m]
        self.assertEqual(msgs, ['pulling manifest', 'pulling abc (0 MB)',
                                'verifying sha256 digest', 'success'])
        self.assertIn(0.49, [f for _m, f in got if f is not None])


class ManageAiPersistenceTest(unittest.TestCase):
    """Every Manage AI selection is saved on Apply / OK and comes back in a new
    dialog (a MitMagick restart); closing with the ✕ / Cancel saves nothing."""

    def setUp(self):
        import tempfile, pathlib
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        catalog = pathlib.Path(tmp.name) / 'cat.json'
        catalog.write_text(json.dumps([['unsloth/Qwen3.5-9B-GGUF', 9e9],
                                       ['unsloth/Qwen4-35B-A3B-GGUF', 5.6e10]]))
        p = mock.patch.dict(_G, GGUF_CATALOG_FILE=catalog,
                            set_ollama_test=lambda rec: None)
        p.start()
        self.addCleanup(p.stop)
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.addCleanup(self.top.destroy)
        self.saved = {'ollama_host': HOST}      # stands in for settings.json

    def _open(self):
        d = R.AISettingsDialog(self.top, dict(self.saved),
                               lambda patch: self.saved.update(patch))
        d.withdraw()
        return d

    def _pick(self, btn, value):
        btn._dd_var.set(value)
        if btn._dd_command:
            btn._dd_command(value)           # what a user pick does

    def _choose_everything(self, d):
        self._pick(d._engine_btn, 'llama.cpp')
        self._pick(d._quant_btn, 'UD-IQ4_XS')
        nine = [o for o in d._install_btn._dd_options if o.endswith('Qwen3.5-9B')][0]
        self._pick(d._install_btn, nine)
        self._pick(d._model_btn, 'qwen3:4b')
        d._host_var.set('http://localhost:8081')
        d._wizard_enabled_var.set('disable')

    def test_ok_saves_and_a_restart_restores(self):
        d = self._open()
        self._choose_everything(d)
        d._ok()
        settle()
        self.assertEqual(self.saved['ollama_engine'], 'llamacpp')
        self.assertEqual(self.saved['gguf_quant'], 'UD-IQ4_XS')
        self.assertEqual(self.saved['gguf_install'], 'Qwen3.5-9B')
        self.assertEqual(self.saved['wizard_model'], 'qwen3:4b')
        self.assertEqual(self.saved['ollama_host'], 'http://localhost:8081')
        self.assertFalse(self.saved['wizard_enabled'])
        d = self._open()                     # "restart"
        self.addCleanup(d.destroy)
        self.assertEqual(d._engine_var.get(), 'llama.cpp')
        self.assertEqual(d._quant_var.get(), 'UD-IQ4_XS')
        self.assertTrue(d._install_var.get().endswith('Qwen3.5-9B'))
        self.assertEqual(d._wizard_model_var.get(), 'qwen3:4b')
        self.assertEqual(d._host_var.get(), 'http://localhost:8081')
        self.assertEqual(d._wizard_enabled_var.get(), 'disable')

    def test_close_without_apply_saves_nothing(self):
        d = self._open()
        self._choose_everything(d)
        d.destroy()                          # the ✕ / Cancel
        settle()
        self.assertEqual(self.saved, {'ollama_host': HOST})

    def test_provider_and_claude_model_survive(self):
        d = self._open()
        self._pick(d._provider_btn, 'Claude')
        self._pick(d._claude_model_btn, 'Sonnet 5.5')
        d._apply()
        d.destroy()
        self.assertEqual(self.saved['ai_provider'], 'claude')
        self.assertEqual(self.saved['claude_model'], 'claude-sonnet-5-5')
        d = self._open()
        self.addCleanup(d.destroy)
        self.assertEqual(d._provider_var.get(), 'Claude')
        self.assertEqual(d._claude_model_var.get(), 'Sonnet 5.5')

    def test_failed_test_keeps_the_saved_model(self):
        self.saved['wizard_model'] = 'qwen3:4b'
        d = self._open()
        self.addCleanup(d.destroy)
        d._conn_result({'host': HOST, 'ok': False, 'msg': 'x', 'models': []})
        self.assertEqual(d._wizard_model_var.get(), d._ERR_MODEL)
        d._apply()
        self.assertEqual(self.saved['wizard_model'], 'qwen3:4b')


class SamplingAndAbliteratedTest(unittest.TestCase):
    def test_options_sent_to_ollama_and_openai_engines(self):
        c = R.ollama(model='m', temperature=0.3, top_p=0.8, num_ctx=32768)
        _m, _msgs, opts = c.request([{'role': 'user', 'content': 'hi'}])
        self.assertEqual((opts['temperature'], opts['top_p'], opts['num_ctx']),
                         (0.3, 0.8, 32768))
        body = R.openai_local(model='m', temperature=0.3, top_p=0.8,
                              num_ctx=32768).payload([{'role': 'user', 'content': 'hi'}])
        self.assertEqual((body['temperature'], body['top_p']), (0.3, 0.8))
        self.assertNotIn('num_ctx', body)      # a llama-server launch flag

    def test_saved_values_restore_the_sliders(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(top.destroy)
        d = R.AISettingsDialog(top, {'ollama_host': HOST, 'temperature': 1.2,
                                     'top_p': 0.5, 'num_ctx': 65536},
                               lambda s: None)
        self.addCleanup(d.destroy)
        self.assertEqual(d._temp_var.get(), 1.2)
        self.assertEqual(d._top_p_var.get(), 0.5)
        self.assertEqual(R.NUM_CTX_STEPS[d._ctx_var.get()], 65536)

    def test_match_abliterated(self):
        found = R.match_abliterated(
            ['Qwen3-8B', 'Qwen3-8B-128K', 'Qwen3.5-9B'],
            [('a/Huihui-Qwen3-8B-abliterated-v2-GGUF', 9),
             ('b/Qwen3-8B-128K-abliterated-GGUF', 50),
             ('c/Qwen3.5-9B-abliterated-GSQ-GGUF', 99),     # not plain GGUF
             ('d/Qwen3.5-9B-abliterated', 99),              # not GGUF
             ('e/Qwen3.5-9B-abliterated-GGUF', 5),
             ('f/Qwen3.5-9B-abliterated-GGUF', 7)])
        self.assertEqual(found, {
            'Qwen3-8B': ['a/Huihui-Qwen3-8B-abliterated-v2-GGUF'],
            'Qwen3-8B-128K': ['b/Qwen3-8B-128K-abliterated-GGUF'],
            'Qwen3.5-9B': ['f/Qwen3.5-9B-abliterated-GGUF',
                           'e/Qwen3.5-9B-abliterated-GGUF']})

    def test_o_row_follows_its_model_and_tries_each_repo(self):
        opts, _divs = R.gguf_catalog_sections(
            [('unsloth/Qwen3.5-9B-GGUF', 9e9), ('unsloth/Qwen3.5-4B-GGUF', 4e9)],
            'UD-Q4_K_M', _bootstrap.TEST_HARDWARE,
            {'Qwen3.5-9B': ['x/Qwen3.5-9B-abliterated-GGUF',
                            'y/Qwen3.5-9B-abliterated-GGUF']})
        names = [R.gguf_label_name(o) for o in opts if not o.startswith('—')]
        i = names.index('Qwen3.5-9B')
        self.assertEqual(names[i + 1], 'Qwen3.5-9B (O)')
        self.assertNotIn('Qwen3.5-4B (O)', names)
        asked = []

        def pick(repo, q):
            asked.append(repo)
            return (q, [('f.gguf', 1)]) if repo.startswith('y/') else (q, [])
        with mock.patch.dict(_G, gguf_pick_quant=pick):
            repo, q, files = R.gguf_resolve('Qwen3.5-9B (O)', 'UD-Q4_K_M')
        self.assertEqual(repo, 'y/Qwen3.5-9B-abliterated-GGUF')
        self.assertEqual(asked, ['x/Qwen3.5-9B-abliterated-GGUF',
                                 'y/Qwen3.5-9B-abliterated-GGUF'])

    def test_quant_fallbacks_never_3_bit(self):
        self.assertEqual(R.gguf_quant_fallbacks('UD-Q4_K_XL'),
                         ['UD-Q4_K_XL', 'Q4_K_XL', 'Q4_K_M'])
        self.assertEqual(R.gguf_quant_fallbacks('UD-IQ4_XS'),
                         ['UD-IQ4_XS', 'IQ4_XS'])

    def test_catalog_cache_round_trip(self):
        import tempfile, pathlib
        with tempfile.TemporaryDirectory() as tmp:
            f = pathlib.Path(tmp) / 'c.json'
            f.write_text(json.dumps({'repos': [['unsloth/Qwen3.5-9B-GGUF', 9e9]],
                                     'abliterated': {'Qwen3.5-9B': ['x/r-GGUF']}}))
            with mock.patch.dict(_G, GGUF_CATALOG_FILE=f):
                self.assertEqual(R.load_gguf_catalog(),
                                 [('unsloth/Qwen3.5-9B-GGUF', 9e9)])
                self.assertEqual(R.load_gguf_abliterated(),
                                 {'Qwen3.5-9B': ['x/r-GGUF']})
            f.write_text(json.dumps(['unsloth/Qwen3.5-9B-GGUF']))   # old cache
            with mock.patch.dict(_G, GGUF_CATALOG_FILE=f):
                self.assertEqual(R.load_gguf_abliterated(), {})


class ModelDropdownNamesTest(unittest.TestCase):
    """The Model dropdown shows the Install list's names, at one fixed width."""

    def setUp(self):
        import tempfile, pathlib
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        f = pathlib.Path(tmp.name) / 'cat.json'
        f.write_text(json.dumps({
            'repos': [['unsloth/Qwen3.5-9B-GGUF', 9e9],
                      ['unsloth/Qwen4-35B-A3B-GGUF', 5.6e10]],
            'abliterated': {'Qwen3.5-9B': [
                'mradermacher/Huihui-Qwen3.5-9B-abliterated-GGUF']}}))
        p = mock.patch.dict(_G, GGUF_CATALOG_FILE=f,
                            set_ollama_test=lambda rec: None)
        p.start()
        self.addCleanup(p.stop)

    def test_names_match_the_install_list(self):
        n = R.model_display_name
        self.assertEqual(n('hf.co/unsloth/Qwen3.5-9B-GGUF:UD-Q4_K_M'), 'Qwen3.5-9B')
        self.assertEqual(n('hf.co/mradermacher/Huihui-Qwen3.5-9B-abliterated-GGUF:'
                           'Q4_K_M'), 'Qwen3.5-9B (O)')
        self.assertEqual(n('qwen3.5-9b-abliterated:q4_k_m'), 'Qwen3.5-9B (O)')
        self.assertEqual(n('qwen4-35b-a3b:ud-q4_k_m'), 'Qwen4-35B-A3B')
        self.assertEqual(n('Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf'),
                         'Qwen4-35B-A3B')
        self.assertEqual(n('/m/Huihui-Qwen3.5-9B-abliterated.Q4_K_M.gguf'),
                         'Qwen3.5-9B (O)')
        self.assertEqual(n('qwen3:4b'), 'qwen3:4b')        # not in the catalog
        self.assertEqual(n('llama3.2:latest'), 'llama3.2')
        self.assertEqual(n('hf.co/someone/Other-7B-GGUF:Q4_K_M'), 'Other-7B')

    def test_two_quants_of_one_model_stay_apart(self):
        names = R.model_display_names(['hf.co/unsloth/Qwen3.5-9B-GGUF:UD-Q4_K_M',
                                       'hf.co/unsloth/Qwen3.5-9B-GGUF:UD-IQ4_XS',
                                       'qwen3:4b'])
        self.assertEqual(sorted(names.values()), [
            'Qwen3.5-9B UD-IQ4_XS', 'Qwen3.5-9B UD-Q4_K_M', 'qwen3:4b'])

    def test_dropdown_fixed_width_and_shown_names(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(top.destroy)
        d = R.AISettingsDialog(top, {'ollama_host': HOST}, lambda s: None)
        self.addCleanup(d.destroy)
        long_o = 'hf.co/mradermacher/Huihui-Qwen3.5-9B-abliterated-GGUF:Q4_K_M'
        d._show_test({'host': HOST, 'ok': True, 'models': [
            long_o, 'hf.co/unsloth/Qwen3.5-9B-GGUF:UD-Q4_K_M',
            'some-really-long-model-name-that-goes-on-and-on-forever:latest']})
        width = d._model_btn.cget('width')
        seen = {}

        def fake_pick(anchor, items, on_pick, **kw):
            seen.update(kw, items=items)
        with mock.patch.dict(_G, scroll_pick=fake_pick):
            d._model_btn.invoke()
        self.assertEqual(seen['fixed_width'], int(width))
        shown = dict(zip(seen['items'], seen['labels']))
        self.assertEqual(shown[long_o], 'Qwen3.5-9B (O)')
        self.assertEqual(shown['hf.co/unsloth/Qwen3.5-9B-GGUF:UD-Q4_K_M'],
                         'Qwen3.5-9B')
        d._model_btn._dd_var.set(long_o)       # the value stays the real name
        self.assertEqual(d._gather()['wizard_model'], long_o)
        self.assertEqual(d._model_btn.cget('width'), width)
        # (O) sits in its model's section
        i = seen['items'].index(long_o)
        self.assertIn('Qwen3.5', seen['items'][[k for k in range(i)
                      if seen['items'][k] in d._model_btn._dd_dividers][-1]])

    def test_long_saved_model_keeps_the_size(self):
        # A long saved name (hf.co/…) used to grow the button (22 → 58 chars)
        # and the Host spacer then widened the dialog without end.
        p = mock.patch.dict(_G, ollama_test_for=lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)
        sizes = []
        for saved in ('qwen3:4b',
                      'hf.co/unsloth/DeepSeek-R1-Distill-Qwen-32B-GGUF:UD-Q4_K_M'):
            top = tk.Toplevel(_root)
            self.addCleanup(top.destroy)
            d = R.AISettingsDialog(top, {'ollama_host': HOST,
                                         'wizard_model': saved}, lambda s: None)
            self.addCleanup(d.destroy)
            for _ in range(4):
                settle()
                _root.update()
            sizes.append((d._model_btn.cget('width'), d._model_btn.winfo_width(),
                          d.winfo_width()))
            self.assertEqual(d._wizard_model_var.get(), saved)
        self.assertEqual(sizes[0], sizes[1])

    def test_scroll_pick_fixed_width_cuts_rows(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(top.destroy)
        b = tk.Button(top)
        pop = R.scroll_pick(b, ['a', 'b'], lambda v: None, labels=[
            'short', 'x' * 200], fixed_width=20)
        self.addCleanup(lambda: pop and pop.destroy())
        lb = [w for w in pop.winfo_children()[0].winfo_children()
              if isinstance(w, tk.Listbox)][0]
        self.assertEqual(int(lb.cget('width')), 20)
        self.assertEqual(lb.get(0), 'short')
        self.assertTrue(lb.get(1).endswith('…'))


class InstallAbortTest(unittest.TestCase):
    """Install can be aborted at every step."""

    def test_download_abort_deletes_partial_file(self):
        import tempfile, pathlib, threading
        cancel = threading.Event()
        chunks = iter([b'a', b'b', b'c'])

        def content(_n):
            for c in chunks:
                yield c
                cancel.set()                     # the user clicks Abort here
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.iter_content.side_effect = content
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(_G, gguf_pick_quant=lambda r, q: (
                    q, [('Qwen3-8B-UD-Q4_K_M.gguf', 3)])), \
                mock.patch.object(_G['requests'], 'get', return_value=resp):
            ok, msg = R.gguf_download('unsloth/Qwen3-8B-GGUF', 'UD-Q4_K_M', tmp,
                                      cancel=cancel)
            self.assertEqual((ok, msg), (False, R.ABORTED))
            self.assertEqual(list(pathlib.Path(tmp).rglob('*')), [
                pathlib.Path(tmp, 'Qwen3-8B-GGUF')])    # no .part / .gguf left

    def test_pull_abort(self):
        import threading
        cancel = threading.Event()
        cancel.set()
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.iter_lines.return_value = [b'{"status":"pulling manifest"}']
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=False), \
                mock.patch.object(_G['requests'], 'post', return_value=resp):
            self.assertEqual(R.ollama_pull(HOST, 'qwen3:4b', cancel=cancel),
                             (False, R.ABORTED))

    def test_command_abort_kills_it(self):
        import threading, time
        cancel = threading.Event()
        threading.Timer(0.3, cancel.set).start()
        t = time.monotonic()
        code, _out = _G['_run_abortable'](['sleep', '30'], cancel)
        self.assertIsNone(code)
        self.assertLess(time.monotonic() - t, 5)

    def test_popup_abort_button_and_close(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(top.destroy)
        calls = []
        pop = R.ProgressPopup(top, banner=False, keep_on_fail=True,
                              on_abort=lambda: calls.append(1))
        self.assertEqual(pop.abort_btn.cget('text'), 'Abort')
        pop._on_close()                          # the close button aborts too…
        pop.abort()                              # …only once
        self.assertEqual(calls, [1])
        self.assertEqual(pop.abort_btn.cget('text'), 'Aborting…')
        self.assertFalse(pop._closed)            # waits for the operation's end
        pop.finish(ok=False, msg='Aborted — nothing was installed.')
        self.assertEqual(pop.abort_btn.cget('text'), 'Close')
        self.assertFalse(pop._closed)
        pop.abort()                              # now it just closes
        self.assertTrue(pop._closed)

    def test_dialog_passes_cancel(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(top.destroy)
        d = R.AISettingsDialog(top, {'ollama_host': HOST}, lambda s: None)
        self.addCleanup(d.destroy)
        d._engine_var.set('llama.cpp')
        d._sync_engine()
        with _sync_install() as (dl, pop), \
                mock.patch.dict(_G, install_warnings=lambda *a, **k: []):
            d._install_model()
        on_abort = pop.call_args.kwargs['on_abort']
        cancel = dl.call_args.kwargs['cancel']
        self.assertFalse(cancel.is_set())
        on_abort()
        self.assertTrue(cancel.is_set())


class InstallWarningsTest(unittest.TestCase):
    """install_warnings: every incompatibility, as text — never a block."""
    HW = {'gpu': 'NVIDIA GeForce GTX 1650', 'vram_gb': 4.0, 'ram_gb': 15.5}

    def setUp(self):
        _G['_GGUF_PARAMS'].update({'Qwen4-35B-A3B': 56376690560,
                                   'Qwen3-8B': 8190735360})

    def test_fitting_model_no_warnings(self):
        with mock.patch.dict(_G, free_disk_gb=lambda p: 500.0):
            self.assertEqual(R.install_warnings('◐ 5.1 GB · Qwen3-8B',
                                                'UD-Q4_K_M', 'llamacpp', self.HW),
                             [])

    def test_each_situation(self):
        with mock.patch.dict(_G, free_disk_gb=lambda p: 10.0), \
                mock.patch.object(_G['shutil'], 'which', return_value=None):
            w = R.install_warnings('✗ 35 GB · Qwen4-35B-A3B', 'UD-Q4_K_M',
                                   'ollama', self.HW, HOST,
                                   {'host': HOST, 'ok': False})
        text = '\n'.join(w)
        self.assertIn('will not load', text)
        self.assertIn('Not enough free disk', text)
        self.assertIn('Test Connection to the Ollama server', text)
        self.assertIn('llama-gguf-split', text)
        with mock.patch.dict(_G, free_disk_gb=lambda p: 500.0):
            w = R.install_warnings('◐ 5.1 GB · Qwen3-8B', 'UD-Q4_K_M',
                                   'strata', self.HW)
        self.assertEqual(len(w), 1)
        self.assertIn('Strata does not list your GPU', w[0])

    def test_ollama_too_old_for_the_model(self):
        def warns(name, version, engine='ollama'):
            with mock.patch.dict(_G, free_disk_gb=lambda p: 500.0,
                                 load_gguf_archs=lambda: {
                                     'gemma-4-26B-A4B-it': 'gemma4',
                                     'Qwen3-8B': 'qwen3'},
                                 ollama_version=lambda *a, **k: version):
                return R.install_warnings(name, 'UD-Q4_K_M', engine, self.HW)
        for name in ('gemma-4-26B-A4B-it', 'gemma-4-26B-A4B-it (O)'):
            w = warns(name, '0.24.0')
            self.assertEqual(len(w), 1)
            self.assertIn('Your Ollama (0.24.0) is probably too old', w[0])
            self.assertIn(R.OLLAMA_UPDATE_CMD, w[0])
            self.assertEqual(warns(name, '0.40.25'), [])
            self.assertEqual(warns(name, ''), [])          # unknown version
            self.assertEqual(warns(name, '0.24.0', 'llamacpp'), [])
        self.assertEqual(warns('Qwen3-8B', '0.24.0'), [])  # an older type
        self.assertEqual(warns('not-in-catalog', '0.24.0'), [])

    def test_ollama_version(self):
        for v, old in (('0.9.1', True), ('0.29.9', True), ('0.30.0', False),
                       ('v0.40.25', False), ('1.0.0', False), ('', False)):
            self.assertEqual(R.ollama_outdated(v), old, v)
        resp = mock.MagicMock()
        resp.json.return_value = {'version': '0.24.0'}
        with mock.patch.object(_G['requests'], 'get', return_value=resp) as get:
            self.assertEqual(_bootstrap.REAL_OLLAMA_VERSION(HOST), '0.24.0')
        self.assertEqual(get.call_args[0][0], HOST + '/api/version')
        with mock.patch.object(_G['requests'], 'get', side_effect=OSError):
            self.assertEqual(_bootstrap.REAL_OLLAMA_VERSION(HOST), '')

    def test_chat_load_error_says_what_to_do(self):
        def chat(error, version):
            client = mock.Mock()
            client.chat.side_effect = RuntimeError(error)
            c = R.ollama(model='m', host=HOST)
            with mock.patch.object(c, '_client', return_value=client), \
                    mock.patch.dict(_G, OLLAMA_AVAILABLE=True,
                                    ollama_version=lambda *a, **k: version):
                return c.chat_stream([])
        load = 'unable to load model: /blobs/sha256-e0 (status code: 500)'
        out = chat(load, '0.24.0')
        self.assertTrue(out.startswith('[AI error: Ollama 0.24.0 is probably '
                                       'too old'), out)
        self.assertIn(load, out)
        self.assertIn('more memory', chat(load, '0.40.25'))
        self.assertEqual(chat('boom', '0.24.0'), '[AI error: boom]')

    def test_pull_without_ollama_library_uses_http(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.iter_lines.return_value = [b'{"status":"pulling manifest"}',
                                        b'{"status":"success"}']
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=False), \
                mock.patch.object(_G['requests'], 'post',
                                  return_value=resp) as post:
            ok, msg = R.ollama_pull(HOST, 'qwen3:4b')
        self.assertTrue(ok, msg)
        self.assertEqual(post.call_args[0][0], HOST + '/api/pull')
        resp.iter_lines.return_value = [b'{"error":"file does not exist"}']
        with mock.patch.dict(_G, OLLAMA_AVAILABLE=False), \
                mock.patch.object(_G['requests'], 'post', return_value=resp):
            self.assertEqual(R.ollama_pull(HOST, 'nope'),
                             (False, 'file does not exist'))


class OllamaGgufInstallTest(unittest.TestCase):
    """Ollama engine Install of a catalog GGUF: a straight hf.co pull, and for a
    split GGUF (which Ollama has not loaded) a download + merge + ollama create."""

    def _files(self, *paths):
        return lambda repo, quant: [(p, 3) for p in paths if quant in p]

    def test_single_file_is_pulled_from_hugging_face(self):
        pulls = []
        with mock.patch.dict(_G, hf_gguf_files=self._files(
                'Llama-3.1-8B-Instruct-Q4_K_M.gguf'),
                ollama_pull=lambda h, m, *a: pulls.append(m) or (True, 'installed')):
            ok, _msg = R.ollama_install_gguf(
                HOST, 'unsloth/Llama-3.1-8B-Instruct-GGUF', 'UD-Q4_K_M')
        self.assertTrue(ok)
        # no UD- quant in that repo: the plain one is pulled
        self.assertEqual(pulls, ['hf.co/unsloth/Llama-3.1-8B-Instruct-GGUF:Q4_K_M'])

    def test_split_file_falls_back_to_merge_and_create(self):
        split = self._files('UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf',
                            'UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00002-of-00002.gguf')
        imported = []
        with mock.patch.dict(_G, hf_gguf_files=split,
                             ollama_pull=lambda h, m, *a: (False, 'sharded GGUF'),
                             ollama_import_split=lambda h, n, q, *a:
                                 imported.append((n, q)) or (True, 'installed')):
            ok, _msg = R.ollama_install_gguf(HOST, 'Qwen4-35B-A3B', 'UD-Q4_K_M')
        self.assertTrue(ok)
        self.assertEqual(imported, [('Qwen4-35B-A3B', 'UD-Q4_K_M')])

    def test_import_split_merges_creates_and_cleans_up(self):
        import tempfile, pathlib
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            parts = [pathlib.Path(tmp, 'a-00001-of-00002.gguf'),
                     pathlib.Path(tmp, 'a-00002-of-00002.gguf')]

            def download(name, quant, dest=None, fetched=None, progress=None,
                         cancel=None):
                for p in parts:
                    p.write_bytes(b'x')
                fetched.extend(parts)
                return True, str(parts[0])

            def run(cmd, cancel, **kw):
                calls.append((cmd, kw.get('env', {}).get('OLLAMA_HOST')))
                if cmd[1] == '--merge':
                    pathlib.Path(cmd[3]).write_bytes(b'xx')
                return 0, ''
            with mock.patch.dict(_G, gguf_download=download, _run_abortable=run), \
                    mock.patch.object(_G['shutil'], 'which',
                                      side_effect=lambda c: '/usr/bin/' + c):
                ok, msg = R.ollama_import_split(HOST, 'Qwen4-35B-A3B', 'UD-Q4_K_M')
            self.assertTrue(ok, msg)
            self.assertEqual(list(pathlib.Path(tmp).iterdir()), [])  # cleaned up
        self.assertEqual(calls[0][0][:2], ['/usr/bin/llama-gguf-split', '--merge'])
        self.assertEqual(calls[1][0][:3], ['/usr/bin/ollama', 'create',
                                           'qwen4-35b-a3b:ud-q4_k_m'])
        self.assertEqual(calls[1][1], HOST)
        self.assertEqual(msg, 'installed qwen4-35b-a3b:ud-q4_k_m')

    def test_import_split_needs_the_merger(self):
        with mock.patch.object(_G['shutil'], 'which', return_value=None):
            ok, msg = R.ollama_import_split(HOST, 'Qwen4-35B-A3B', 'UD-Q4_K_M')
        self.assertFalse(ok)
        self.assertIn('llama.cpp-tools-extra', msg)


class OpenAILocalClientTest(unittest.TestCase):
    """llama.cpp / Strata chat over the OpenAI-style streaming API."""

    def test_payload_is_raw(self):
        # Raw model: the messages as given (no persona added) and only the
        # Manage AI sampling settings — no max_tokens / stop / top_k.
        c = R.openai_local(model='qwen4', host='http://h:8081/v1/',
                           temperature=0.3, top_p=0.9, num_ctx=8192,
                           engine='strata')
        body = c.payload([{'role': 'user', 'content': 'hi'}])
        self.assertEqual(body['model'], 'qwen4')
        self.assertEqual(body['messages'], [{'role': 'user', 'content': 'hi'}])
        self.assertEqual((body['temperature'], body['top_p']), (0.3, 0.9))
        for k in ('max_tokens', 'stop', 'num_ctx', 'top_k'):
            self.assertNotIn(k, body)
        self.assertEqual(R.openai_base('http://h:8081/v1/'), 'http://h:8081')

    def test_ollama_request_is_raw(self):
        _m, msgs, opts = R.ollama(model='m', temperature=0.7).request(
            [{'role': 'user', 'content': 'hi'}])
        self.assertEqual(msgs, [{'role': 'user', 'content': 'hi'}])
        self.assertEqual(opts, {'temperature': 0.7})
        for name in ('load_wizard_modelfile', 'parse_wizard_modelfile',
                     'WIZARD_MODELFILE'):
            self.assertNotIn(name, _G)

    def test_stream_parses_sse(self):
        lines = [b'data: {"choices":[{"delta":{"role":"assistant"}}]}', b'',
                 b'data: {"choices":[{"delta":{"content":"Hel"}}]}',
                 b'data: {"choices":[{"delta":{"content":"lo"}}]}',
                 b'data: [DONE]', b'data: {"choices":[{"delta":{"content":"X"}}]}']
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.iter_lines.return_value = iter(lines)
        got = []
        with mock.patch.object(_G['requests'], 'post', return_value=resp) as post:
            out = R.openai_local(host='http://h:8080').chat_stream(
                [{'role': 'user', 'content': 'hi'}], on_token=got.append)
        self.assertEqual(out, 'Hello')
        self.assertEqual(got, ['Hel', 'lo'])
        self.assertEqual(post.call_args[0][0],
                         'http://h:8080/v1/chat/completions')


if __name__ == '__main__':
    unittest.main()
