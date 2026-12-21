"""Manage AI ▸ Wizard Enable/Disable (`wizard_enabled`).

Disabled: no character (its place stays reserved and empty) and the speech
balloon becomes a plain read-only text box of the balloon body's size. The AI
chat keeps working, and the toggle applies live to an open Wizard popup."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class _NoAgent:
    """A MerlinAgent whose assets are missing."""
    error = 'assets missing'

    def available(self):
        return False

    def display_size(self):
        return (128, 128)


def _agent():
    return R.MerlinAgent(scale=1.4)


class _Stub:
    kb = None


class SettingDefaultTest(unittest.TestCase):
    def test_enabled_by_default(self):
        self.assertIs(R.DEFAULT_SETTINGS['wizard_enabled'], True)


@unittest.skipIf(_root is None, 'no display')
class ManageAiToggleTest(unittest.TestCase):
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
        self.d = R.AISettingsDialog(self.top, settings, lambda s: None)
        self.d.withdraw()
        return self.d

    def test_defaults_to_enable(self):
        self.assertTrue(self._dialog()._gather()['wizard_enabled'])

    def test_reflects_and_gathers_disabled(self):
        d = self._dialog(wizard_enabled=False)
        self.assertEqual(d._wizard_enabled_var.get(), 'disable')
        self.assertIs(d._gather()['wizard_enabled'], False)

    def test_wizard_row_visible(self):
        d = self._dialog()
        d.update_idletasks()
        page = d.winfo_children()[-1].winfo_children()[0]
        # The wizard line is the top row (row 0, cols 0-1); its label now reads
        # 'Wizard animation:' and lives inside that row's frame.
        frame = page.grid_slaves(row=0, column=0)[0]
        row = [w for w in frame.winfo_children()
               if isinstance(w, tk.Label) and w.cget('text') == 'Wizard animation:']
        self.assertEqual(len(row), 1)
        self.assertTrue(frame.grid_info())

    def test_all_rows_fit_the_fixed_height(self):
        d = self._dialog()
        d.update_idletasks()
        page = d.winfo_children()[-1].winfo_children()[0]
        self.assertLessEqual(page.winfo_reqheight() + 60, d._SIZE[1])


@unittest.skipIf(_root is None, 'no display')
class WizardPopupTest(unittest.TestCase):
    def setUp(self):
        self.win = None

    def tearDown(self):
        if self.win is not None and self.win.winfo_exists():
            if self.win.animator is not None:
                self.win.animator.stop()
            self.win.destroy()
        self.win = None
        settle()

    def _open(self, on, agent=None):
        self.win = R.WizardAssistantDialog(
            _root, agent or _agent(), _Stub(), character_enabled=on)
        self.win.geometry('900x500')
        self.win.update()
        self.win._draw_balloon()
        self.win.update()
        return self.win

    def _balloon_shapes(self):
        return self.win.balloon.find_withtag('shape')

    def _box(self):
        """(x, y, width, height) the transcript's frame is placed at."""
        c, item = self.win.balloon, self.win._balloon_win
        x, y = c.coords(item)
        return (x, y, int(c.itemcget(item, 'width')), int(c.itemcget(item, 'height')))

    def test_disabled_has_no_character_and_no_balloon(self):
        win = self._open(False)
        self.assertIsNone(win.animator)
        self.assertEqual(self._balloon_shapes(), ())
        self.assertEqual(win.stage.cget('image'), str(win._stage_blank))
        self.assertEqual(str(win.transcript.cget('bg')), R.C['window'])
        self.assertEqual(win._balloon_inner.cget('relief'), 'sunken')

    def test_textbox_matches_balloon_body_dimensions(self):
        win = self._open(False)
        c = win.balloon
        pad, tail = 4, 18
        self.assertEqual(self._box(), (
            pad + tail, pad,
            c.winfo_width() - 2 * pad - tail, c.winfo_height() - 2 * pad))

    def test_character_place_keeps_its_size(self):
        win = self._open(False)
        w, h = win.agent.display_size()
        self.assertGreaterEqual(win.stage.winfo_reqwidth(), w)
        self.assertLess(win.stage.winfo_reqwidth(), w + 12)
        self.assertGreaterEqual(win.stage.winfo_reqheight(), h)
        self.assertLess(win.stage.winfo_reqheight(), h + 12)

    def test_textbox_is_read_only(self):
        win = self._open(False)
        win.transcript.focus_force()
        win.transcript.event_generate('<Key>', keysym='x')
        win.update()
        self.assertEqual(win.transcript.get('1.0', 'end-1c'), '')

    def test_enabled_shows_character_and_balloon(self):
        win = self._open(True)
        self.assertIsNotNone(win.animator)
        self.assertNotEqual(self._balloon_shapes(), ())
        self.assertEqual(str(win.transcript.cget('bg')), win._balloon_bg)

    def test_live_toggle_keeps_the_chat(self):
        win = self._open(True)
        win.transcript.insert('end', 'keep me')
        win.set_character_enabled(False)
        win.update()
        self.assertIsNone(win.animator)
        self.assertEqual(self._balloon_shapes(), ())
        self.assertEqual(win.stage.cget('image'), str(win._stage_blank))
        self.assertIn('keep me', win.transcript.get('1.0', 'end'))
        win.set_character_enabled(True)
        win.update()
        self.assertIsNotNone(win.animator)
        self.assertNotEqual(self._balloon_shapes(), ())
        self.assertIn('keep me', win.transcript.get('1.0', 'end'))

    def test_chat_stream_runs_without_a_character(self):
        win = self._open(False)
        win._first_token = True
        win._wiz_buf = []
        win._busy = True
        win._on_token('hello')
        win._on_done('hello')
        self.assertIn('hello', win.transcript.get('1.0', 'end'))
        self.assertFalse(win._busy)

    def test_close_without_a_character_destroys_at_once(self):
        win = self._open(False)
        win._on_close()
        self.assertFalse(win.winfo_exists())

    def test_reactions_are_ignored_when_disabled(self):
        win = self._open(False)
        win.react('magic')
        win._on_trick()
        self.assertIsNone(win.animator)

    def test_disabled_needs_no_merlin_assets(self):
        win = self._open(False, agent=_NoAgent())
        self.assertTrue(win.transcript.winfo_exists())

    def test_enabling_without_assets_keeps_the_textbox(self):
        win = self._open(False, agent=_NoAgent())
        win.transcript.insert('end', 'keep me')
        win.set_character_enabled(True)
        self.assertIsNone(win.animator)
        self.assertIn('keep me', win.transcript.get('1.0', 'end'))

    def test_no_assets_when_enabled_still_shows_the_error(self):
        win = R.WizardAssistantDialog(_root, _NoAgent(), _Stub())
        self.win = None
        texts = [w.cget('text') for w in win.winfo_children()
                 if isinstance(w, tk.Label)]
        self.assertIn('The Wizard cannot appear', texts)
        # Applying settings over the error screen, and the balloon redraw still
        # scheduled for it, must not touch the destroyed widgets.
        win.set_character_enabled(False)
        win._draw_balloon()
        win.destroy()


if __name__ == '__main__':
    unittest.main()
