"""Manage AI opened with Claude selected is sized like the Ollama layout, so the
memory buttons and 'Log in to Claude' (placed at the Ollama install cluster's
spots) are never cut by the right border."""
import unittest

import _bootstrap
from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
HOST = 'http://localhost:11434'


@unittest.skipIf(_root is None, 'no display for Tk')
class ClaudeStartWidthTest(unittest.TestCase):
    def _open(self, provider):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        d = R.AISettingsDialog(top, {'ollama_host': HOST,
                                     'ai_provider': provider}, lambda s: None)
        self.addCleanup(d.destroy)
        d.update_idletasks()
        d._align_wizard_buttons()
        settle()
        d.update_idletasks()
        return d

    def test_claude_start_as_wide_as_ollama_start(self):
        w_ollama = self._open('ollama').winfo_width()
        w_claude = self._open('claude').winfo_width()
        self.assertGreaterEqual(w_claude, w_ollama)

    def test_claude_start_buttons_fit(self):
        d = self._open('claude')
        right = d.winfo_rootx() + d.winfo_width()
        for b in (d._clear_chat_btn, d._clear_mem_btn, d._claude_login_btn):
            self.assertLessEqual(b.winfo_rootx() + b.winfo_width(), right,
                                 b.cget('text'))
        self.assertIsNone(d._irow.winfo_manager() or None)  # cluster stays hidden
        self.assertEqual(d._provider_var.get(), 'Claude')


if __name__ == '__main__':
    unittest.main()
