"""Console, Web Shell and Wizard chat open at their first line / first column,
like every other text box — while the caret stays in the input line (so typing
works) and new output still follows the end. They wrap their lines, so they never
scroll sideways."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _hex(colour):
    """Normalise a Tk colour (name or #rgb) to lowercase #rrggbb for comparison."""
    r, g, b = _root.winfo_rgb(colour)
    return '#%02x%02x%02x' % (r >> 8, g >> 8, b >> 8)


def _pump(w, secs=0.3):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


@unittest.skipIf(_root is None, 'no display for Tk')
class ViewHome(unittest.TestCase):
    def tearDown(self):
        settle()

    def test_moves_the_view_not_the_caret(self):
        win = tk.Toplevel(_root)
        t = tk.Text(win, height=5)
        t.pack()
        t.insert('1.0', '\n'.join('line %d' % i for i in range(200)))
        t.mark_set('insert', 'end-1c')
        t.see('end')
        _pump(win, 0.1)
        R.text_view_home(t)
        _pump(win, 0.1)
        self.assertEqual(t.index('@0,0'), '1.0')
        self.assertEqual(t.index('insert'), t.index('end-1c'))
        win.destroy()


@unittest.skipIf(_root is None, 'no display for Tk')
class Windows(unittest.TestCase):
    def tearDown(self):
        settle()

    def _check(self, win, box, input_mark, wraps=('word', 'char')):
        _pump(win, 0.4)
        self.assertEqual(box.index('@0,0'), '1.0')
        self.assertEqual(box.xview()[0], 0.0)
        self.assertEqual(box.index('insert'), box.index(input_mark))
        self.assertIn(str(box.cget('wrap')), wraps)

    def test_console(self):
        d = R.ConsoleDialog(_root)
        try:
            self._check(d, d.con, 'input_start')
        finally:
            d.destroy()

    def test_web_shell(self):
        # The Sheller terminal uses wrap='none' so its horizontal scrollbar has
        # something to scroll; it still opens at the top-left with the caret at
        # the input mark.
        n = R.SiteNode('https://h.test/shell.php', 'shell')
        d = R.WebShellDialog(_root, n)
        try:
            self._check(d, d.txt, 'input', wraps=('none',))
        finally:
            d.destroy()

    def test_wizard_chat(self):
        class _Stub:
            kb = None
        d = R.WizardAssistantDialog(_root, R.MerlinAgent(scale=1.4), _Stub(),
                                    character_enabled=False)
        try:
            d.geometry('900x500')
            _pump(d, 0.4)
            t = d.transcript
            self.assertEqual(t.index('@0,0'), '1.0')
            self.assertEqual(str(t.cget('wrap')), 'word')
        finally:
            d.destroy()


@unittest.skipIf(_root is None, 'no display')
class ShellerMerge(unittest.TestCase):
    """The merged Sheller: one window whose single terminal box collects the
    shell target only via Options ▸ Manage, records every command transaction,
    and saves them all to the site structure via on_save."""

    def _run_cmd(self, d, text):
        d.txt.insert('insert', text)
        d._on_return()

    def test_empty_open_waits_for_manage(self):
        # No target yet: not configured, and a typed command is refused (never
        # sent) until Set Target is used in Options ▸ Manage.
        d = R.WebShellDialog(_root, R.SiteNode(url=''), on_save=lambda n: None)
        try:
            self.assertFalse(d._configured)
            self._run_cmd(d, 'id')
            self.assertEqual(d._interactions, [])
            self.assertIn('Options', d.txt.get('1.0', 'end'))
            # Setting the target via the Manage handlers makes it ready.
            d.shell_url = 'https://h.test/uploads/shell.php'
            d.param = 'cmd'
            d._config_changed()
            self.assertTrue(d._configured)
        finally:
            d.destroy()

    def test_configured_node_is_ready(self):
        n = R.SiteNode('https://h.test/s.php', 'shell')
        n.shell_param, n.shell_method = 'c', 'GET'
        d = R.WebShellDialog(_root, n)
        try:
            self.assertTrue(d._configured)
            self.assertFalse(hasattr(d, '_setup_steps'))
        finally:
            d.destroy()

    def test_options_has_manage_not_view(self):
        n = R.SiteNode('https://h.test/s.php', 'shell')
        n.shell_param = 'cmd'
        d = R.WebShellDialog(_root, n)
        try:
            labels = [t for t, _ in
                      R.standard_menu_order(d._codec_btn._sm_items())]
            self.assertIn('Set Target', labels)
            self.assertTrue(any('URL Encode Commands' in l for l in labels))
            self.assertTrue(any('PHP eval(base64)' in l for l in labels))
            self.assertTrue(any(l.strip('— ').strip() == 'Manage'
                                for l in labels))
            self.assertFalse(any(l.strip('— ').strip() == 'View'
                                 for l in labels))
            # The Manage checkboxes flip their vars.
            b = d.encode_var.get()
            d._toggle_encode()
            self.assertNotEqual(d.encode_var.get(), b)
        finally:
            d.destroy()

    def test_terminal_has_border_and_hscroll(self):
        n = R.SiteNode('https://h.test/s.php', 'shell')
        n.shell_param = 'cmd'
        d = R.WebShellDialog(_root, n)
        try:
            self.assertEqual(str(d.txt.cget('wrap')), 'none')
            self.assertGreaterEqual(int(d.txt.cget('bd')), 2)
            self.assertNotEqual(str(d.txt.cget('xscrollcommand')), '')
            # The frame around the terminal carries the window colour, not the
            # console black — so the sunken border reads and the black doesn't
            # bleed into the 4px gutter.
            self.assertEqual(_hex(d.txt.master.cget('bg')), _hex(R.C['bg']))
            self.assertNotEqual(_hex(d.txt.master.cget('bg')),
                                _hex(d.txt.cget('bg')))
        finally:
            d.destroy()

    def test_terminal_follows_the_style(self):
        # The terminal paints each style's own console palette (Luna → the blue
        # PowerShell, Hacker → green phosphor), live on a style switch.
        n = R.SiteNode('https://h.test/s.php', 'shell')
        n.shell_param = 'cmd'
        prev = R.C['style']
        d = R.WebShellDialog(_root, n)
        try:
            for name in ('Luna', 'Hacker', 'Classic'):
                R.restyle_app(_root, name)
                term = R.STYLES[name]['terminal']
                self.assertEqual(_hex(d.txt.cget('bg')), _hex(term['bg']), name)
                self.assertEqual(_hex(d.txt.cget('fg')), _hex(term['fg']), name)
                self.assertEqual(_hex(d.txt.tag_cget('err', 'foreground')),
                                 _hex(term['err']), name)
            # Luna's console is the PowerShell blue.
            R.restyle_app(_root, 'Luna')
            self.assertEqual(_hex(d.txt.cget('bg')), _hex('#012456'))
        finally:
            d.destroy()
            R.restyle_app(_root, prev)

    def test_save_persists_all_interactions(self):
        saved = []
        n = R.SiteNode('https://h.test/s.php', 'shell')
        n.shell_param, n.shell_method = 'cmd', 'GET'
        d = R.WebShellDialog(_root, n, on_save=saved.append)
        try:
            d._done('id', 'GET', 'https://h.test/s.php?cmd=id', None,
                    False, 'root\n', 200, 'OK', 'root\n')
            d._done('whoami', 'POST', 'https://h.test/s.php', {'cmd': 'whoami'},
                    False, 'root\n', 200, 'OK', 'root\n')
            d._save_site()
            self.assertEqual(len(saved), 2)
            self.assertEqual([x.req_method for x in saved], ['GET', 'POST'])
            self.assertEqual(saved[1].req_body, 'cmd=whoami')
            self.assertTrue(all(x.parent_url == 'https://h.test/s.php'
                                for x in saved))
        finally:
            d.destroy()


if __name__ == '__main__':
    unittest.main()
