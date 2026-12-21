"""Settings ▸ Interface ▸ Style: the style table, set_style() and the live switch.

Classic must stay exactly the look the app had before styles existed; every other
style must be readable and survive a live switch to and from any other."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from tkinter import font as tkfont, ttk

_root = _tk_root()
NEW_STYLES = ('Classic Dark', 'Luna', 'Frutiger Aero', 'Cyberpunk', 'Hacker', 'Script-kiddie')

# The pre-styles palette, pinned so a later palette edit can't drift Classic.
CLASSIC_PINNED = {
    'bg': '#c0c0c0', 'bg_dark': '#808080', 'highlight': '#ffffff',
    'shadow': '#808080', 'dark_shadow': '#404040', 'title_bg': '#000080',
    'title_fg': '#ffffff', 'btn': '#c0c0c0', 'black': '#000000',
    'window': '#ffffff', 'sel_bg': '#000080', 'sel_fg': '#ffffff',
    'graph_bg': '#ffffff', 'edge': '#999999', 'node_page': '#4a9eff',
    'node_file': '#ffd700', 'node_redirect': '#b71c1c', 'node_script': '#e67e22',
    'node_api': '#9b59b6', 'node_shell': '#2e7d32', 'node_sel': '#ff6b35',
    'ok': '#2e7d32', 'err': '#b71c1c', 'go_bg': '#2e7d32', 'stop_bg': '#b71c1c',
    'balloon_bg': '#fff59d', 'hit_bg': '#ffe79a', 'cur_bg': '#ff9632',
    'bad_bg': '#ffd6d6',
}


def _lum(colour):
    """WCAG relative luminance of '#rrggbb'."""
    def chan(i):
        v = int(colour[i:i + 2], 16) / 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * chan(1) + 0.7152 * chan(3) + 0.0722 * chan(5)


def contrast(a, b):
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class StyleTableTest(unittest.TestCase):
    def tearDown(self):
        R.set_style('Classic')

    def test_the_styles_with_classic_first_and_default(self):
        self.assertEqual(R.STYLE_NAMES, ('Classic',) + NEW_STYLES)
        self.assertEqual(R.DEFAULT_STYLE, 'Classic')
        self.assertEqual(R.DEFAULT_SETTINGS['ui_style'], 'Classic')

    def test_every_style_defines_every_key(self):
        want = set(R.STYLES['Classic'])
        for name in NEW_STYLES:
            self.assertEqual(set(R.STYLES[name]) - {'syntax'}, want, name)
            self.assertEqual(set(R.STYLES[name]['syntax']), set(R.SYNTAX_TAGS), name)

    def test_classic_is_unchanged(self):
        for key, value in CLASSIC_PINNED.items():
            self.assertEqual(R.STYLES['Classic'][key], value, key)
        self.assertEqual(R.STYLES['Classic']['font_stack'], ('MS Sans Serif',))
        self.assertEqual(R.STYLES['Classic']['mono_stack'], ('Courier',))

    def test_classic_dark_uses_the_colours_measured_from_zaps_dark_theme(self):
        dark = R.STYLES['Classic Dark']
        # tree_bg matches the text boxes (window) so the Site Structure tree is the
        # same dark as them, per the user's request.
        self.assertEqual(
            (dark['bg'], dark['tree_bg'], dark['window'], dark['black']),
            ('#3c3f41', '#293134', '#293134', '#bbbbbb'))
        self.assertEqual((dark['font_stack'], dark['mono_stack']),
                         (R.STYLES['Classic']['font_stack'],
                          R.STYLES['Classic']['mono_stack']))

    def test_every_style_trees_match_their_text_boxes(self):
        for name in R.STYLE_NAMES:
            self.assertEqual(R.STYLES[name]['tree_bg'], R.STYLES[name]['window'], name)

    def test_unknown_style_falls_back_to_classic(self):
        for bad in (None, '', 'Nope', 3):
            self.assertEqual(R.style_name(bad), 'Classic')
            self.assertEqual(R.set_style(bad), 'Classic')

    def test_set_style_mutates_C_in_place_and_keeps_font_sizes(self):
        before = R.C
        size, mono_size = R.C['font'][1], R.C['mono'][1]
        R.set_style('Hacker')
        self.assertIs(R.C, before)
        self.assertEqual(R.C['bg'], '#000000')
        self.assertEqual(R.C['style'], 'Hacker')
        self.assertEqual((R.C['font'][1], R.C['mono'][1]), (size, mono_size))

    def test_hacker_is_green_on_black(self):
        h = R.STYLES['Hacker']
        self.assertEqual(h['bg'], '#000000')
        r, g, b = (int(h['black'][i:i + 2], 16) for i in (1, 3, 5))
        self.assertGreater(g, 200)
        self.assertLess(max(r, b), 100)

    def test_script_kiddie_asks_for_comic_sans_with_a_linux_fallback(self):
        stack = R.STYLES['Script-kiddie']['font_stack']
        self.assertEqual(stack[0], 'Comic Sans MS')
        self.assertIn('Comic Neue', stack)

    def test_script_kiddie_is_beige_with_three_pastel_blues(self):
        s = R.STYLES['Script-kiddie']
        r, g, b = (int(s['bg'][i:i + 2], 16) for i in (1, 3, 5))
        self.assertTrue(r > g > b and b > 180, 'yellowish pastel background')
        blues = [s[k] for k in ('title_bg', 'sel_bg', 'active_bg')]
        self.assertEqual(len(set(blues)), 3)
        for colour in blues:
            r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
            self.assertTrue(b > g > r, colour)
        self.assertGreater(_lum(s['active_bg']), _lum(s['title_bg']))
        self.assertGreater(_lum(s['active_bg']), _lum(s['sel_bg']))

    def test_syntax_colours_follow_the_style_and_come_back(self):
        classic = R.SYNTAX_COLORS['keyword']['foreground']
        R.set_style('Cyberpunk')
        self.assertEqual(R.SYNTAX_COLORS['keyword']['foreground'],
                         R.STYLES['Cyberpunk']['syntax']['keyword'])
        self.assertEqual(R.SYNTAX_COLORS['keyword']['font_style'], 'bold')
        R.set_style('Classic')
        self.assertEqual(R.SYNTAX_COLORS['keyword']['foreground'], classic)


class ContrastTest(unittest.TestCase):
    """Everything that carries text or a status mark stays readable."""
    TEXT = ('bg', 'window', 'btn', 'balloon_bg', 'code_bg', 'select_bg', 'heading_bg',
            'bad_bg', 'diff_add', 'diff_del', 'hit_bg', 'cur_bg', 'flag_red',
            'flag_orange', 'flag_yellow', 'flag_green', 'flag_blue', 'flag_purple')

    def test_main_text(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            self.assertLess(abs(_lum(s['tk_bg']) - _lum(s['bg'])), 0.02, name)
            self.assertGreaterEqual(contrast(s['black'], s['tree_bg']), 4.5, name)
            for key in self.TEXT:
                self.assertGreaterEqual(contrast(s['black'], s[key]), 4.5,
                                        f'{name}: text on {key}')

    def test_selection_and_action_buttons(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            self.assertGreaterEqual(contrast(s['sel_fg'], s['sel_bg']), 4.5, name)
            self.assertGreaterEqual(contrast(s['title_fg'], s['title_bg']), 4.5, name)
            for key in ('go_bg', 'stop_bg', 'danger_bg'):
                self.assertGreaterEqual(contrast(s['action_fg'], s[key]), 3, f'{name} {key}')

    def test_status_and_dim_text_on_panels(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            for key in ('ok', 'err', 'warn', 'ask', 'shadow', 'dark_shadow', 'diff_hdr',
                        'accent'):
                for on in ('bg', 'window'):
                    self.assertGreaterEqual(contrast(s[key], s[on]), 3,
                                            f'{name}: {key} on {on}')

    def test_syntax_on_text_boxes(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            for tag, colour in s['syntax'].items():
                self.assertGreaterEqual(contrast(colour, s['window']), 3, f'{name}: {tag}')


class LiveSwitchPrerequisitesTest(unittest.TestCase):
    """A live switch tells roles apart by colour, so in a non-Classic style the
    roles Classic keeps apart must not collapse into one value."""
    def test_background_roles_are_distinct(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            keys = ('bg', 'window', 'btn', 'sel_bg', 'active_bg', 'trough',
                    'select_bg', 'heading_bg', 'go_bg', 'stop_bg', 'danger_bg',
                    'balloon_bg', 'code_bg', 'hit_bg', 'cur_bg')
            values = [s[k] for k in keys]
            self.assertEqual(len(values), len(set(values)), name)

    def test_text_roles_are_distinct(self):
        for name in NEW_STYLES:
            s = R.STYLES[name]
            values = [s[k] for k in ('black', 'shadow', 'dark_shadow', 'ok', 'err',
                                     'warn', 'ask', 'disabled_fg', 'action_fg')]
            self.assertEqual(len(values), len(set(values)), name)


@unittest.skipIf(_root is None, 'no display')
class LiveSwitchTest(unittest.TestCase):
    def setUp(self):
        R.restyle_app(_root, 'Classic')
        self.top = tk.Toplevel(_root)

    def tearDown(self):
        self.top.destroy()
        R.restyle_app(_root, 'Classic')
        settle()

    def _hex(self, colour):
        r, g, b = _root.winfo_rgb(colour)
        return '#%02x%02x%02x' % (r >> 8, g >> 8, b >> 8)

    def _sample(self):
        """One of each surface a style has to reach."""
        t = self.top
        w = {}
        w['plain_label'] = tk.Label(t, text='no colours set')
        w['label'] = tk.Label(t, bg=R.C['bg'], fg=R.C['black'], font=R.C['font_b'])
        w['btn'] = R.Btn(t, text='b')
        w['go'] = R.Btn(t, text='go', bg=R.C['go_bg'], fg=R.C['action_fg'])
        w['entry'] = tk.Entry(t, bg=R.C['window'])
        w['check'] = tk.Checkbutton(t, bg=R.C['bg'], selectcolor=R.C['window'])
        w['text'] = R.Text95(t)
        w['text'].tag_configure('you', foreground=R.C['accent'], font=R.C['font_b'])
        w['text'].tag_configure('add', background=R.C['diff_add'])
        w['text'].tag_configure('okay', foreground=R.C['ok'])
        w['canvas'] = tk.Canvas(t, bg=R.C['window'])
        w['rect'] = w['canvas'].create_rectangle(0, 0, 9, 9, fill=R.C['go_bg'],
                                                 outline=R.C['dark_shadow'])
        w['line'] = w['canvas'].create_line(0, 0, 9, 9, fill=R.C['highlight'])
        w['tree'] = ttk.Treeview(t)
        w['tree'].tag_configure('flag_red', background=R.C['flag_red'])
        return w

    def _state(self, w):
        out = {}
        for name in ('plain_label', 'label', 'btn', 'go', 'entry', 'check', 'text',
                     'canvas'):
            widget = w[name]
            for opt in ('background', 'foreground', 'selectcolor', 'font',
                        'activebackground', 'activeforeground', 'insertbackground'):
                if opt in widget.keys():
                    value = widget.cget(opt)
                    out[name, opt] = (str(value) if opt == 'font'
                                      else self._hex(value))
        text = w['text']
        out['tag you fg'] = self._hex(text.tag_cget('you', 'foreground'))
        out['tag you font'] = str(text.tag_cget('you', 'font'))
        out['tag add bg'] = self._hex(text.tag_cget('add', 'background'))
        out['tag ok fg'] = self._hex(text.tag_cget('okay', 'foreground'))
        c = w['canvas']
        out['rect fill'] = self._hex(c.itemcget(w['rect'], 'fill'))
        out['rect edge'] = self._hex(c.itemcget(w['rect'], 'outline'))
        out['line fill'] = self._hex(c.itemcget(w['line'], 'fill'))
        out['tree flag'] = self._hex(w['tree'].tag_configure('flag_red', 'background'))
        return out

    def test_open_widgets_take_the_new_style(self):
        w = self._sample()
        R.restyle_app(_root, 'Hacker')
        h = R.STYLES['Hacker']
        self.assertEqual(self._hex(w['plain_label'].cget('foreground')), h['black'])
        self.assertEqual(self._hex(w['plain_label'].cget('background')), h['tk_bg'])
        self.assertEqual(self._hex(w['btn'].cget('background')), h['btn'])
        self.assertEqual(self._hex(w['go'].cget('background')), h['go_bg'])
        self.assertEqual(self._hex(w['go'].cget('foreground')), h['action_fg'])
        self.assertEqual(self._hex(w['entry'].cget('background')), h['window'])
        self.assertEqual(self._hex(w['text'].tag_cget('you', 'foreground')), h['accent'])
        self.assertEqual(self._hex(w['canvas'].itemcget(w['rect'], 'fill')), h['go_bg'])
        self.assertEqual(self._hex(w['tree'].tag_configure('flag_red', 'background')),
                         h['flag_red'])
        self.assertEqual(self._hex(_root.cget('background')), h['bg'])

    def test_any_chain_of_switches_returns_to_the_same_classic(self):
        w = self._sample()
        before = self._state(w)
        for chain in (NEW_STYLES, NEW_STYLES[::-1], ('Hacker', 'Cyberpunk', 'Hacker')):
            for name in chain:
                R.restyle_app(_root, name)
            R.restyle_app(_root, 'Classic')
            self.assertEqual(self._state(w), before, chain)

    def test_title_and_selection_blues_stay_apart_from_classic(self):
        # Classic paints both with one navy; Script-kiddie has one blue for each.
        title = tk.Label(self.top, bg=R.C['title_bg'], fg=R.C['title_fg'])
        lb = tk.Listbox(self.top, selectbackground=R.C['sel_bg'],
                        selectforeground=R.C['sel_fg'])
        menu_row = tk.Menu(self.top, activebackground=R.C['sel_bg'])
        s = R.STYLES['Script-kiddie']
        R.restyle_app(_root, 'Script-kiddie')
        self.assertEqual(self._hex(title.cget('background')), s['title_bg'])
        self.assertEqual(self._hex(lb.cget('selectbackground')), s['sel_bg'])
        self.assertEqual(self._hex(menu_row.cget('activebackground')), s['sel_bg'])
        R.restyle_app(_root, 'Hacker')
        R.restyle_app(_root, 'Classic')
        self.assertEqual(self._hex(title.cget('background')), '#000080')
        self.assertEqual(self._hex(lb.cget('selectbackground')), '#000080')

    def test_new_widgets_follow_the_style_and_classic_adds_nothing(self):
        R.restyle_app(_root, 'Hacker')
        new = tk.Label(self.top, text='x')
        self.assertEqual(self._hex(new.cget('foreground')), R.STYLES['Hacker']['black'])
        R.restyle_app(_root, 'Classic')
        new = tk.Label(self.top, text='x')
        self.assertEqual(self._hex(new.cget('foreground')), '#000000')
        self.assertEqual(self._hex(new.cget('background')), '#d9d9d9')

    def test_classic_dark_keeps_tks_default_fonts(self):
        from tkinter import font as tkfont
        before = tkfont.nametofont('TkDefaultFont', root=_root).actual('family')
        R.restyle_app(_root, 'Classic Dark')
        self.assertEqual(
            tkfont.nametofont('TkDefaultFont', root=_root).actual('family'), before)

    def test_focus_ring_stays_off_in_every_style(self):
        for name in R.STYLE_NAMES:
            R.restyle_app(_root, name)
            self.assertEqual(str(tk.Button(self.top).cget('takefocus')), '0', name)
            self.assertEqual(int(tk.Button(self.top).cget('highlightthickness')), 0, name)

    def test_tree_arrows_take_the_text_colour(self):
        R.restyle_app(_root, 'Hacker')
        closed = _root._tree_indicator_imgs[0]
        self.assertEqual(tuple(closed.get(0, 8)), tuple(
            v >> 8 for v in _root.winfo_rgb(R.STYLES['Hacker']['black'])))

    def test_keep_style_widget_is_left_untouched(self):
        # A widget (and its children) that opt out with _keep_style keep their
        # colours across every switch — the mechanism the Sheller terminal uses
        # for the one box it repaints itself.
        shell = tk.Frame(self.top, bg='#000000')
        shell._keep_style = True
        text = tk.Text(shell, bg='#000000', fg='#00ff00')
        for name in R.STYLE_NAMES:
            R.restyle_app(_root, name)
            self.assertEqual(self._hex(shell.cget('background')), '#000000', name)
            self.assertEqual(self._hex(text.cget('background')), '#000000', name)

    def test_every_style_defines_a_terminal_palette(self):
        # The Sheller reads a per-style console palette; each style must carry a
        # complete one, and Luna's is the blue PowerShell.
        keys = {'bg', 'fg', 'dim', 'resp', 'err', 'caret'}
        for name in R.STYLE_NAMES:
            term = R.STYLES[name].get('terminal')
            self.assertIsInstance(term, dict, name)
            self.assertTrue(keys <= set(term), name)
        self.assertEqual(self._hex(R.STYLES['Luna']['terminal']['bg']), '#012456')
        self.assertEqual(self._hex(R.STYLES['Hacker']['terminal']['fg']), '#00ff41')

    def test_colours_are_translated_once(self):
        # Classic's text colour is black and Hacker's background is black: neither
        # the root nor a window may be translated twice into the text colour.
        R.restyle_app(_root, 'Hacker')
        self.assertEqual(self._hex(_root.cget('background')), '#000000')
        frame = tk.Frame(self.top, bg=R.C['bg'])
        R.restyle_app(_root, 'Classic')
        self.assertEqual(self._hex(frame.cget('background')), '#c0c0c0')

    def test_dropdown_label_is_respaced_for_the_new_font(self):
        b = R.scroll_menu(self.top, 'Pick', [('a', None)], width=20)
        for name in R.STYLE_NAMES:
            R.restyle_app(_root, name)
            self.assertEqual(b.cget('text'), R._dd_btn_text(b, 'Pick'), name)

    def test_toggle_switch_repaints_its_knob(self):
        var = tk.BooleanVar(self.top, value=False)
        sw = R.ToggleSwitch(self.top, variable=var)
        R.restyle_app(_root, 'Hacker')
        fills = {self._hex(sw.itemcget(i, 'fill')) for i in sw.find_all()
                 if sw.type(i) == 'rectangle'}
        self.assertIn(R.STYLES['Hacker']['btn'], fills)
        self.assertIn(R.STYLES['Hacker']['stop_bg'], fills)

    def test_a_dead_widget_does_not_stop_the_switch(self):
        w = self._sample()
        w['label'].destroy()
        R.restyle_app(_root, 'Cyberpunk')
        self.assertEqual(self._hex(w['btn'].cget('background')),
                         R.STYLES['Cyberpunk']['btn'])


@unittest.skipIf(_root is None, 'no display')
class SettingsPickerTest(unittest.TestCase):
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
        self.d = R.SettingsDialog(self.top, settings, lambda s: None)
        self.d.withdraw()
        return self.d

    def test_defaults_to_classic(self):
        d = self._dialog()
        self.assertEqual(d._gather()['ui_style'], 'Classic')

    def test_shows_and_gathers_the_saved_style(self):
        self.assertEqual(self._dialog(ui_style='Hacker')._gather()['ui_style'], 'Hacker')

    def test_unknown_saved_style_shows_classic(self):
        self.assertEqual(self._dialog(ui_style='Gone')._gather()['ui_style'], 'Classic')

    def test_picking_from_the_dropdown_selects_the_style(self):
        d = self._dialog()
        d.deiconify()
        d.update()
        rows = d._style_btn._sm_items()
        self.assertEqual([t.split(' ', 1)[1] for t, _c in rows], list(R.STYLE_NAMES))
        self.assertTrue(rows[0][0].startswith('●'))
        dict((t.split(' ', 1)[1], c) for t, c in rows)['Hacker']()
        d.update()
        self.assertEqual(d._gather()['ui_style'], 'Hacker')
        self.assertIn('Hacker', d._style_btn.cget('text'))
        marked = [t for t, _c in d._style_btn._sm_items() if t.startswith('●')]
        self.assertEqual(marked, ['● Hacker'])
        for w in d.winfo_children():
            if w.winfo_class() == 'Toplevel':
                w.destroy()

    def test_button_width_does_not_depend_on_the_picked_style(self):
        d = self._dialog()
        rows = lambda: dict((t.split(' ', 1)[1], c)
                            for t, c in d._style_btn._sm_items())
        self.addCleanup(R.restyle_app, _root, 'Classic')
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            widths = set()
            for name in R.STYLE_NAMES:
                rows()[name]()
                d.update_idletasks()
                widths.add(d._style_btn.winfo_reqwidth())
                # The longest name and its ▾ fit inside, in this style's font.
                self.assertLessEqual(
                    tkfont.Font(font=d._style_btn.cget('font')).measure(name + ' ▾'),
                    d._style_btn.winfo_reqwidth())
            self.assertEqual(len(widths), 1, style)
        for w in d.winfo_children():
            if w.winfo_class() == 'Toplevel':
                w.destroy()

    def test_is_on_the_interface_tab(self):
        d = self._dialog()
        page = d._style_btn.master
        self.assertEqual(d._nb.tab(str(page), 'text'), 'Interface')


if __name__ == '__main__':
    unittest.main()
