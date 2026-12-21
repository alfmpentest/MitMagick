"""Edit ▸ Rename in the Site Structure / Node Inspector menus, and the
inspector's Overview grid.

- Both Options menus (and the right-click, which opens the inspector's) have
  an 'Edit' section — no 'Delete' section — holding Rename + the Delete rows.
- Rename is always shown; a click with 0 or 2+ nodes selected warns.
- Renaming changes only the NAME (tree text + inspector Name field), never the
  URL; an empty name restores the default; it survives a JSON round-trip.
- Overview: Name | Type, Status | Title, Content-Type | URL, all one width.
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class NodeRename(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('900x600')
        self.ip = R.InfoPanel(self.top, None)
        self.gp = R.GraphPanel(self.top, on_select=self.ip.show)
        self.ip.graph_panel = self.gp
        self.gp.info_panel = self.ip
        self.gp.pack(side='left', fill='both', expand=True)
        self.ip.pack(side='right', fill='both', expand=True)
        for p in ('/a', '/b'):
            self.gp.add_node(R.SiteNode(H + p, 'page', None))
        self.gp._rebuild_tree()
        self.top.update()

    def tearDown(self):
        self.top.destroy()
        settle()

    def _sections(self, items):
        return [t for t, c in items if c is None]

    def _edit_rows(self, items):
        out, on = [], False
        for t, c in items:
            if c is None:
                on = t == R.divider('Edit')
            elif on:
                out.append(t)
        return out

    def _select(self, *paths):
        self.gp.tree.selection_set(*[H + p for p in paths])
        self.top.update()

    def test_both_menus_have_edit_not_delete(self):
        self._select('/a')
        for items in (self.gp._options_items(), self.ip._opt_items()):
            secs = self._sections(items)
            self.assertIn(R.divider('Edit'), secs)
            self.assertNotIn(R.divider('Delete'), secs)
            self.assertEqual(self._edit_rows(items),
                             ['Rename', 'Delete selected', 'Delete all',
                              'Delete all domains', 'Undo delete'])

    def test_rename_always_shown_but_warns_unless_one_selected(self):
        for sel in ((), ('/a', '/b')):
            self.gp.tree.selection_set(*[H + p for p in sel])
            self.top.update()
            for items in (self.gp._options_items(), self.ip._opt_items()):
                self.assertIn('Rename', self._edit_rows(items))
                with mock.patch.object(R.messagebox, 'showwarning') as warn, \
                        mock.patch.object(R, 'ask_text') as ask:
                    dict(items)['Rename']()
                self.assertEqual(warn.call_count, 1)
                ask.assert_not_called()

    def test_rename_changes_the_name_not_the_url(self):
        self._select('/a')
        node = self.gp.nodes[H + '/a']
        with mock.patch.object(R, 'ask_text', return_value='  Login page  '):
            dict(self.gp._options_items())['Rename']()
        self.assertEqual(node.custom_name, 'Login page')
        self.assertEqual(node.url, H + '/a')
        self.assertIn(H + '/a', self.gp.nodes)
        self.assertEqual(self.gp.tree.item(H + '/a', 'text').strip(), 'Login page')
        self.assertEqual(self.gp.tree.selection(), (H + '/a',))
        self.assertEqual(self.ip.ov_vars['name'].get(), 'Login page')
        self.assertEqual(self.ip.ov_vars['url'].get(), H + '/a')

    def test_empty_name_restores_the_default(self):
        self._select('/a')
        node = self.gp.nodes[H + '/a']
        self.gp.rename_node(node, 'X')
        self.gp.rename_node(node, '')
        self.assertEqual(node.custom_name, '')
        self.assertEqual(self.gp.tree.item(H + '/a', 'text').strip(), 'a')

    def test_cancel_changes_nothing(self):
        self._select('/a')
        with mock.patch.object(R, 'ask_text', return_value=None):
            self.gp._menu_rename()
        self.assertEqual(self.gp.nodes[H + '/a'].custom_name, '')

    def test_name_survives_json_round_trip(self):
        n = R.SiteNode(H + '/x', 'page')
        n.custom_name = 'Renamed'
        back = R.SiteNode.from_dict(n.to_dict())
        self.assertEqual(back.custom_name, 'Renamed')
        self.assertEqual(back.url, H + '/x')


@unittest.skipIf(_root is None, 'no display for Tk')
class OverviewGrid(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('700x500')
        self.ip = R.InfoPanel(self.top, None)
        self.ip.pack(fill='both', expand=True)
        self.top.update()

    def tearDown(self):
        self.top.destroy()
        settle()

    def _entry(self, label):
        lab = next(w for w in self._all(self.ip)
                   if w.winfo_class() == 'Label' and w.cget('text') == label + ':')
        g = lab.grid_info()
        return next(w for w in lab.master.grid_slaves(row=g['row'],
                                                      column=g['column'] + 1))

    def _all(self, w):
        for c in w.winfo_children():
            yield c
            yield from self._all(c)

    def test_layout_and_equal_widths(self):
        pos = {}
        for lbl in ('Name', 'Length', 'Status', 'Time', 'Content-Type', 'URL'):
            e = self._entry(lbl)
            g = e.grid_info()
            pos[lbl] = (int(g['row']), int(g['column']))
            self.assertEqual(int(g.get('columnspan', 1)), 1, lbl)
        self.assertEqual(pos, {'Name': (1, 1), 'Length': (1, 3),
                               'Status': (2, 1), 'Time': (2, 3),
                               'Content-Type': (3, 1), 'URL': (3, 3)})
        widths = {self._entry(l).winfo_width()
                  for l in ('Name', 'Length', 'Status', 'Time', 'Content-Type',
                            'URL')}
        # equal, up to the 1 px Tk gives one column when the space is odd
        self.assertLessEqual(max(widths) - min(widths), 1, widths)

    def test_length_and_time_fields_populate(self):
        n = R.SiteNode('http://t/x', 'page')
        n.resp_status = 200
        n.req_body = 'ab'              # 2 UTF-8 bytes
        n.resp_body = 'hello'          # 5 UTF-8 bytes
        n.time_ms = 123.4
        self.ip.show(n)
        self.top.update()
        self.assertEqual(self.ip.ov_vars['length'].get(),
                         'req. length: 2 ; resp. length: 5')
        self.assertEqual(self.ip.ov_vars['time'].get(), '123 ms')

    def test_time_blank_when_untimed(self):
        n = R.SiteNode('http://t/y', 'page')
        n.resp_status = 200            # a response, but no measured latency
        self.ip.show(n)
        self.assertEqual(self.ip.ov_vars['time'].get(), '')
        self.assertEqual(self.ip.ov_vars['length'].get(),
                         'req. length: 0 ; resp. length: 0')

    def test_resp_length_zero_when_no_response(self):
        n = R.SiteNode('http://t/z', 'page')   # resp_status stays None
        n.req_body = 'x'
        self.ip.show(n)
        self.assertEqual(self.ip.ov_vars['length'].get(),
                         'req. length: 1 ; resp. length: 0')

    def test_time_ms_survives_json_round_trip(self):
        n = R.SiteNode('http://t/j', 'page')
        n.time_ms = 42.0
        back = R.SiteNode.from_dict(n.to_dict())
        self.assertEqual(back.time_ms, 42.0)

    def test_fields_move_down_by_the_gap_and_surface_list_shrinks_by_it(self):
        name = self._entry('Name')
        links = self.ip.surface_lb
        y0, h0 = name.winfo_rooty(), links.winfo_height()
        self.ip.set_fields_top_gap(13)
        self.top.update()
        self.assertEqual(name.winfo_rooty() - y0, 13)
        self.assertEqual(h0 - links.winfo_height(), 13)

    def test_gap_follows_a_widget_offset_from_its_window_top(self):
        holder = tk.Toplevel(_root)
        self.addCleanup(holder.destroy)
        holder.geometry('300x100+50+50')
        f = tk.Frame(holder, height=9)
        f.pack()
        e = tk.Entry(holder)
        e.pack()
        holder.update()
        self.ip.align_fields_to(e)
        self.top.update()
        self.assertEqual(self.ip._ov_top_gap,
                         e.winfo_rooty() - holder.winfo_rooty())
        self.assertGreaterEqual(self.ip._ov_top_gap, 9)


@unittest.skipIf(_root is None, 'no display for Tk')
class RenamePromptStyle(unittest.TestCase):
    """The rename prompt is an app popup, not Tk's stock askstring: bold label
    beside an Entry95, Cancel · OK of the settings popups' width."""

    def _open(self, after):
        _root.after(150, after)
        return R.ask_text('Rename node', 'Name:', initial='login',
                          note='Only the name changes.', parent=_root)

    def _dialog(self):
        return next(w for w in _root.winfo_children()
                    if isinstance(w, R._TextPrompt))

    def _walk(self, w):
        for c in w.winfo_children():
            yield c
            yield from self._walk(c)

    def test_looks_like_the_other_popups(self):
        seen = {}

        def check():
            d = self._dialog()
            ws = list(self._walk(d))
            seen['btns'] = sorted((str(b.cget('text')), int(b.cget('width')))
                                  for b in ws if isinstance(b, R.Btn))
            lab = next(w for w in ws if isinstance(w, tk.Label)
                       and w.cget('text') == 'Name:')
            from tkinter import font as tkfont
            seen['bold'] = tkfont.Font(font=lab.cget('font')).actual(
                'weight') == 'bold'
            seen['entry'] = any(isinstance(w, R.Entry95) for w in ws)
            seen['selected'] = d.entry.selection_present()
            d._cancel()
        self.assertIsNone(self._open(check))
        self.assertEqual(seen['btns'], [('Cancel', 8), ('OK', 8)])
        self.assertTrue(seen['bold'])
        self.assertTrue(seen['entry'])
        self.assertFalse(seen['selected'])

    def test_enter_returns_the_text_escape_cancels(self):
        def type_and_enter():
            d = self._dialog()
            d.var.set('Login page')
            d.event_generate('<Return>')
        self.assertEqual(self._open(type_and_enter), 'Login page')
        self.assertIsNone(self._open(
            lambda: self._dialog().event_generate('<Escape>')))


if __name__ == '__main__':
    unittest.main()
