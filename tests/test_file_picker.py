"""MitMagick file picker (mitmagick/filepicker.py): replaces Tk's file dialog in
every filedialog.ask* call. Pure helpers run headless; the window tests need the
private Xvfb display."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _pump(w, secs=0.3):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


class _TmpTree(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='fp-test-')
        os.mkdir(os.path.join(self.d, 'sub'))
        os.mkdir(os.path.join(self.d, '.hiddendir'))
        with open(os.path.join(self.d, 'words.txt'), 'w') as f:
            f.write('admin\nlogin\nroot')           # 3 lines, no final newline
        with open(os.path.join(self.d, 'b.lst'), 'w') as f:
            f.write('x\n')
        with open(os.path.join(self.d, 'notes.md'), 'w') as f:
            f.write('n\n')
        with open(os.path.join(self.d, '.secret'), 'w') as f:
            f.write('s\n')
        with open(os.path.join(self.d, 'bin.dat'), 'wb') as f:
            f.write(b'\x00\x01\x02')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)


class PureHelpers(_TmpTree):
    def test_parse_filetypes(self):
        self.assertEqual(R.filepick_parse_filetypes(
            [('Text files', '*.txt *.lst'), ('All files', '*.*')]),
            [('Text files', ['*.txt', '*.lst']), ('All files', ['*.*'])])
        self.assertEqual(R.filepick_parse_filetypes(None),
                         [('All files', ['*'])])
        self.assertEqual(R.filepick_parse_filetypes([('X', ('*.a', '*.b'))]),
                         [('X', ['*.a', '*.b'])])

    def test_match(self):
        self.assertTrue(R.filepick_match('A.TXT', ['*.txt']))
        self.assertTrue(R.filepick_match('Modelfile', ['*.md', 'Modelfile']))
        self.assertTrue(R.filepick_match('noext', ['*.*']))
        self.assertFalse(R.filepick_match('a.md', ['*.txt']))

    def test_list_dir_hides_dotfiles_and_filters(self):
        names = [r['name'] for r in
                 R.filepick_list_dir(self.d, ['*.txt', '*.lst'])]
        self.assertEqual(names, ['sub', 'b.lst', 'words.txt'])   # folders first
        everything = [r['name'] for r in R.filepick_list_dir(self.d)]
        self.assertNotIn('.secret', everything)
        self.assertNotIn('.hiddendir', everything)
        self.assertEqual([r['name'] for r in
                          R.filepick_list_dir(self.d, dirs_only=True)], ['sub'])
        self.assertEqual([r['name'] for r in
                          R.filepick_list_dir(self.d, query='WOR')],
                         ['words.txt'])

    def test_preview(self):
        p = os.path.join(self.d, 'words.txt')
        self.assertEqual(R.filepick_preview(p), ('admin\nlogin\nroot', 'text'))
        self.assertEqual(R.filepick_preview(os.path.join(self.d, 'bin.dat'))[1],
                         'binary')

    def test_save_target(self):
        self.assertEqual(R.filepick_save_target(self.d, 'out', '.har'),
                         os.path.join(self.d, 'out.har'))
        self.assertEqual(R.filepick_save_target(self.d, 'out.json', '.har'),
                         os.path.join(self.d, 'out.json'))
        self.assertEqual(R.filepick_save_target(self.d, '/tmp/x', 'txt'),
                         '/tmp/x.txt')

    def test_path_parts(self):
        self.assertEqual(R.filepick_path_parts('/home/kali'),
                         [('/', '/'), ('home', '/home'),
                          ('kali', '/home/kali')])

    def test_filedialog_is_patched(self):
        for name in ('askopenfilename', 'askopenfilenames',
                     'asksaveasfilename', 'askdirectory'):
            self.assertTrue(getattr(getattr(R.filedialog, name),
                                    '_mitmagick_picker', False), name)


@unittest.skipIf(_root is None, 'no display for Tk')
class PickerWindow(_TmpTree):
    def tearDown(self):
        for w in _root.winfo_children():
            if isinstance(w, R.FilePickerDialog):
                w.destroy()
        settle()
        super().tearDown()

    def _dlg(self, **kw):
        kw.setdefault('initialdir', self.d)
        dlg = R.FilePickerDialog(_root, **kw)
        _pump(dlg)
        return dlg

    def _names(self, dlg):
        return [dlg.tree.item(i, 'values')[0] for i in dlg.tree.get_children()]

    def test_layout_places_list_preview_side_by_side(self):
        dlg = self._dlg(filetypes=[('Text files', '*.txt *.lst')])
        x = lambda w: w.winfo_rootx()
        self.assertLess(x(dlg.places_lb) + dlg.places_lb.winfo_width(),
                        x(dlg.tree) + 1)
        self.assertLess(x(dlg.tree) + dlg.tree.winfo_width(), x(dlg.preview))
        top = lambda w: w.winfo_rooty()
        self.assertGreater(top(dlg.name_entry),
                           top(dlg.tree) + dlg.tree.winfo_height())

    def test_no_type_dropdown_and_cancel_rightmost_on_name_row(self):
        dlg = self._dlg(filetypes=[('Text files', '*.txt')])
        labels = [w.cget('text') for w in _walk(dlg)
                  if w.winfo_class() in ('Label', 'Button')]
        self.assertNotIn('Files of type:', labels)
        btns = {w.cget('text'): w for w in _walk(dlg)
                if w.winfo_class() == 'Button'
                and w.cget('text') in ('Open', 'Cancel')}
        e, o, c = dlg.name_entry, btns['Open'], btns['Cancel']
        # one row: entry, Open, then Cancel as the rightmost
        self.assertLess(e.winfo_rootx() + e.winfo_width(), o.winfo_rootx())
        self.assertLess(o.winfo_rootx() + o.winfo_width(), c.winfo_rootx())
        mid = lambda w: w.winfo_rooty() + w.winfo_height() // 2
        self.assertLessEqual(abs(mid(c) - mid(e)), 3)
        self.assertLessEqual(abs(mid(o) - mid(e)), 3)
        right = dlg.winfo_rootx() + dlg.winfo_width()
        self.assertLessEqual(c.winfo_rootx() + c.winfo_width(), right)

    def test_deep_path_bar_stays_left_of_filter(self):
        deep = os.path.join(self.d, *['folder-with-a-long-name-%d' % i
                                      for i in range(8)])
        os.makedirs(deep)
        dlg = self._dlg(initialdir=deep)
        dlg.geometry('760x480')
        _pump(dlg, 0.5)
        shown = [b for b in dlg._path_btns if b.winfo_ismapped()]
        self.assertIs(shown[-1], dlg._path_btns[-1])    # current folder shown
        self.assertTrue(dlg._path_ell.winfo_ismapped())  # leading ones hidden
        bar_right = dlg._pathbar.winfo_rootx() + dlg._pathbar.winfo_width()
        for b in shown:
            self.assertLessEqual(b.winfo_rootx() + b.winfo_width(), bar_right)

    def test_lists_filtered_entries(self):
        dlg = self._dlg(filetypes=[('Text files', '*.txt *.lst')])
        self.assertEqual(self._names(dlg), ['sub/', 'b.lst', 'words.txt'])
        dlg.destroy()
        dlg = self._dlg(filetypes=[('Text files', '*.txt *.lst'),
                                   ('All files', '*.*')])
        self.assertIn('notes.md', self._names(dlg))
        self.assertNotIn('.secret', self._names(dlg))
        dlg.filter_var.set('note')
        self.assertEqual(self._names(dlg), ['notes.md'])

    def test_select_shows_preview(self):
        dlg = self._dlg()
        iid = next(i for i in dlg.tree.get_children()
                   if dlg.tree.item(i, 'values')[0] == 'words.txt')
        dlg.tree.selection_set(iid)
        _pump(dlg, 0.5)
        self.assertEqual(dlg.preview.get('1.0', 'end-1c'), 'admin\nlogin\nroot')
        self.assertFalse(hasattr(dlg, 'preview_info'))  # no info line under it
        self.assertEqual(dlg.name_var.get(), 'words.txt')

    def test_open_returns_path_and_folder_navigation(self):
        dlg = self._dlg()
        dlg._load(os.path.join(self.d, 'sub'))
        self.assertEqual(dlg._cwd, os.path.join(self.d, 'sub'))
        dlg._go_back()
        self.assertEqual(dlg._cwd, self.d)
        dlg.name_var.set('words.txt')
        dlg._accept()
        self.assertEqual(dlg.result, os.path.join(self.d, 'words.txt'))

    def test_save_appends_extension(self):
        dlg = self._dlg(mode='save', defaultextension='.har',
                        initialfile='capture')
        self.assertEqual(dlg.name_var.get(), 'capture')
        dlg._accept()
        self.assertEqual(dlg.result, os.path.join(self.d, 'capture.har'))

    def test_dir_mode_lists_folders_only(self):
        dlg = self._dlg(mode='dir')
        self.assertEqual(self._names(dlg), ['sub/'])
        self.assertIsNone(dlg.preview)
        dlg._accept()
        self.assertEqual(dlg.result, self.d)

    def test_cancel_returns_empty(self):
        _root.after(300, lambda: [w._cancel() for w in _root.winfo_children()
                                  if isinstance(w, R.FilePickerDialog)])
        self.assertEqual(R.filedialog.askopenfilename(
            parent=_root, initialdir=self.d), '')
        _root.after(300, lambda: [w._cancel() for w in _root.winfo_children()
                                  if isinstance(w, R.FilePickerDialog)])
        self.assertEqual(R.filedialog.askopenfilenames(
            parent=_root, initialdir=self.d), ())


class PlacesStore(unittest.TestCase):
    """Options ▾ ▸ Manage places: pure helpers."""

    def test_default_category_holds_the_five_places(self):
        d = [p for p in R.filepick_default_places() if p['category'] == 'Default']
        self.assertEqual([p['path'] for p in d],
                         ['/', '~/', '~/Documents', '~/Downloads', '~/Desktop'])

    def test_categories_default_first_and_vanish_when_empty(self):
        places = [{'name': 'a', 'category': 'Work', 'path': '/tmp'},
                  {'name': 'b', 'category': 'Default', 'path': '/'}]
        self.assertEqual(R.filepick_categories(places), ['Default', 'Work'])
        places = places[1:]                          # last Work place removed
        self.assertEqual(R.filepick_categories(places), ['Default'])
        rows = R.filepick_place_rows(places)
        self.assertEqual(rows, [('Default', None, None), ('b', '/', 0)])

    def test_clean_places(self):
        self.assertEqual(R.filepick_clean_places([
            {'name': ' x ', 'category': '', 'path': '/a'},
            {'name': '', 'path': '/b'}, 'junk']),
            [{'name': 'x', 'category': 'Default', 'path': '/a'}])

    def test_loads_defaults_when_never_saved(self):
        with mock.patch.object(R, '_live_settings', lambda *a: {}):
            self.assertEqual(
                R.filepick_load_places(),
                R.filepick_default_places() + R.filepick_attack_places())

    def test_attack_sections_always_injected_and_never_persisted(self):
        attacks = R.filepick_attack_places()
        self.assertTrue(attacks, 'bundled attack wordlists should be present')
        # Every injected place is recognised as an attack place, carries a
        # vuln class as its category, and points at a real folder.
        for p in attacks:
            self.assertTrue(R.filepick_is_attack_place(p))
            self.assertTrue(p['name'] and p['category'])
            self.assertTrue(os.path.isdir(p['path']))
        self.assertIn('Injection', {p['category'] for p in attacks})
        # Saving a user place strips the injected ones, yet a reload re-adds them.
        # Sandbox the settings file so this never touches the real ~/.mitmagick.
        from pathlib import Path
        d = tempfile.mkdtemp(prefix='fp-attack-')
        self.addCleanup(shutil.rmtree, d, True)
        store = {}
        with mock.patch.object(R, 'SETTINGS_DIR', Path(d)), \
                mock.patch.object(R, 'SETTINGS_FILE', Path(d) / 'settings.json'), \
                mock.patch.object(R, '_live_settings', lambda *a: store):
            R.filepick_save_places(
                [{'name': 'Mine', 'category': 'Fuzzing', 'path': '~/lists'}]
                + attacks)
            saved = store[R.FILEPICK_PLACES_KEY]
            self.assertFalse([p for p in saved if R.filepick_is_attack_place(p)])
            self.assertEqual(len(saved), 1)
            reloaded = R.filepick_load_places()
            self.assertEqual(len([p for p in reloaded
                                  if R.filepick_is_attack_place(p)]), len(attacks))

    def test_no_cheat_sheet_places_in_picker(self):
        # The cheat sheets live only in the Tips reader now; the file picker
        # never injects a "Cheat sheets" category or any cheat-sheet Place.
        self.assertFalse(hasattr(R, 'filepick_cheatsheet_places'))
        with mock.patch.object(R, '_live_settings', lambda *a: {}):
            places = R.filepick_load_places()
        self.assertNotIn('Cheat sheets', R.filepick_categories(places))


class PlacesPersist(unittest.TestCase):
    """Saved places survive a restart: written to the settings file, read
    back by a fresh session, and kept by the app's own later settings saves."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='fp-settings-')
        self.addCleanup(shutil.rmtree, self.d, True)
        from pathlib import Path
        for name, val in (('SETTINGS_DIR', Path(self.d)),
                          ('SETTINGS_FILE', Path(self.d) / 'settings.json')):
            p = mock.patch.object(R, name, val)
            p.start()
            self.addCleanup(p.stop)

    def test_round_trip_across_sessions(self):
        mine = [{'name': 'Lists', 'category': 'Fuzzing', 'path': '~/lists'}]
        live = dict(R.load_settings())               # session 1: the app's dict
        with mock.patch.object(R, '_live_settings', lambda *a: live):
            R.filepick_save_places(mine)
            R.save_settings(live)                    # the app saves later on
        with mock.patch.object(R, '_live_settings', lambda *a: None):
            # session 2: the user's own places survive; the bundled attack
            # sections are appended fresh (injected, never persisted).
            self.assertEqual(R.filepick_load_places(),
                             mine + R.filepick_attack_places())


class FilesystemSearch(_TmpTree):
    def test_breadth_first_skips_hidden_and_respects_limit(self):
        deep = os.path.join(self.d, 'sub', 'deeper')
        os.makedirs(deep)
        open(os.path.join(deep, 'words-old.txt'), 'w').close()
        open(os.path.join(self.d, '.hiddendir', 'words.txt'), 'w').close()
        found = R.filepick_search_walk('WORDS', [self.d], [])
        self.assertEqual(found, [os.path.join(self.d, 'words.txt'),
                                 os.path.join(deep, 'words-old.txt')])
        self.assertEqual(len(R.filepick_search_walk('w', [self.d], [],
                                                    limit=1)), 1)
        self.assertEqual(R.filepick_search_walk('words', [self.d], [],
                                                cancelled=lambda: True), [])


@unittest.skipIf(_root is None, 'no display for Tk')
class OptionsMenu(_TmpTree):
    PLACES = [{'name': 'Root', 'category': 'Default', 'path': '/'},
              {'name': 'Tmp', 'category': 'Work', 'path': '/tmp'}]

    def setUp(self):
        super().setUp()
        self.saved = []
        patches = [mock.patch.object(R, 'filepick_load_places',
                                     lambda: [dict(p) for p in self.current]),
                   mock.patch.object(R, 'filepick_save_places',
                                     self._save)]
        self.current = [dict(p) for p in self.PLACES]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.dlg = R.FilePickerDialog(_root, initialdir=self.d)
        _pump(self.dlg)

    def _save(self, places):
        self.saved.append(places)
        self.current = places
        return places

    def tearDown(self):
        for w in _root.winfo_children():
            if isinstance(w, (R.FilePickerDialog, R.PlaceEditorDialog)):
                w.destroy()
        settle()
        super().tearDown()

    def test_options_right_of_filter_with_the_two_options(self):
        b = self.dlg._opt_btn
        fe = [w for w in _walk(self.dlg) if isinstance(w, R.Entry95)
              and str(w.cget('textvariable')) == str(self.dlg.filter_var)][0]
        self.assertGreater(b.winfo_rootx(), fe.winfo_rootx() + fe.winfo_width())
        rows = [t for t, _c in R.standard_menu_order(self.dlg._opt_items())]
        # Alphabetical: Manage places first, its rows Create / Delete / Edit.
        self.assertEqual(rows[:4], [R.divider('Manage places'),
                                    'Create', 'Delete', 'Edit'])
        self.assertIn('Search', rows)
        # View section: Reset view + a Columns sub-menu with one checkbox
        # (ticked = shown) per table column.
        self.assertIn(R.divider('View'), rows)
        self.assertIn('Reset view', rows)
        self.assertIn(R.subdivider('Columns'), rows)
        for _c, label, _w in self.dlg._COLS:
            self.assertIn('☑ %s' % label, rows)

    def test_rightclick_opens_the_same_menu_everywhere(self):
        mod = R.scroll_menu.__globals__
        seen = []

        def fake_pick(_w, texts, _pick, **kw):
            seen.append(list(texts))
        with mock.patch.dict(mod, {'scroll_pick': fake_pick}):
            self.dlg._opt_btn.open_menu()               # the Options ▾ button
            for w in (self.dlg.tree, self.dlg.places_lb, self.dlg.preview,
                      self.dlg.name_entry, self.dlg._path_btns[-1]):
                w.event_generate('<Button-3>', x=3, y=3)
                self.dlg.update()
        self.assertEqual(len(seen), 6)
        for texts in seen[1:]:
            self.assertEqual(texts, seen[0])
        self.assertNotIn('Copy', seen[0])

    def _select_places(self, *names):
        lb = self.dlg.places_lb
        lb.selection_clear(0, 'end')
        for i, t in enumerate(lb.get(0, 'end')):
            if t in names:
                lb.selection_set(i)
        lb.event_generate('<<ListboxSelect>>')
        self.dlg.update()

    def test_several_places_can_be_selected_without_navigating(self):
        cwd = self.dlg._cwd
        self.assertEqual(str(self.dlg.places_lb.cget('selectmode')), 'extended')
        self._select_places('Root', 'Tmp', '— Work —')
        self.assertEqual(self.dlg._selected_places(), [0, 1])
        self.assertEqual(len(self.dlg.places_lb.curselection()), 2)  # no heading
        self.assertEqual(self.dlg._cwd, cwd)

    def test_several_selected_delete_removes_them_all(self):
        self._select_places('Root', 'Tmp')
        with mock.patch.object(R.messagebox, 'askyesno',
                               lambda *a, **k: True) as _a:
            self.dlg._manage_place('delete')
        self.assertEqual(self.saved[-1], [])
        self.assertEqual(list(self.dlg.places_lb.get(0, 'end')), [])

    def test_several_selected_edit_and_create_warn(self):
        self._select_places('Root', 'Tmp')
        for action in ('edit', 'create'):
            with mock.patch.object(R.messagebox, 'showwarning') as warn, \
                    mock.patch.object(R, 'PlaceEditorDialog') as ed:
                self.dlg._manage_place(action)
            self.assertEqual(warn.call_count, 1, action)
            ed.assert_not_called()
        self.assertEqual(self.saved, [])

    def test_places_list_shows_categories(self):
        lb = self.dlg.places_lb
        self.assertEqual(list(lb.get(0, 'end')),
                         ['— Default —', 'Root', '— Work —', 'Tmp'])

    def _editor(self, action, current=None):
        return R.PlaceEditorDialog(self.dlg, action, self.current,
                                   current=current, path=self.d)

    def test_create_with_a_new_category_creates_it(self):
        e = self._editor('create')
        self.assertEqual(e.path_var.get(), self.d)   # the open folder
        e.name_var.set('Lists')
        e.cat_var.set('Fuzzing')
        e._ok()
        self.assertEqual(e.result[-1], {'name': 'Lists', 'category': 'Fuzzing',
                                        'path': self.d})
        self.assertIn('Fuzzing', R.filepick_categories(e.result))

    def test_edit_sets_name_category_and_path(self):
        e = self._editor('edit', current=1)
        self.assertEqual((e.name_var.get(), e.cat_var.get(), e.path_var.get()),
                         ('Tmp', 'Work', '/tmp'))
        e.name_var.set('Temp')
        e.cat_var.set('Default')
        e._ok()
        self.assertEqual(e.result[1], {'name': 'Temp', 'category': 'Default',
                                       'path': '/tmp'})
        # Work had only this place: it is gone
        self.assertEqual(R.filepick_categories(e.result), ['Default'])

    def test_delete_last_place_removes_its_category(self):
        e = self._editor('delete', current=1)
        with mock.patch.object(R.messagebox, 'askyesno', lambda *a, **k: True):
            e._ok()
        self.assertEqual(R.filepick_categories(e.result), ['Default'])

    def test_name_and_path_are_required(self):
        e = self._editor('create')
        e.path_var.set('')
        with mock.patch.object(R.messagebox, 'showerror') as err:
            e._ok()
        self.assertEqual(err.call_count, 1)
        self.assertIsNone(e.result)

    def test_search_reveals_the_first_hit(self):
        pop = self.dlg._open_search()
        self.addCleanup(pop.close)
        pop.var.set('words')
        pop.start()
        end = time.time() + 5
        while time.time() < end and not self.dlg.tree.selection():
            _pump(self.dlg, 0.1)
        sel = self.dlg.tree.selection()
        self.assertTrue(sel)
        self.assertEqual(self.dlg.tree.item(sel[0], 'values')[0], 'words.txt')


if __name__ == '__main__':
    unittest.main()
