"""Right-click selects like a left-click (widgets.py, _RC_SELECT_TAG): on every
table (ttk.Treeview) and list (tk.Listbox), right-clicking an item that isn't
selected selects it — with its <<…Select>> event — BEFORE the widget's own
right-click menu opens, so the menu acts on the clicked item. Right-clicking an
already-selected item keeps the whole (multi-)selection. Needs Xvfb."""
import time
import unittest
from tkinter import ttk

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _pump(w, secs=0.15):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


def _rclick(w, x, y):
    w.event_generate('<ButtonPress-3>', x=x, y=y)
    w.event_generate('<ButtonRelease-3>', x=x, y=y)
    _pump(w)


@unittest.skipIf(_root is None, 'no display for Tk')
class RightClickSelects(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('400x300+0+0')

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_treeview(self):
        tv = ttk.Treeview(self.top, columns=('a',), selectmode='extended')
        for i in range(4):
            tv.insert('', 'end', iid=str(i), values=('row%d' % i,))
        tv.pack(fill='both', expand=True)
        events, menu_saw = [], []
        tv.bind('<<TreeviewSelect>>', lambda e: events.append(tv.selection()))
        tv.bind('<Button-3>', lambda e: menu_saw.append(tv.selection()))
        _pump(self.top)
        tv.selection_set('0')
        _pump(self.top)
        events.clear()
        y = tv.bbox('2')[1] + 3
        _rclick(tv, 20, y)
        self.assertEqual(tv.selection(), ('2',))
        self.assertEqual(menu_saw[-1], ('2',))       # menu sees the new row
        self.assertTrue(events)                       # left-click's event too
        # an already-selected row in a multi-selection: kept as is
        tv.selection_set('1', '2')
        _pump(self.top)
        _rclick(tv, 20, y)
        self.assertEqual(tv.selection(), ('1', '2'))

    def test_listbox(self):
        lb = tk.Listbox(self.top, exportselection=False)
        for t in ('place1', 'place2', 'place3'):
            lb.insert('end', t)
        lb.pack(fill='both', expand=True)
        events, menu_saw = [], []
        lb.bind('<<ListboxSelect>>', lambda e: events.append(lb.curselection()))
        lb.bind('<Button-3>', lambda e: menu_saw.append(lb.curselection()))
        _pump(self.top)
        lb.selection_set(0)
        _rclick(lb, 10, lb.bbox(1)[1] + 2)
        self.assertEqual(lb.curselection(), (1,))
        self.assertEqual(menu_saw[-1], (1,))
        self.assertEqual(events, [(1,)])
        # below the last row: selection untouched
        _rclick(lb, 10, lb.winfo_height() - 3)
        self.assertEqual(lb.curselection(), (1,))


@unittest.skipIf(_root is None, 'no display for Tk')
class FilePickerPlaces(unittest.TestCase):
    """The owner's example: place1 selected, right-click place2 → Edit edits
    place2."""

    def test_rightclick_place2_then_edit(self):
        from unittest import mock
        places = [{'name': 'place1', 'category': 'Default', 'path': '/'},
                  {'name': 'place2', 'category': 'Default', 'path': '/tmp'}]
        with mock.patch.object(R, 'filepick_load_places',
                               lambda: [dict(p) for p in places]):
            dlg = R.FilePickerDialog(_root, initialdir='/')
            self.addCleanup(dlg.destroy)
            dlg.geometry('900x500+0+0')
            _pump(dlg, 0.3)
            lb = dlg.places_lb
            self.assertEqual(lb.get(1), 'place1')
            self.assertEqual(lb.curselection(), (1,))     # '/' is open
            opened = []
            with mock.patch.object(dlg._opt_btn, 'open_menu',
                                   lambda *a: opened.append(a)):
                _rclick(lb, 10, lb.bbox(2)[1] + 2)
            self.assertTrue(opened)                       # the Options menu
            self.assertEqual(lb.curselection(), (2,))
            self.assertEqual(dlg._selected_place(), 1)    # → place2
            e = R.PlaceEditorDialog(dlg, 'edit', dlg._places,
                                    current=dlg._selected_place())
            self.addCleanup(e.destroy)
            self.assertEqual(e.name_var.get(), 'place2')


if __name__ == '__main__':
    unittest.main()
