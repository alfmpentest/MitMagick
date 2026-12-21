"""Dropdown / right-click menu SECTIONS open as a second menu.

Every popup goes through `scroll_pick`: a labelled divider ('—  Crypto  —')
and the rows under it collapse into one 'Crypto ▸' row, which opens a submenu
of that section's rows beside it — right of the menu, or left when the right
would cross the monitor's edge — kept inside the monitor on all four sides
(never spilling onto the next monitor). Plain dash dividers stay separators;
a menu that is one single section stays flat."""
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

BIG = (0, 0, 1920, 1080)
SMALL = (1920, 0, 1280, 720)


def two_monitors():
    return mock.patch.object(R, '_monitor_rects', lambda _w: [BIG, SMALL])


def _lb(top):
    return [w for w in top.winfo_children()[0].winfo_children()
            if w.winfo_class() == 'Listbox'][0]


def _key(w, key):
    w.focus_force()
    w.update()
    w.event_generate(key)


def _subs(top):
    return [w for w in top.winfo_children() if isinstance(w, tk.Toplevel)]


@unittest.skipIf(_root is None, 'no display')
class MenuSections(unittest.TestCase):
    def setUp(self):
        self.anchor = tk.Frame(_root)
        self.picked = []
        self.patch = two_monitors()
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        pop = R.__dict__.get('_pick_pop')
        if pop is not None:
            try:
                pop.destroy()
            except tk.TclError:
                pass
            R.__dict__['_pick_pop'] = None
        self.anchor.destroy()
        settle()

    def _items(self):
        return ['Top', R.divider('Crypto'), 'AES', 'RSA',
                R.divider('Hash'), 'MD5', 'SHA1', R.divider(), 'Last']

    def _open(self, at=(400, 300), items=None, n=60):
        items = items or self._items()
        divs = [i for i, s in enumerate(items) if s.startswith('—')]
        top = R.scroll_pick(self.anchor, items, self.picked.append, height=n,
                            at=at, divider_idxs=divs)
        top.update()
        return top

    def _open_section(self, top, label):
        lb = _lb(top)
        k = [i for i in range(lb.size()) if lb.get(i).startswith(label)][0]
        lb.selection_clear(0, 'end')
        lb.selection_set(k)
        _key(lb, '<Return>')
        top.update()
        sub = _subs(top)
        self.assertEqual(len(sub), 1)
        return k, sub[0]

    def test_sections_become_rows_with_an_arrow(self):
        lb = _lb(self._open())
        rows = [lb.get(i) for i in range(lb.size())]
        self.assertEqual(rows[0], 'Top')
        self.assertTrue(rows[1].startswith('Crypto') and rows[1].endswith('▸'))
        self.assertTrue(rows[2].startswith('Hash') and rows[2].endswith('▸'))
        self.assertEqual(rows[3], R.divider())          # plain line stays
        self.assertEqual(rows[4], 'Last')
        self.assertEqual(len(rows), 5)

    def test_section_opens_its_rows_and_picking_one_runs_it(self):
        top = self._open()
        _k, sub = self._open_section(top, 'Hash')
        slb = _lb(sub)
        self.assertEqual([slb.get(i) for i in range(slb.size())], ['MD5', 'SHA1'])
        slb.selection_clear(0, 'end')
        slb.selection_set(1)
        _key(slb, '<Return>')
        self.assertEqual(self.picked, ['SHA1'])
        self.assertIsNone(R.__dict__.get('_pick_pop'))

    def test_hovering_a_section_opens_it(self):
        top = self._open()
        lb = _lb(top)
        bb = lb.bbox(1)
        lb.event_generate('<Motion>', x=5, y=bb[1] + 2)
        end = time.time() + 0.5
        while time.time() < end and not _subs(top):
            top.update()
            time.sleep(0.01)
        self.assertEqual(len(_subs(top)), 1)

    def test_submenu_opens_right_level_with_its_section(self):
        top = self._open(at=(400, 300))
        k, sub = self._open_section(top, 'Crypto')
        lb = _lb(top)
        self.assertEqual(sub.winfo_rootx(), top.winfo_rootx() + top.winfo_width())
        self.assertLessEqual(abs(sub.winfo_rooty() - (lb.winfo_rooty()
                                                      + lb.bbox(k)[1])), 4)

    def test_submenu_flips_left_instead_of_spilling_onto_the_next_monitor(self):
        top = self._open(at=(1700, 300))        # right side of the BIG monitor
        _k, sub = self._open_section(top, 'Crypto')
        self.assertLessEqual(sub.winfo_rootx() + sub.winfo_width(),
                             top.winfo_rootx())
        self.assertLessEqual(sub.winfo_rootx() + sub.winfo_width(), 1920)

    def test_submenu_stays_inside_the_bottom_edge(self):
        items = ['a', R.divider('Many')] + ['row %d' % i for i in range(60)] \
            + [R.divider('Other'), 'x']
        top = self._open(at=(1950, 690), items=items)    # bottom of SMALL
        _k, sub = self._open_section(top, 'Many')
        self.assertGreaterEqual(sub.winfo_rooty(), 0)
        self.assertLessEqual(sub.winfo_rooty() + sub.winfo_height(), 720)
        self.assertGreaterEqual(sub.winfo_rootx(), 1920)
        self.assertLessEqual(sub.winfo_rootx() + sub.winfo_width(), 1920 + 1280)

    def test_escape_in_submenu_goes_back_to_the_menu(self):
        top = self._open()
        _k, sub = self._open_section(top, 'Crypto')
        _lb(sub).event_generate('<Escape>')
        top.update()
        self.assertEqual(_subs(top), [])
        self.assertIs(R.__dict__.get('_pick_pop'), top)

    def _nested(self):
        return ['Top', R.divider('Filter'), R.subdivider('By type'), 'page',
                'file', R.subdivider('By status'), '2xx', '404',
                R.divider('View'), 'Expand']

    def test_sub_divider_opens_a_third_level(self):
        items = self._nested()
        divs = [i for i, s in enumerate(items) if s.startswith(('—', '–'))]
        top = R.scroll_pick(self.anchor, items, self.picked.append, height=60,
                            at=(400, 300), divider_idxs=divs)
        top.update()
        _k, sub = self._open_section(top, 'Filter')
        slb = _lb(sub)
        rows = [slb.get(i) for i in range(slb.size())]
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0].startswith('By type') and rows[0].endswith('▸'))
        self.assertTrue(rows[1].startswith('By status') and rows[1].endswith('▸'))
        slb.selection_clear(0, 'end')
        slb.selection_set(1)
        _key(slb, '<Return>')
        sub.update()
        third = _subs(sub)
        self.assertEqual(len(third), 1)
        tlb = _lb(third[0])
        self.assertEqual([tlb.get(i) for i in range(tlb.size())], ['2xx', '404'])
        self.assertGreaterEqual(third[0].winfo_rootx(),
                                sub.winfo_rootx() + sub.winfo_width())
        _key(tlb, '<Escape>')                   # back to the second level
        sub.update()
        self.assertEqual(_subs(sub), [])
        self.assertIs(R.__dict__.get('_pick_pop'), top)
        slb.selection_clear(0, 'end')
        slb.selection_set(0)
        _key(slb, '<Return>')
        tlb = _lb(_subs(sub)[0])
        tlb.selection_clear(0, 'end')
        tlb.selection_set(1)
        _key(tlb, '<Return>')
        self.assertEqual(self.picked, ['file'])
        self.assertIsNone(R.__dict__.get('_pick_pop'))

    def test_a_single_section_menu_stays_flat(self):
        items = [R.divider('Clipboard'), 'Copy', 'Paste']
        lb = _lb(self._open(items=items))
        self.assertEqual([lb.get(i) for i in range(lb.size())], items)

    def test_menu_without_sections_is_unchanged(self):
        items = ['a', R.divider(), 'b']
        lb = _lb(self._open(items=items))
        self.assertEqual([lb.get(i) for i in range(lb.size())], items)


@unittest.skipIf(_root is None, 'no display')
class MenuButtonSections(unittest.TestCase):
    """scroll_menu (button + right-click) and styled_dropdown use it too."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('300x200+100+100')
        self.ticks = set()

    def tearDown(self):
        pop = R.__dict__.get('_pick_pop')
        if pop is not None:
            try:
                pop.destroy()
            except tk.TclError:
                pass
            R.__dict__['_pick_pop'] = None
        self.top.destroy()
        settle()

    def _rows(self):
        return ([('Run', lambda: None), (R.divider('Views'), None)]
                + R.mark_rows([(v, v) for v in ('A', 'B', 'C')],
                              lambda v: v in self.ticks, self._tick)
                + [(R.divider('More'), None), ('Help', lambda: None)])

    def _tick(self, v):
        self.ticks ^= {v}
        self.btn.open_menu()            # reopen so several can be ticked

    def test_multi_select_reopens_inside_its_section(self):
        self.btn = R.scroll_menu(self.top, 'Options', self._rows)
        self.btn.pack()
        self.top.update()
        self.btn.open_menu(300, 300)    # a right-click
        pop = R._pick_pop
        pop.update()
        lb = _lb(pop)
        k = [i for i in range(lb.size()) if lb.get(i).startswith('Views')][0]
        lb.selection_set(k)
        _key(lb, '<Return>')
        pop.update()
        slb = _lb(_subs(pop)[0])
        slb.selection_clear(0, 'end')
        slb.selection_set(1)
        _key(slb, '<Return>')
        self.assertEqual(self.ticks, {'B'})
        pop = R._pick_pop                # the reopened menu …
        pop.update()
        subs = _subs(pop)
        self.assertEqual(len(subs), 1)   # … with Views still open
        slb = _lb(subs[0])
        self.assertTrue(slb.get(1).startswith('☑'))
        pop.destroy()
        R.__dict__['_pick_pop'] = None
        self.btn.open_menu()             # opened by hand: sections closed
        R._pick_pop.update()
        self.assertEqual(_subs(R._pick_pop), [])

    def test_multi_select_reopens_inside_a_third_level(self):
        rows = lambda: ([('Run', lambda: None), (R.divider('Filter'), None),
                         (R.subdivider('Kinds'), None)]
                        + R.mark_rows([(v, v) for v in ('A', 'B')],
                                      lambda v: v in self.ticks, tick)
                        + [(R.divider('More'), None), ('Help', lambda: None)])

        def tick(v):
            self.ticks ^= {v}
            self.btn.reopen_menu()
        self.btn = R.scroll_menu(self.top, 'Options', rows)
        self.btn.pack()
        self.top.update()
        self.btn.open_menu(300, 300)
        pop = R._pick_pop
        pop.update()
        lb = _lb(pop)
        lb.selection_set([i for i in range(lb.size())
                          if lb.get(i).startswith('Filter')][0])
        _key(lb, '<Return>')
        sub = _subs(pop)[0]
        _key(_lb(sub), '<Return>')              # 'Kinds ▸' (its only row)
        tlb = _lb(_subs(sub)[0])
        tlb.selection_clear(0, 'end')
        tlb.selection_set(1)
        _key(tlb, '<Return>')
        self.assertEqual(self.ticks, {'B'})
        pop = R._pick_pop
        pop.update()
        self.assertEqual(pop.winfo_rootx(), 300)      # same right-click spot
        sub = _subs(pop)[0]
        third = _subs(sub)
        self.assertEqual(len(third), 1)                # Filter ▸ Kinds still open
        self.assertTrue(_lb(third[0]).get(1).startswith('☑'))

    def test_value_dropdown_sections(self):
        var = tk.StringVar(value='AES')
        opts = [R.divider('Crypto'), 'AES', 'RSA', R.divider('Hash'), 'MD5']
        dd = R.styled_dropdown(self.top, var, opts,
                               dividers=[opts[0], opts[3]], width=12)
        dd.pack()
        self.top.update()
        dd.invoke()
        pop = R._pick_pop
        pop.update()
        lb = _lb(pop)
        self.assertEqual(lb.size(), 2)
        lb.selection_set(1)
        _key(lb, '<Return>')
        pop.update()
        slb = _lb(_subs(pop)[0])
        slb.selection_clear(0, 'end')
        slb.selection_set(0)
        _key(slb, '<Return>')
        self.assertEqual(var.get(), 'MD5')


if __name__ == '__main__':
    unittest.main()
