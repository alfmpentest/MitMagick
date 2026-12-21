"""Options ▾ ▸ View ▸ Columns ▸ — a checkbox per table column (ticked = shown)
in the Fuzzer, Proxy History and Collaborator tables. Toggling a column shows /
hides it via the Treeview's displaycolumns; the last visible column can't be
hidden.
"""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


def noop(*a, **k):
    pass


def _col_rows(items):
    """The (label, command) rows under the 'Columns' sub-divider of a menu."""
    out, inside = [], False
    for text, cmd in items:
        if text == R.subdivider('Columns'):
            inside = True
            continue
        if inside:
            if cmd is None:                 # next (sub)divider ends the section
                break
            out.append((text, cmd))
    return out


class _Mixin:
    def _rows(self):
        raise NotImplementedError

    def _tree(self):
        raise NotImplementedError

    def test_columns_subsection_lists_every_column(self):
        labels = [t for t, _c in self._rows()]
        self.assertTrue(labels, 'no Columns rows found')
        # every row is a checkbox, all ticked by default
        self.assertTrue(all(l.startswith('☑ ') for l in labels), labels)

    def test_toggling_hides_and_shows_a_column(self):
        rows = self._rows()
        label, cmd = rows[1]                 # the 2nd column (not the first)
        cid = label[2:]                      # strip the '☑ '
        cmd()                                # hide it
        disp = list(self._tree().cget('displaycolumns'))
        self.assertNotIn(self._cid_for(cid), disp)
        # reopen state: the row is now unticked
        self.assertTrue(
            any(l.startswith('☐ ') and l[2:] == cid for l, _c in self._rows()))
        # toggle back
        dict((l[2:], c) for l, c in self._rows())[cid]()
        self.assertIn(self._cid_for(cid), list(self._tree().cget('displaycolumns')))

    def test_cannot_hide_the_last_column(self):
        # hide every column but one, then try the last — it stays shown.
        rows = self._rows()
        for _label, cmd in rows[:-1]:
            # re-fetch each time (marks change), hide the first still-shown one
            for l, c in self._rows():
                if l.startswith('☑ '):
                    c()
                    break
        shown = [l for l, _c in self._rows() if l.startswith('☑ ')]
        self.assertEqual(len(shown), 1)
        # clicking the last shown one is a no-op
        dict((l[2:], c) for l, c in self._rows())[shown[0][2:]]()
        self.assertEqual(
            len([l for l, _c in self._rows() if l.startswith('☑ ')]), 1)


@unittest.skipIf(_root is None, 'no display')
class Fuzzer(_Mixin, unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update()
        self.addCleanup(settle)
        self.addCleanup(self.d.destroy)

    def _rows(self):
        return _col_rows(R.standard_menu_order(self.d._codec_btn._sm_items()))

    def _tree(self):
        return self.d.results_tv

    def _cid_for(self, label):
        return next(c for c, l, _w in self.d._RES_COLS if l == label)


@unittest.skipIf(_root is None, 'no display')
class History(_Mixin, unittest.TestCase):
    def setUp(self):
        panel = types.SimpleNamespace(history=[], _history_win=None,
                                      _import_har=noop, _export_har=noop)
        self.d = R.ProxyHistoryDialog(_root, panel)
        self.d.update()
        self.addCleanup(settle)
        self.addCleanup(self.d.destroy)

    def _rows(self):
        return _col_rows(R.standard_menu_order(self.d._history_options(True)))

    def _tree(self):
        return self.d.tree

    def _cid_for(self, label):
        return next(c for c, l, *_ in self.d._COLS if l == label)


@unittest.skipIf(_root is None, 'no display')
class Collaborator(_Mixin, unittest.TestCase):
    def setUp(self):
        self.d = R.CollaboratorDialog(_root)
        self.d.update()
        self.addCleanup(settle)
        self.addCleanup(lambda: self.d.winfo_exists() and self.d._on_close())

    def _rows(self):
        return _col_rows(R.standard_menu_order(self.d._config_items()))

    def _tree(self):
        return self.d.tree

    def _cid_for(self, label):
        return next(c for c, l, _w in self.d._COLS if l == label)


if __name__ == '__main__':
    unittest.main()
