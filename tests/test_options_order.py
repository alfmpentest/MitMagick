"""Every Options ▾ menu shows its entries in ONE order (standard_menu_order):
at every level (menu, section, sub-section) first the plain options and the
sections / sub-sections, then the checkboxes (☑/☐), then the radio buttons
(●/○), each group alphabetical. Sorting ignores the mark and a divider's
dashes, and folds case. It never adds or drops a row; same-named sections merge
under one divider; a section with ONE row is flattened (the row takes its
place as a row of its own type). A row that follows a section is preceded by
an invisible end marker (MENU_END_SECTION, or MENU_END_SUBSECTION one level
down). The Proxy's Open Console row is capitalised."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
D = R.divider
SD = R.subdivider
END = R.MENU_END_SECTION
END_SUB = R.MENU_END_SUBSECTION

# The shared Tools section and the Send-to tools, in their alphabetical order.
TOOLS_ALPHA = ['Clickjacker', 'Console', 'Cracker', 'CSRFer', 'Decoder',
               'Deobfuscator', 'Disassembler', 'Encoder', 'Encrypter',
               'Fuzzer', 'Metachanger', 'Proto-polluter', 'Repeater',
               'Servitor', 'Sheller', 'Signer']
SEND_ALPHA = ['Send to Clickjacker', 'Send to Console', 'Send to CSRFer',
              'Send to Deobfuscator', 'Send to Disassembler', 'Send to Fuzzer',
              'Send to Proto-polluter', 'Send to Repeater']


def noop():
    pass


def labels(items):
    return [t for t, _c in items]


def sections(items):
    return [R._opt_section_name(t) for t, c in items
            if c is None and t.startswith('—')]


def key(text):
    return R._opt_sort_key(text)


def kind(text):
    """0 plain option / section, 1 checkbox, 2 radio button."""
    return R._opt_row_kind(text)


def assert_alphabetical(tc, out, lead='—'):
    """Assert a standard_menu_order result follows the rule at every level:
    entries (rows and sections) ordered by (type, name) — plain options and
    sections first, then checkboxes, then radio buttons, each alphabetical —
    recursing into every section with the en-dash lead (and rows only below
    that). End markers only ever follow a section."""
    entries, cur, prev_section = [], None, False
    end = END if lead == '—' else END_SUB
    for text, cmd in out:
        if cmd is None and text == end:
            tc.assertTrue(prev_section, 'end marker not after a section')
            cur, prev_section = None, False
            continue
        if lead and cmd is None and text.startswith(lead):
            cur = [text, []]
            entries.append((0, key(text), cur))
            prev_section = True
            continue
        if cur is not None:
            cur[1].append((text, cmd))
        else:
            entries.append((kind(text), key(text), None))
    ks = [(k, n) for k, n, _b in entries]
    tc.assertEqual(ks, sorted(ks), (lead, ks))
    for _k, _n, sec in entries:
        if sec is not None:
            assert_alphabetical(tc, sec[1], '–' if lead == '—' else None)


class TestStandardOrder(unittest.TestCase):
    def test_sections_sort_alphabetically(self):
        items = [(D('View'), None), ('Reset view', noop),
                 (D('Save'), None), ('Export as JSON', noop),
                 (D('Send'), None), ('Send to Fuzzer', noop),
                 ('Send to Repeater', noop),
                 (D('Compare'), None), ('Compare Responses', noop),
                 ('Compare Requests', noop),
                 (D('Delete'), None), ('Delete all', noop),
                 ('Delete selected', noop)]
        out = R.standard_menu_order(items)
        self.assertEqual(labels(out), [
            D('Compare'), 'Compare Requests', 'Compare Responses',
            D('Delete'), 'Delete all', 'Delete selected',
            END, 'Export as JSON',            # one-row Save → a plain row
            'Reset view',                     # one-row View → a plain row
            D('Send'), 'Send to Fuzzer', 'Send to Repeater'])
        assert_alphabetical(self, out)
        rows = lambda its: sorted(t for t, c in its if c is not None)
        self.assertEqual(rows(out), rows(items))

    def test_same_section_merges_and_marks_are_ignored(self):
        items = [(D('Save'), None), ('Save response body…', noop),
                 (D('View'), None), ('☑ Show media', noop),
                 ('☐ Pretty-print bodies', noop), ('Reset view', noop),
                 (D('Save'), None), ('Save in Site Structure', noop)]
        out = R.standard_menu_order(items)
        # Two 'Save' dividers merge; in View the plain option comes first,
        # then the checkboxes, sorted with their marks ignored.
        self.assertEqual(labels(out), [
            D('Save'), 'Save in Site Structure', 'Save response body…',
            D('View'), 'Reset view', '☐ Pretty-print bodies', '☑ Show media'])
        self.assertEqual(sections(out).count('Save'), 1)

    def test_unknown_sections_and_rows_sort_in_too(self):
        items = [(D('Zeta'), None), ('z1', noop), ('a2', noop),
                 (D('Alpha'), None), ('a1', noop),
                 (D('View'), None), ('custom', noop), ('Reset view', noop)]
        out = R.standard_menu_order(items)
        # a1 (one-row Alpha, flattened) < View < Zeta; their rows each sort.
        self.assertEqual(labels(out), [
            'a1',
            D('View'), 'custom', 'Reset view',
            D('Zeta'), 'a2', 'z1'])
        assert_alphabetical(self, out)

    def test_subdivided_section_sorts_its_subdividers_and_rows(self):
        items = [(D('Filter'), None),
                 (SD('By type'), None), ('☑ page', noop), ('☑ file', noop),
                 (SD('By status'), None), ('☑ 4xx', noop), ('☑ 2xx', noop),
                 (D('Send'), None), ('Send to Fuzzer', noop)]
        out = R.standard_menu_order(items)
        filt = labels(out)[labels(out).index(D('Filter')):]
        # Sub-dividers sort (By status < By type) and each one's rows sort.
        self.assertEqual(filt[:6], [
            D('Filter'), SD('By status'), '☑ 2xx', '☑ 4xx',
            SD('By type'), '☑ file'])
        self.assertIn('☑ page', filt)

    def test_plain_rows_and_sections_interleave_by_name(self):
        items = [('Top', noop), ('Apex', noop),
                 (D('View'), None), ('Reset view', noop), ('Expand all', noop)]
        out = labels(R.standard_menu_order(items))
        self.assertEqual(out, ['Apex', 'Top', D('View'), 'Expand all',
                               'Reset view'])
        items.insert(0, ('Zoom', noop))
        out = labels(R.standard_menu_order(items))
        self.assertEqual(out[-2:], [END, 'Zoom'])    # ends View, then the row

    def test_type_groups_options_then_checkboxes_then_radios(self):
        items = [('● Zulu', noop), ('☑ Bravo', noop), ('Yankee', noop),
                 ('○ Alpha', noop), ('☐ Alpha', noop),
                 (D('Mid'), None), ('○ m2', noop), ('☐ m1', noop),
                 ('m3', noop), ('● m0', noop)]
        out = R.standard_menu_order(items)
        self.assertEqual(labels(out), [
            D('Mid'), 'm3', '☐ m1', '● m0', '○ m2',
            END, 'Yankee', '☐ Alpha', '☑ Bravo', '○ Alpha', '● Zulu'])
        assert_alphabetical(self, out)

    def test_row_after_subsection_gets_sub_end_marker(self):
        items = [(D('Guidance'), None), ('Tips', noop),
                 (SD('AI-Helper'), None), ('Wizard', noop), ('Manage AI', noop)]
        out = labels(R.standard_menu_order(items))
        self.assertEqual(out, [D('Guidance'), SD('AI-Helper'), 'Manage AI',
                               'Wizard', END_SUB, 'Tips'])

    def test_sub_end_marker_keeps_row_in_its_section(self):
        items = [D('A'), SD('S'), 's1', 's2', END_SUB, 'a1', D('B'), 'b1', 'b2']
        divs = {i for i, t in enumerate(items) if t in (D('A'), SD('S'),
                                                        END_SUB, D('B'))}
        rows = R._pick_sections(items, divs)
        self.assertEqual([r[0] for r in rows], ['section', 'section'])
        a_rows = rows[0][1][1]
        self.assertEqual(a_rows[0][0], 'section')          # sub-section S
        self.assertEqual(a_rows[1], ('item', items.index('a1')))

    def test_toolkit_menu_order(self):
        """The shared toolkit (Tools section) plus a dialog's extras."""
        items = R.toolkit_items([], None, show_media=True, crlf=False,
                                reset_view=noop)
        items += [(D('Manage'), None), ('☐ Follow redirects', noop),
                  ('Reset to original', noop),
                  (D('Save'), None), ('Save in Site Structure', noop)]
        out = R.standard_menu_order(items)
        assert_alphabetical(self, out)
        # Manage (two rows) < Tools < View, each a divider section; the lone
        # Save row flattens to a plain row at 'save in…', after Manage.
        self.assertEqual(sections(out), ['Manage', 'Tools', 'View'])
        ls = labels(out)
        self.assertEqual(_section(ls, 'Manage'),
                         ['Reset to original', '☐ Follow redirects'])
        lone = [ls[i + 1] for i, t in enumerate(ls) if t == END]
        self.assertEqual(lone, ['Save in Site Structure'])

    def test_tools_section_is_alphabetical(self):
        out = labels(R.standard_menu_order(R.toolkit_items([], None)))
        self.assertNotIn(D('Convert'), out)
        self.assertNotIn(D('Forge / Crack'), out)
        i = out.index(D('Tools'))
        self.assertEqual(out[i + 1:i + 1 + len(TOOLS_ALPHA)], TOOLS_ALPHA)


@unittest.skipIf(_root is None, 'no display')
class TestOptionsButtonsUseIt(unittest.TestCase):
    def tearDown(self):
        pop = R.__dict__.get('_pick_pop')
        if pop is not None:
            try:
                pop.destroy()
            except tk.TclError:
                pass
            R.__dict__['_pick_pop'] = None
        settle()

    def _opened(self, label):
        frame = tk.Frame(_root)
        got = {}
        items = [(D('View'), None), ('Reset view', noop),
                 (D('Send'), None), ('Send to Repeater', noop)]
        b = R.scroll_menu(frame, label, items)
        orig = R.scroll_pick
        try:
            R.__dict__['scroll_pick'] = lambda _b, texts, *a, **k: got.setdefault(
                'texts', texts)
            b.open_menu()
        finally:
            R.__dict__['scroll_pick'] = orig
            frame.destroy()
        return got['texts']

    def test_options_menu_is_ordered(self):
        # Both sections hold one row → both flatten into plain rows, sorted.
        self.assertEqual(self._opened('Options'),
                         ['Reset view', 'Send to Repeater'])

    def test_other_dropdowns_untouched(self):
        self.assertEqual(self._opened('Domain'),
                         [D('View'), 'Reset view', D('Send'), 'Send to Repeater'])


class TestProxyConsoleLabel(unittest.TestCase):
    def test_open_console_capitalised(self):
        with open(R.resource_path('mitmagick', 'proxy.py'), encoding='utf-8') as fh:
            src = fh.read()
        self.assertIn("('Open Console', self._open_console)", src)
        self.assertNotIn("'Open console'", src)

    def test_manage_rows_have_no_ellipsis(self):
        with open(R.resource_path('mitmagick', 'proxy.py'), encoding='utf-8') as fh:
            src = fh.read()
        self.assertIn("('Manage proxy', self._manage_proxy)", src)
        self.assertIn("('Manage Tor', self._manage_tor)", src)
        self.assertNotIn("Manage proxy…", src)
        self.assertNotIn("Manage Tor…", src)


@unittest.skipIf(_root is None, 'no display')
class TestSiteStructureConsoleRow(unittest.TestCase):
    """Site Structure ▸ Options: no Console section; 'Send to Console' is one of
    the Send rows, which are themselves alphabetical."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.opened = []
        self.gp = R.GraphPanel(self.top, on_open_console=self.opened.append)

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_send_section_is_alphabetical(self):
        out = R.standard_menu_order(self.gp._options_items())
        assert_alphabetical(self, out)
        self.assertNotIn('Console', sections(out))
        texts = labels(out)
        self.assertNotIn('Open in Console', texts)
        i = texts.index(D('Send'))
        send = texts[i + 1:i + 1 + len(SEND_ALPHA)]
        self.assertEqual(send, SEND_ALPHA)
        dict(out)['Send to Console']()
        self.assertEqual(self.opened, [None])

    def test_structure_rows_sort_ignoring_marks(self):
        out = labels(R.standard_menu_order(self.gp._options_items()))
        # Structure is a sub-section of View (not a top-level section).
        self.assertNotIn(D('Structure'), out)
        v = out.index(D('View'))
        i = out.index(R.subdivider('Structure'))
        nxt = next((k for k in range(v + 1, len(out))
                    if out[k].startswith('—')), len(out))
        self.assertTrue(v < i < nxt, 'Structure must sit inside View')
        rows = [t[2:] for t in out[i + 1:i + 3]]      # strip the ●/○ mark
        self.assertEqual(rows, ['By navigation', 'Real'])

    def test_export_import_section(self):
        gp = R.GraphPanel(self.top, on_save_json=noop, on_save_json_all=noop,
                          on_load_json=noop)
        out = labels(R.standard_menu_order(gp._options_items()))
        self.assertNotIn(D('Save / Load'), out)
        i = out.index(D('Export / Import'))
        self.assertEqual(out[i + 1:i + 4], ['Export all sites',
                                            'Export current site', 'Import site(s)'])


@unittest.skipIf(_root is None, 'no display')
class TestInspectorConsoleRow(unittest.TestCase):
    """Node Inspector ▸ Options: the Send rows are alphabetical (no 'Open in
    Console'); Open in Browser, alone in Open, is flattened to the top level."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.ip = R.InfoPanel(self.top, None, on_open_console=lambda _u: None)

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_send_section(self):
        out = labels(R.standard_menu_order(self.ip._opt_items()))
        self.assertNotIn('Open in Console', out)
        self.assertNotIn(D('Open'), out)         # single Open row → flattened
        self.assertIn('Open in Browser', out)
        i = out.index(D('Send'))
        self.assertEqual(out[i + 1:i + 1 + len(SEND_ALPHA)], SEND_ALPHA)


def _tools(items):
    out = labels(R.standard_menu_order(items))
    i = out.index(D('Tools'))
    rows = []
    for t in out[i + 1:]:
        if t == END or t.startswith('—'):
            break
        rows.append(t)
    return rows


@unittest.skipIf(_root is None, 'no display')
class TestToolsInEveryOptionsMenu(unittest.TestCase):
    """Site Structure, Node Inspector, History and the Compare window — the
    Options menus not built on the shared toolkit — carry the Tools section
    (alphabetical) and a Guidance section (the AI-Helper sub-section with
    Manage AI and Wizard, then Tips)."""
    TOOLS = TOOLS_ALPHA

    def setUp(self):
        self.top = tk.Toplevel(_root)

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_site_structure(self):
        self.assertEqual(_tools(R.GraphPanel(self.top)._options_items()), self.TOOLS)

    def test_inspector(self):
        self.assertEqual(_tools(R.InfoPanel(self.top, None)._opt_items()),
                         self.TOOLS)

    def test_guidance_section_is_alphabetical(self):
        for its in (R.GraphPanel(self.top)._options_items(),
                    R.InfoPanel(self.top, None)._opt_items()):
            out = labels(R.standard_menu_order(its))
            i = out.index(D('Guidance'))
            self.assertEqual(out[i:i + 6], [D('Guidance'),
                                            R.subdivider('AI-Helper'),
                                            'Manage AI', 'Wizard', END_SUB,
                                            'Tips'])

    def test_history_and_compare_sources(self):
        with open(R.resource_path('mitmagick', 'proxy.py'), encoding='utf-8') as fh:
            src = fh.read()
        hist = src[src.index('def _history_options'):]
        hist = hist[:hist.index('\n    def ')]
        self.assertIn('tools_rows(', hist)
        diff = src[src.index('class HistoryDiffDialog'):]
        diff = diff[diff.index('def _opt_items'):]
        diff = diff[:diff.index('\n    def ')]
        self.assertIn('tools_rows([self._txt], self)', diff)

    def test_history_has_har_not_export_json(self):
        with open(R.resource_path('mitmagick', 'proxy.py'), encoding='utf-8') as fh:
            src = fh.read()
        hist = src[src.index('def _history_options'):]
        hist = hist[:hist.index('\n    def ')]
        self.assertNotIn("'Export as JSON'", hist)
        self.assertIn("(divider('Export / Import'), None)", hist)
        self.assertIn("('Import as HAR', self.panel._import_har)", hist)
        self.assertIn("('Export selected as HAR', self._export_selected_har)",
                      hist)
        self.assertIn("('Export all as HAR', self.panel._export_har)", hist)

    def test_proxy_options_have_no_har(self):
        with open(R.resource_path('mitmagick', 'proxy.py'), encoding='utf-8') as fh:
            src = fh.read()
        bar = src[src.index('self._codec_btn = build_codec_menus('):]
        bar = bar[:bar.index('_build_req_resp_fixed(')]
        self.assertNotIn('HAR', bar)
        self.assertNotIn("divider('Export / Import')", bar)


def _section(out, name):
    """Rows of section `name` (up to the next divider / end-of-section)."""
    i = out.index(D(name))
    rows = []
    for t in out[i + 1:]:
        if t == END or t.startswith('—'):
            break
        rows.append(t)
    return rows


@unittest.skipIf(_root is None, 'no display')
class TestInspectorSetShellInTools(unittest.TestCase):
    """Node Inspector ▸ Options: 'Sheller' sits in Tools (not a Shell section);
    Open Shell shows on a shell node."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.ip = R.InfoPanel(self.top, None)

    def tearDown(self):
        self.top.destroy()
        settle()

    def _out(self):
        return labels(R.standard_menu_order(self.ip._opt_items()))

    def test_set_shell_under_tools(self):
        out = self._out()
        self.assertEqual(out.count('Sheller'), 1)
        self.assertIn('Sheller', _section(out, 'Tools'))
        self.assertTrue({'Encoder', 'Decoder', 'Signer', 'Cracker'}
                        <= set(_section(out, 'Tools')))
        self.assertNotIn(D('Shell'), out)

    def test_open_shell_still_on_shell_node(self):
        self.ip.node = R.SiteNode('https://h.test/shell.php', 'shell')
        out = self._out()
        self.assertEqual(out.count('Open Shell'), 1)
        self.assertNotIn('Open Shell', _section(out, 'Tools'))
        self.assertIn('Sheller', _section(out, 'Tools'))

    def test_full_order(self):
        out = self._out()
        assert_alphabetical(self, R.standard_menu_order(self.ip._opt_items()))
        # Open in Browser ('open') precedes Send ('send') precedes Tools.
        self.assertLess(out.index('Open in Browser'), out.index(D('Send')))
        self.assertLess(out.index(D('Send')), out.index(D('Tools')))
        self.assertEqual(_section(out, 'Tools'), TOOLS_ALPHA)
        self.assertLess(out.index(D('Tools')), out.index(D('View')))
        self.ip.node = R.SiteNode('https://h.test/shell.php', 'shell')
        out = self._out()
        # Open Shell sorts by its own label: after Open in Browser, before Send.
        self.assertLess(out.index('Open in Browser'), out.index('Open Shell'))
        self.assertLess(out.index('Open Shell'), out.index(D('Send')))
        assert_alphabetical(self, R.standard_menu_order(self.ip._opt_items()))

    def test_tools_rows_shared_includes_sheller(self):
        # tools_rows is the raw section; once rendered it is alphabetical.
        out = labels(R.standard_menu_order(R.tools_rows([], self.top)))
        self.assertEqual(out, [D('Tools')] + TOOLS_ALPHA)


@unittest.skipIf(_root is None, 'no display')
class TestServitorClearLast(unittest.TestCase):
    def test_clear_interactions_sorts_in(self):
        dlg = R.ServitorDialog.__new__(R.ServitorDialog)

        class _Srv:
            running = False

            def config(self):
                return {'mode': 'local'}
        dlg.srv = _Srv()
        for name in ('_set_mode', '_stop', '_start', '_set_vps', '_poll_now',
                     '_create_domain', '_edit_domain', '_delete_domain',
                     '_new_payload', '_clear'):
            setattr(dlg, name, noop)
        items = R.toolkit_items([], None, show_media=False, crlf=False,
                                body_sides=()) + dlg._config_items()
        out = R.standard_menu_order(items)
        assert_alphabetical(self, out)
        # 'Clear interactions' is the lone row of the Interactions section, so
        # it is flattened in at 'interactions' — before Tools, not pinned last.
        self.assertIn('Clear interactions', labels(out))
        ls = labels(out)
        self.assertLess(ls.index('Clear interactions'), ls.index(D('Tools')))


if __name__ == '__main__':
    unittest.main()
