"""DOMer — the DOM-Invader-style DOM-vulnerability workbench, and the Repeater's
JS-render toggle.

Covers:
  1. Pure URL/exploit logic: pollution parameters in every syntax (bracket /
     constructor / dotted) and location (query / hash), the exploit URL for the
     canonical transport_url→script.src gadget (the PortSwigger lab payload), and
     the cookie / postMessage PoC snippets.
  2. The instrumentation agent JS carries the hooks it claims (alert/console
     capture; the message monitor; the per-sink recorder with markers baked in).
  3. Scan orchestration (pp_scan_sources / pp_scan_gadgets / dom_scan_canary /
     dom_monitor_messages / dom_send_message) with a stubbed headless engine —
     no real browser.
  4. "Send to DOMer" appears in every Options ▾ Send section, and the tool is one
     of the empty Send-to Tools rows.
  5. The dialog: it seeds the target from a node, offers the modes in Options ▾ ▸
     Type and their settings in ▸ Manage, and each mode builds its widgets.
  6. The Repeater's JS-render toggle: off by default, appears in its Options ▾,
     flips, and leaves the plain-HTTP send path in place when off.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _labels(items):
    return [t for t, _c in items]


def _blank_res(url='', **over):
    res = {'ok': True, 'error': None, 'url': url, 'final_url': url, 'title': '',
           'alerts': [], 'console': [], 'errors': [], 'messages': [],
           'flows': [], 'readback': None, 'postload': None, 'dom': '',
           'dom_tree': ''}
    res.update(over)
    return res


# ── 1. pure URL / exploit logic ────────────────────────────────────────────────
class PureLogic(unittest.TestCase):
    def test_pollution_param_syntaxes(self):
        self.assertEqual(R.pp_pollution_param('foo', 'bar', 'bracket', encode=False),
                         '__proto__[foo]=bar')
        self.assertEqual(R.pp_pollution_param('foo', 'bar', 'constructor', encode=False),
                         'constructor[prototype][foo]=bar')
        self.assertEqual(R.pp_pollution_param('foo', 'bar', 'dotted', encode=False),
                         '__proto__.foo=bar')

    def test_build_url_query_and_hash(self):
        self.assertEqual(
            R.pp_build_pollution_url('https://lab/', 'x', 'y', 'query', 'bracket',
                                     encode=False),
            'https://lab/?__proto__[x]=y')
        self.assertEqual(
            R.pp_build_pollution_url('https://lab/?a=1#frag', 'x', 'y', 'query',
                                     'bracket', encode=False),
            'https://lab/?a=1&__proto__[x]=y#frag')
        self.assertEqual(
            R.pp_build_pollution_url('https://lab/', 'x', 'y', 'hash', 'bracket',
                                     encode=False),
            'https://lab/#__proto__[x]=y')

    def test_exploit_url_matches_lab(self):
        # The PortSwigger "DOM XSS via client-side prototype pollution" payload.
        self.assertEqual(
            R.pp_exploit_url('https://lab.example/', 'transport_url', 'script.src'),
            'https://lab.example/?__proto__[transport_url]=data:,alert(1);')

    def test_payload_for_sink(self):
        self.assertIn('alert(1)', R.pp_payload_for_sink('script.src'))
        self.assertIn('onerror=alert(1)', R.pp_payload_for_sink('innerHTML'))
        self.assertTrue(R.pp_payload_for_sink('a[href]').startswith('javascript:'))

    def test_exploit_poc_kinds(self):
        kind, poc = R.pp_exploit_poc('https://lab/', 'transport_url', 'script.src',
                                     'query', 'bracket')
        self.assertEqual(kind, 'url')
        self.assertTrue(poc.startswith('https://lab/?__proto__[transport_url]='))
        kind, poc = R.pp_exploit_poc('https://lab/', 'src', 'script.src',
                                     'cookie', 'bracket')
        self.assertEqual(kind, 'snippet')
        self.assertIn('document.cookie', poc)
        kind, poc = R.pp_exploit_poc('https://lab/', 'src', 'script.src',
                                     'message', 'json')
        self.assertEqual(kind, 'snippet')
        self.assertIn('postMessage', poc)
        self.assertIn('__proto__', poc)

    def test_catalogs(self):
        self.assertIn('transport_url', R.PP_GADGETS)
        wheres = {w for _l, w, _s in R.PP_SOURCE_SYNTAXES}
        self.assertEqual(wheres, {'query', 'hash', 'cookie', 'message'})
        src_keys = {k for k, _l in R.DOM_CANARY_SOURCES}
        self.assertEqual(src_keys, {'query', 'hash', 'cookie', 'localStorage',
                                    'sessionStorage', 'message', 'form'})
        self.assertEqual([k for k, _l in R.DOM_MODES],
                         ['canary', 'protopp', 'postmessage', 'dom'])


# ── 2. the instrumentation agent ────────────────────────────────────────────────
class AgentJs(unittest.TestCase):
    def test_base_agent_hooks_alert_console_messages(self):
        js = R.dom_instrument_agent()
        self.assertIn('window.__mm', js)
        self.assertIn("'alert'", js)
        self.assertIn("'confirm'", js)
        self.assertIn('addEventListener', js)        # error + message capture
        self.assertIn("'message'", js)
        # the alias the Repeater JS-render uses
        self.assertIn('window.__mm', R.PP_BASE_AGENT)

    def test_marker_agent_embeds_markers_and_hooks_sinks(self):
        js = R.dom_instrument_agent(['MARKER123'])
        self.assertIn('"MARKER123"', js)             # JSON-embedded marker
        for sink in ('script.src', 'innerHTML', 'document.write', 'eval',
                     'insertAdjacentHTML', 'setTimeout'):
            self.assertIn(sink, js)

    def test_agent_seeds_storage(self):
        js = R.dom_instrument_agent([], seeds={'local': {'k': 'v'}, 'session': {}})
        self.assertIn('localStorage.setItem', js)
        self.assertIn('"k": "v"', js)

    def test_postload_js_builds_actions(self):
        js = R.dom_postload_js(messages=['HELLO'], fill_forms=True, click=True,
                               form_value='FV')
        self.assertIn('"HELLO"', js)
        self.assertIn('postMessage', js)
        self.assertIn('.click()', js)
        self.assertIn('"FV"', js)


# ── 3. scan orchestration with a stubbed headless engine ────────────────────────
class ScanOrchestration(unittest.TestCase):
    def setUp(self):
        self._real = R.dom_capture

    def tearDown(self):
        R.dom_capture = self._real

    def test_scan_sources_confirms_bracket_query(self):
        # Object.prototype is "polluted" (sentinel echoed) only for the bracket
        # query-string vector.
        def fake(url=None, **kw):
            res = _blank_res(url)
            if ('__proto__[' in (url or '') and '?' in (url or '')
                    and '#' not in (url or '')):
                res['readback'] = url.split('=', 1)[1]
            return res
        R.dom_capture = fake
        found = R.pp_scan_sources('https://lab/', token='abc123')
        labels = [f['label'] for f in found]
        self.assertTrue(any('__proto__[x]' in l and l.startswith('query')
                            for l in labels), labels)
        self.assertEqual(len(found), 1)

    def test_scan_gadgets_finds_transport_url(self):
        def fake(url=None, **kw):
            res = _blank_res(url)
            if '__proto__[transport_url]=' in (url or ''):
                mk = (kw.get('markers') or [None])[0]
                res['flows'] = [{'sink': 'script.src', 'marker': mk,
                                 'value': mk, 'stack': 'x'}]
            return res
        R.dom_capture = fake
        found = R.pp_scan_gadgets('https://lab/', 'query', 'bracket',
                                  token='abc123')
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f['gadget'], 'transport_url')
        self.assertEqual(f['sink'], 'script.src')
        self.assertEqual(f['exploit_kind'], 'url')
        self.assertEqual(f['exploit'],
                         'https://lab/?__proto__[transport_url]=data:,alert(1);')

    def test_scan_canary_maps_query_source_to_sink(self):
        # The query canary token is reflected into innerHTML; others are not.
        def fake(url=None, **kw):
            res = _blank_res(url)
            head = (url or '').split('#', 1)[0]         # query part only
            for mk in (kw.get('markers') or []):
                if mk and ('mmc=' + mk) in head:        # reflected query token
                    res['flows'] = [{'sink': 'innerHTML', 'marker': mk,
                                     'value': '<b>' + mk + '</b>',
                                     'stack': 'at render (app.js:1)'}]
            return res
        R.dom_capture = fake
        flows = R.dom_scan_canary('https://lab/', ['query', 'hash'],
                                  token='abc123')
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]['source'], 'query')
        self.assertEqual(flows[0]['sink'], 'innerHTML')
        self.assertIn('app.js', flows[0]['stack'])

    def test_monitor_messages_returns_captured(self):
        def fake(url=None, **kw):
            return _blank_res(url, messages=[{'origin': 'https://a', 'data': 'hi'}])
        R.dom_capture = fake
        res = R.dom_monitor_messages('https://lab/')
        self.assertEqual(res['messages'][0]['data'], 'hi')

    def test_send_message_flags_sink_hit(self):
        def fake(url=None, **kw):
            mk = (kw.get('markers') or [None])[0]
            return _blank_res(url, flows=[{'sink': 'eval', 'marker': mk,
                                           'value': mk, 'stack': 's'}])
        R.dom_capture = fake
        out = R.dom_send_message('https://lab/', '{"x":"§MARK§"}', token='abc123')
        sinks = {f['sink'] for f in out['flows']}
        self.assertIn('eval', sinks)
        self.assertTrue(out['marker'].startswith('mmmsg'))


# ── 4. Send-to wiring + empty Tools row ─────────────────────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class Wiring(unittest.TestCase):
    def test_empty_tools_row_present(self):
        self.assertIn('DOMer', _labels(R.send_tools_rows()))

    def test_graph_and_inspector_menus_offer_domer(self):
        gp = R.GraphPanel(_root)
        ip = R.InfoPanel(_root, None)
        try:
            self.assertIn('Send to DOMer', _labels(gp._options_items()))
            self.assertIn('Send to DOMer', _labels(ip._opt_items()))
        finally:
            gp.destroy()
            ip.destroy()
            settle()


# ── 5. the dialog ───────────────────────────────────────────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class Dialog(unittest.TestCase):
    def _node(self, url='https://lab.example/?q=1'):
        n = R.SiteNode(url=url)
        n.req_url = url
        return n

    def test_seeds_target_from_node(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            self.assertEqual(d.target_var.get(), 'https://lab.example/?q=1')
        finally:
            d.destroy()
            settle()

    def test_default_mode_is_canary_and_builds_widgets(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            self.assertEqual(d._mode, 'canary')
            self.assertTrue(hasattr(d, '_flow_list'))
            self.assertTrue(hasattr(d, '_trace_btn'))
        finally:
            d.destroy()
            settle()

    def test_mode_switch_rebuilds_each_mode(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            d._pick_mode('protopp')
            self.assertEqual(d._mode, 'protopp')
            self.assertTrue(hasattr(d, '_src_btn') and hasattr(d, '_find_list'))
            d._pick_mode('postmessage')
            self.assertEqual(d._mode, 'postmessage')
            self.assertTrue(hasattr(d, '_msg_list'))
            d._pick_mode('dom')
            self.assertEqual(d._mode, 'dom')
            self.assertTrue(hasattr(d, '_dom_txt'))
        finally:
            d.destroy()
            settle()

    def test_options_type_and_manage(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            labels = _labels(R.standard_menu_order(d._options_items()))
            self.assertNotIn(R.divider('Scan'), labels)
            i = labels.index(R.divider('Type'))
            self.assertEqual(set(labels[i + 1:i + 5]), {
                '● Source → sink', '○ Prototype pollution',
                '○ postMessage', '○ Augmented DOM'})
            # every type keeps its own sub-section, even with a single row
            for _k, name in R.DOM_MODES:
                self.assertIn(R.subdivider(name), labels)
            self.assertEqual(labels.count('Target URL'), 3)
            self.assertIn('☑ Query string', labels)
            self.assertEqual(labels.count('Clear log'), 4)   # one per type
            self.assertIn('☐ Cookie', labels)
            self.assertIn('Target URL / highlight canary', labels)
            self.assertIn('Reset view', labels)        # Options ▾ ▸ View
            d._opt_btn.reopen_menu = lambda: None
            dict(d._options_items())['☐ Cookie']()
            self.assertTrue(d._src_vars['cookie'].get())
            dict(d._options_items())['○ postMessage']()
            self.assertEqual(d._mode, 'postmessage')
            self.assertIn('postMessage', d.title())
        finally:
            d.destroy()

    def test_view_section_has_reset_view_and_columns(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            self.assertTrue(d._tables)                      # canary has a table
            labels = _labels(R.standard_menu_order(d._options_items()))
            self.assertIn(R.divider('View'), labels)        # a real View section
            self.assertIn('Reset view', labels)
            self.assertIn(R.subdivider('Columns'), labels)  # column show/hide
            # every column of the current table is offered as a ☑ toggle
            for _cid, title in d._tables[0]._dom_cols:
                self.assertIn('☑ ' + title, labels)
        finally:
            d.destroy()

    def test_augmented_dom_type_has_no_view_section(self):
        # The Augmented DOM type is a text pane with no table — nothing to
        # reset or hide, so no View section (a lone Reset view would flatten).
        d = R.DOMerDialog(_root, self._node())
        try:
            d._pick_mode('dom')
            labels = _labels(R.standard_menu_order(d._options_items()))
            self.assertEqual(d._tables, [])
            self.assertNotIn(R.divider('View'), labels)
            self.assertNotIn('Reset view', labels)
        finally:
            d.destroy()

    def test_reset_view_clears_sorts_and_unhides_columns(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            self.assertTrue(d._tables)
            for tree in d._tables:
                tree._dom_sorts = [(tree._dom_cols[0][0], 1)]
                tree._dom_hidden = {tree._dom_cols[0][0]}
            dict(R.standard_menu_order(d._options_items()))['Reset view']()
            for tree in d._tables:
                self.assertEqual(tree._dom_sorts, [])
                self.assertEqual(tree._dom_hidden, set())
        finally:
            d.destroy()
            settle()

    def test_each_type_has_its_own_log(self):
        d = R.DOMerDialog(_root, self._node())
        shown = lambda: d._log.get('1.0', 'end').strip()
        real = R.scroll_pick

        def clear_log_of(name):
            """Pick the 'Clear log' row of sub-section `name` in the real menu."""
            def fake(_btn, texts, on_pick, **_kw):
                i = texts.index(R.subdivider(name))
                on_pick(texts[texts.index('Clear log', i)])
            R.__dict__['scroll_pick'] = fake
            try:
                d._opt_btn.open_menu()
            finally:
                R.__dict__['scroll_pick'] = real
        try:
            d._set_busy(True)
            d._log_line('canary 1')
            d._pick_mode('dom')
            self.assertEqual(shown(), '')
            d._log_line('canary 2')            # its scan is still running
            self.assertEqual(shown(), '')
            d._set_busy(False)
            d._log_line('dom 1')
            self.assertEqual(shown(), 'dom 1')
            clear_log_of('Source → sink')
            self.assertEqual(shown(), 'dom 1')
            self.assertEqual(d._logs['canary'], [])
            d._pick_mode('canary')
            self.assertEqual(shown(), '')
            d._log_line('canary 3')
            clear_log_of('Augmented DOM')
            self.assertEqual(shown(), 'canary 3')
            self.assertEqual(d._logs['dom'], [])
            clear_log_of('Source → sink')
            self.assertEqual(shown(), '')
        finally:
            d.destroy()
            settle()

    def test_action_buttons_sit_bottom_left(self):
        want = {'canary': ['Trace sources → sinks'],
                'protopp': ['Scan sources', 'Scan for gadgets'],
                'postmessage': ['Monitor messages'], 'dom': ['Snapshot DOM']}
        d = R.DOMerDialog(_root, self._node())
        try:
            for size in ('940x660', '680x500'):
                d.geometry(size)
                for mode, texts in want.items():
                    d._pick_mode(mode)
                    for _i in range(3):
                        d.update()
                    btns = d._actions.winfo_children()
                    self.assertEqual([b.cget('text') for b in btns], texts)
                    log_end = d._log.winfo_rooty() + d._log.winfo_height()
                    for b in btns:
                        self.assertGreaterEqual(b.winfo_rooty(), log_end)
                        self.assertLessEqual(
                            b.winfo_rooty() + b.winfo_height(),
                            d.winfo_rooty() + d.winfo_height())
                    self.assertLess(btns[0].winfo_rootx() - d.winfo_rootx(), 20)
        finally:
            d.destroy()
            settle()

    def test_labels_share_the_options_line(self):
        want = {'canary': ['Flows'],
                'protopp': ['Pollution sources', 'Gadgets → sinks'],
                'postmessage': ['Messages received'],
                'dom': ['Live DOM']}
        d = R.DOMerDialog(_root, self._node())
        try:
            d.geometry('680x500')
            o = d._opt_btn
            for mode, texts in want.items():
                d._pick_mode(mode)
                for _i in range(3):
                    d.update()
                heads = [w for w in d._top.winfo_children()
                         if isinstance(w, tk.Label)]
                self.assertEqual([w.cget('text') for w in heads], texts)
                for w in heads:
                    mid = w.winfo_rooty() + w.winfo_height() // 2
                    self.assertTrue(o.winfo_rooty() < mid
                                    < o.winfo_rooty() + o.winfo_height())
                    self.assertLess(w.winfo_rootx() + w.winfo_width(),
                                    o.winfo_rootx())
                if mode == 'protopp':       # each label over its own table
                    for w, t in zip(heads, (d._src_list, d._find_list)):
                        self.assertLessEqual(
                            abs(w.winfo_rootx() - t.winfo_rootx()), 4)
        finally:
            d.destroy()
            settle()

    def test_target_popup(self):
        d = R.DOMerDialog(_root, self._node())
        real, seen = R.ask_fields, []
        answer = [None]

        def fake(_title, fields, **_kw):
            seen.append([l for l, _v in fields])
            return answer[0]
        R.__dict__['ask_fields'] = fake
        try:
            d._edit_target()                               # cancelled
            self.assertEqual(d.target_var.get(), 'https://lab.example/?q=1')
            answer[0] = ['https://new.example/', 'tok']
            d._edit_target(canary=True)
            self.assertEqual(seen, [['Target URL:'],
                                    ['Target URL:', 'Highlight canary:']])
            self.assertEqual(d.target_var.get(), 'https://new.example/')
            self.assertEqual(d._canary_var.get(), 'tok')
            self.assertIn('https://new.example/', d.title())
        finally:
            R.__dict__['ask_fields'] = real
            d.destroy()
            settle()

    def test_flow_table_sorts_and_keeps_the_right_record(self):
        d = R.DOMerDialog(_root, self._node())
        try:
            d._flows = [
                {'source_label': 'Query string', 'sink': 'innerHTML',
                 'value': 'one\ntwo', 'stack': 's1'},
                {'source_label': 'Cookie', 'sink': 'eval', 'value': 'x' * 3000,
                 'stack': 's2'}]
            d._refill_flows()
            t = d._flow_list
            self.assertEqual(t.set('0', 'value'), 'one two')
            d._sort_table(t, 'source')
            self.assertEqual(t.get_children(), ('1', '0'))
            self.assertEqual(t.heading('source', 'text'), 'Source ▲')
            t.selection_set('1')
            d.update()
            self.assertIn('stack:\ns2', d._flow_detail.get('1.0', 'end'))
            self.assertLess(t.xview()[1], 1.0)      # long value: can scroll right
            d._on_escape()
            d.update()
            self.assertEqual(t.selection(), ())
            self.assertEqual(d._flow_detail.get('1.0', 'end').strip(), '')
        finally:
            d.destroy()
            settle()

    def test_results_arriving_after_a_type_switch(self):
        class PP:
            def finish(self, **_kw):
                pass
        d = R.DOMerDialog(_root, self._node())
        try:
            flows = [{'source_label': 'Cookie', 'sink': 'eval'}]
            d._pick_mode('dom')
            d._canary_done(flows, PP())
            self.assertFalse(d._busy)
            d._pick_mode('canary')
            self.assertEqual(len(d._flow_list.get_children()), 1)
            d._snapshot_done('<html>', PP())
            d._pick_mode('dom')
            self.assertIn('<html>', d._dom_txt.get('1.0', 'end'))
        finally:
            d.destroy()
            settle()


# ── 6. the Repeater JS-render toggle ────────────────────────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class RepeaterJsToggle(unittest.TestCase):
    def _repeater(self):
        n = R.SiteNode(url='https://lab.example/')
        n.req_url = 'https://lab.example/'
        return R.RepeaterDialog(_root, n)

    def test_toggle_default_off_and_appears_in_options(self):
        d = self._repeater()
        try:
            self.assertFalse(d.js_render_var.get())
            labels = _labels(d._opts_extra())
            self.assertTrue(any('JS render (headless browser)' in l
                                for l in labels), labels)
        finally:
            d.destroy()
            settle()

    def test_toggle_flips(self):
        d = self._repeater()
        try:
            d._toggle_js_render()
            self.assertTrue(d.js_render_var.get())
            d._toggle_js_render()
            self.assertFalse(d.js_render_var.get())
        finally:
            d.destroy()
            settle()


if __name__ == '__main__':
    unittest.main()
