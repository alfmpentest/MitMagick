"""Proto-polluter — the client-side prototype-pollution scanner / exploit builder,
and the Repeater's JS-render toggle.

Covers:
  1. Pure URL/exploit logic: pollution parameters in every syntax (bracket /
     constructor / dotted) and location (query / hash), and the exploit URL for
     the canonical transport_url→script.src gadget (the PortSwigger lab payload).
  2. The instrumentation agent JS carries the hooks it claims (alert/console
     capture; the per-sink recorder with the marker baked in).
  3. Scan orchestration (pp_scan_sources / pp_scan_gadgets) with a stubbed
     headless engine — no real browser — confirms a source and finds a gadget.
  4. "Send to Proto-polluter" appears in every Options ▾ Send section, and the
     tool is one of the empty Send-to Tools rows.
  5. The Repeater's JS-render toggle: off by default, appears in its Options ▾,
     flips, and leaves the plain-HTTP send path in place when off.
"""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _labels(items):
    return [t for t, _c in items]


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
        # existing query → '&', fragment preserved
        self.assertEqual(
            R.pp_build_pollution_url('https://lab/?a=1#frag', 'x', 'y', 'query',
                                     'bracket', encode=False),
            'https://lab/?a=1&__proto__[x]=y#frag')
        # hash source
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
        # unknown href-style sink → javascript: URL
        self.assertTrue(R.pp_payload_for_sink('a[href]').startswith('javascript:'))

    def test_gadget_and_source_catalogs(self):
        self.assertIn('transport_url', R.PP_GADGETS)
        wheres = {w for _l, w, _s in R.PP_SOURCE_SYNTAXES}
        self.assertEqual(wheres, {'query', 'hash'})
        syntaxes = {s for _l, _w, s in R.PP_SOURCE_SYNTAXES}
        self.assertEqual(syntaxes, {'bracket', 'constructor', 'dotted'})


# ── 2. the instrumentation agent ────────────────────────────────────────────────
class AgentJs(unittest.TestCase):
    def test_base_agent_hooks_alert_and_console(self):
        js = R.PP_BASE_AGENT
        self.assertIn('window.__mm', js)
        self.assertIn("'alert'", js)
        self.assertIn("'confirm'", js)
        self.assertIn('addEventListener', js)        # error capture

    def test_sink_agent_embeds_marker_and_hooks_sinks(self):
        js = R.pp_sink_agent('MARKER123')
        self.assertIn('"MARKER123"', js)             # JSON-embedded marker
        for sink in ('script.src', 'innerHTML', 'document.write', 'eval'):
            self.assertIn(sink, js)


# ── 3. scan orchestration with a stubbed headless engine ────────────────────────
class ScanOrchestration(unittest.TestCase):
    def setUp(self):
        self._real = R.pp_capture

    def tearDown(self):
        R.pp_capture = self._real

    def test_scan_sources_confirms_bracket_query(self):
        # Stub the engine: Object.prototype is "polluted" (sentinel echoed back)
        # only for the bracket query-string vector.
        def fake(url, *, marker=None, readback_js=None, settle_ms=700,
                 timeout=20, log=None):
            res = {'ok': True, 'readback': None, 'sinks': [], 'alerts': [],
                   'console': [], 'errors': [], 'dom': '', 'url': url,
                   'final_url': url, 'title': ''}
            # The sentinel value is mmval<token>; it is what readback should
            # echo for a working vector. Pull it out of the URL we built.
            if '__proto__[' in url and '?' in url and '#' not in url:
                val = url.split('=', 1)[1]
                res['readback'] = val
            return res
        R.pp_capture = fake
        found = R.pp_scan_sources('https://lab/', token='abc123')
        labels = [f['label'] for f in found]
        self.assertTrue(any('__proto__[x]' in l and l.startswith('query')
                            for l in labels), labels)
        # the hash / constructor / dotted vectors did not confirm in this stub
        self.assertEqual(len(found), 1)

    def test_scan_gadgets_finds_transport_url(self):
        def fake(url, *, marker=None, readback_js=None, settle_ms=700,
                 timeout=20, log=None):
            res = {'ok': True, 'readback': None, 'sinks': [], 'alerts': [],
                   'console': [], 'errors': [], 'dom': '', 'url': url,
                   'final_url': url, 'title': ''}
            # Only the transport_url gadget "reaches" the script.src sink.
            if '__proto__[transport_url]=' in url:
                res['sinks'] = ['script.src']
            return res
        R.pp_capture = fake
        found = R.pp_scan_gadgets('https://lab/', 'query', 'bracket',
                                  token='abc123')
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f['gadget'], 'transport_url')
        self.assertEqual(f['sink'], 'script.src')
        self.assertEqual(f['exploit'],
                         'https://lab/?__proto__[transport_url]=data:,alert(1);')


# ── 4. Send-to wiring + empty Tools row ─────────────────────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class Wiring(unittest.TestCase):
    def test_empty_tools_row_present(self):
        self.assertIn('Proto-polluter', _labels(R.send_tools_rows()))

    def test_graph_and_inspector_menus_offer_protopolluter(self):
        gp = R.GraphPanel(_root)
        ip = R.InfoPanel(_root, None)
        try:
            self.assertIn('Send to Proto-polluter', _labels(gp._options_items()))
            self.assertIn('Send to Proto-polluter', _labels(ip._opt_items()))
        finally:
            gp.destroy()
            ip.destroy()
            settle()

    def test_dialog_seeds_target_from_node(self):
        n = R.SiteNode(url='https://lab.example/?q=1')
        n.req_url = 'https://lab.example/?q=1'
        d = R.ProtoPolluterDialog(_root, n)
        try:
            self.assertEqual(d.target_var.get(), 'https://lab.example/?q=1')
        finally:
            d.destroy()
            settle()


# ── 5. the Repeater JS-render toggle ────────────────────────────────────────────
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
            labels = _labels(d._opts_extra())      # mark_rows prefixes '☐ '/'☑ '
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
