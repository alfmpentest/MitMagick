"""The in-page network-capture hook (_NET_CAPTURE_JS) must instrument the APIs
modern apps use to talk to the server, not just fetch/XHR: navigator.sendBeacon
(a POST), new WebSocket(...) and new EventSource(...) (realtime endpoints).
A real browser isn't available to unit tests, so this asserts on the injected
JS source — that each wrap is present, the original fetch/XHR wraps and the
idempotency guard are intact, and the records flow through the same ring buffer
the Python collector drains."""
import unittest

from _bootstrap import mitmagick as R


class NetCaptureJS(unittest.TestCase):
    def setUp(self):
        self.js = R.scan._NET_CAPTURE_JS

    # --- the pre-existing instrumentation must survive ---------------------
    def test_idempotency_guard_present(self):
        self.assertIn('__recon_net_installed', self.js)
        self.assertIn('if (window.__recon_net_installed) return;', self.js)

    def test_fetch_and_xhr_wraps_still_present(self):
        self.assertIn('window.fetch = function', self.js)
        self.assertIn('XMLHttpRequest.prototype.open', self.js)
        self.assertIn('XMLHttpRequest.prototype.send', self.js)
        # the shared record helper and ring buffer stay the single sink
        self.assertIn('window.__recon_net.push(o)', self.js)

    # --- the new wraps -----------------------------------------------------
    def test_sendbeacon_wrap(self):
        self.assertIn('navigator.sendBeacon', self.js)
        # recorded as a POST into the same rec() helper
        self.assertIn("rec('POST', url", self.js)
        # guarded so a page without sendBeacon is untouched
        self.assertIn("typeof navigator.sendBeacon==='function'", self.js)

    def test_websocket_wrap(self):
        self.assertIn('window.WebSocket = new Proxy', self.js)
        self.assertIn("rec('WS'", self.js)
        self.assertIn("typeof window.WebSocket!=='undefined'", self.js)
        # ws:// / wss:// rewritten to http(s) so the collector keeps it
        self.assertIn("replace(/^ws(s?):\\/\\//i,'http$1://')", self.js)

    def test_eventsource_wrap(self):
        self.assertIn('window.EventSource = new Proxy', self.js)
        self.assertIn("rec('SSE'", self.js)
        self.assertIn("typeof window.EventSource!=='undefined'", self.js)

    def test_constructor_semantics_preserved(self):
        # real objects are built with the original args, not re-implemented
        self.assertIn('Reflect.construct(target, args)', self.js)

    def test_new_wraps_are_inside_the_guarded_iife(self):
        # everything lives after the idempotency early-return and before the
        # IIFE closes, so a second install is a no-op for the new wraps too.
        guard = self.js.index('__recon_net_installed')
        close = self.js.rindex('})();')
        for needle in ('navigator.sendBeacon', 'window.WebSocket = new Proxy',
                       'window.EventSource = new Proxy'):
            pos = self.js.index(needle)
            self.assertTrue(guard < pos < close,
                            f'{needle} must sit inside the guarded IIFE')


if __name__ == '__main__':
    unittest.main()
