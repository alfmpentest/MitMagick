"""HTTP intercept 'Forward all' (= turn interception off) + the ▶| / ▶ toolbar:

Backend (InterceptProxy, real controller, flows gated on worker threads):
  • resolve('forward_all') releases the shown flow (with its edits) AND flushes
    every queued flow as-is (none dropped), then turns interception OFF — OWASP
    ZAP's "Continue" / Burp's "Intercept off". No timer, no navigation heuristic,
    no auto re-arm;
  • with interception off every later flow passes straight through;
  • set_intercept(True) re-arms manually — the next request is held again;
  • resolve('forward') (step) releases only the current flow, queue intact,
    interception still on.

Frontend (ProxyPanel with a mock controller):
  • ▶| / ▶ / ✕ share one gating condition (nothing held → disabled; HTTP flow
    with intercept ON → enabled; held WS frame → enabled);
  • ▶| → resolve('forward', …), ▶ → resolve('forward_all', …) for HTTP; a held
    WS frame takes priority → resolve_ws('forward'/'forward_all', payload)."""
import threading
import time
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

NAV = {'Host': 'a.test', 'Sec-Fetch-Dest': 'document',
       'Sec-Fetch-Mode': 'navigate'}
SUB = {'Host': 'a.test', 'Sec-Fetch-Dest': 'empty', 'Sec-Fetch-Mode': 'cors'}


def _flow(path, headers):
    return R.ProxyFlow('GET', 'http', 'a.test', 80, path, dict(headers), b'')


class ForwardAllBackend(unittest.TestCase):
    def setUp(self):
        self.shown = []
        self.ctrl = R.InterceptProxy(port=0, on_show=self.shown.append,
                                     ui_call=lambda fn: fn())
        self.ctrl.set_intercept(True)
        self.results = {}
        self.threads = []

    def tearDown(self):
        self.ctrl.set_intercept(False)            # release anything held
        for t in self.threads:
            t.join(2)

    def _gate(self, key, flow, phase='request'):
        def run():
            self.results[key] = self.ctrl._gate(flow, phase)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.threads.append(t)
        return t

    def _wait(self, cond, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.01)
        return cond()

    def _held(self, n):
        self.assertTrue(self._wait(lambda: len(self.ctrl._pending) == n),
                        len(self.ctrl._pending))

    def _done(self, *keys):
        self.assertTrue(self._wait(lambda: all(k in self.results for k in keys)),
                        (keys, self.results))

    def _hold_three(self):
        flows = [_flow('/f%d' % i, NAV) for i in (1, 2, 3)]
        for i, f in enumerate(flows, 1):
            self._gate('f%d' % i, f)
            self._held(i)
        self.assertIs(self.ctrl._current, flows[0])
        return flows

    def test_forward_all_forwards_queue_and_turns_intercept_off(self):
        # Forward all = release the shown flow + everything queued (none dropped),
        # then interception goes OFF (OWASP ZAP "Continue" / Burp "Intercept off").
        flows = self._hold_three()
        self.assertIs(self.ctrl.intercept, True)
        self.ctrl.resolve('forward_all')
        self._done('f1', 'f2', 'f3')
        self.assertEqual([self.results[k] for k in ('f1', 'f2', 'f3')],
                         [True, True, True])           # none dropped
        self.assertEqual(list(self.ctrl._pending), [])
        self.assertIsNone(self.ctrl._current)
        self.assertIs(self.ctrl.intercept, False)      # interception switched off
        self.assertIsNone(self.shown[-1])              # panel cleared
        self.assertFalse(any(f.dropped for f in flows))

    def test_forward_all_applies_edits_to_shown_flow_only(self):
        flows = self._hold_three()
        self.ctrl.resolve('forward_all', 'GET /edited HTTP/1.1\nHost: a.test',
                          lambda headers: b'')
        self._done('f1', 'f2', 'f3')
        self.assertEqual(flows[0].path, '/edited')
        self.assertEqual([f.path for f in flows[1:]], ['/f2', '/f3'])

    def test_after_forward_all_traffic_passes_through(self):
        # Interception is off, so later requests — navigation OR AJAX — pass
        # straight through; nothing is held and there is no auto re-arm.
        f = _flow('/login', NAV)
        self._gate('arm', f)
        self._held(1)
        self.ctrl.resolve('forward_all')
        self._done('arm')
        self.assertIs(self.ctrl.intercept, False)
        for key, hdrs in (('nav', NAV), ('ajax', SUB)):
            self._gate(key, _flow('/x', hdrs))
            self._done(key)
            self.assertIs(self.results[key], True)     # forwarded, not held
        self.assertEqual(list(self.ctrl._pending), [])

    def test_reenabling_intercept_holds_again(self):
        # The manual re-arm (the Burp/ZAP way): after forward_all turns it off,
        # switching Intercept back on traps the next request — the PortSwigger
        # fetch login (Sec-Fetch-Dest: empty) included.
        f = _flow('/login', NAV)
        self._gate('arm', f)
        self._held(1)
        self.ctrl.resolve('forward_all')
        self._done('arm')
        self.ctrl.set_intercept(True)
        self._gate('ajax', _flow('/login', SUB))       # fetch login POST shape
        self._held(1)
        self.assertNotIn('ajax', self.results)
        self.assertEqual(self.ctrl._current.path, '/login')

    def test_forward_step_keeps_queue(self):
        flows = self._hold_three()
        self.ctrl.resolve('forward')
        self._done('f1')
        time.sleep(0.05)
        self.assertNotIn('f2', self.results)
        self.assertNotIn('f3', self.results)
        self.assertIs(self.ctrl._current, flows[1])
        self.assertEqual(list(self.ctrl._pending), flows[1:])
        self.assertIs(self.ctrl.intercept, True)       # step never changes intercept


@unittest.skipIf(_root is None, 'no display for Tk')
class ToolbarRouting(unittest.TestCase):
    def setUp(self):
        self.ctrl = unittest.mock.Mock()
        self.ctrl.intercept = False
        self.frame = tk.Frame(_root)
        self.p = R.ProxyPanel(self.frame, controller=self.ctrl)
        self.p.pack()
        _root.update_idletasks()

    def tearDown(self):
        self.p._current = None
        self.p._ws_current = None
        self.frame.destroy()
        settle()

    def _states(self):
        return [str(b.cget('state'))
                for b in (self.p.fwd_btn, self.p.fwdall_btn, self.p.drop_btn)]

    def _hold_http(self):
        self.ctrl.intercept = True
        self.p._current = _flow('/x', NAV)
        self.p._update_buttons()

    def test_shared_gating(self):
        self.p._update_buttons()
        self.assertEqual(self._states(), ['disabled'] * 3)
        self.ctrl.intercept = True
        self.p._update_buttons()                       # ON but nothing held
        self.assertEqual(self._states(), ['disabled'] * 3)
        self._hold_http()
        self.assertEqual(self._states(), ['normal'] * 3)
        self.ctrl.intercept = False
        self.p._current = None
        self.p._ws_current = object()                  # WS frame, HTTP off
        self.p._update_buttons()
        self.assertEqual(self._states(), ['normal'] * 3)

    def test_http_routing(self):
        self._hold_http()
        self.p.fwd_btn.invoke()
        self.assertEqual(self.ctrl.resolve.call_args[0][0], 'forward')
        self.p.fwdall_btn.invoke()
        self.assertEqual(self.ctrl.resolve.call_args[0][0], 'forward_all')
        args = self.ctrl.resolve.call_args[0]
        self.assertEqual(len(args), 3)                 # head + body passed
        self.assertTrue(callable(args[2]))
        self.p.drop_btn.invoke()
        self.ctrl.resolve.assert_called_with('drop')
        self.ctrl.resolve_ws.assert_not_called()

    def test_ws_takes_priority(self):
        self._hold_http()
        self.p._ws_current = object()
        self.p._ws_binary = False
        self.p.body_txt.delete('1.0', 'end')
        self.p.body_txt.insert('1.0', 'frame')
        self.p.fwd_btn.invoke()
        self.ctrl.resolve_ws.assert_called_with('forward', b'frame')
        self.p.fwdall_btn.invoke()
        self.ctrl.resolve_ws.assert_called_with('forward_all', b'frame')
        self.p.drop_btn.invoke()
        self.ctrl.resolve_ws.assert_called_with('drop')
        self.ctrl.resolve.assert_not_called()


if __name__ == '__main__':
    unittest.main()
