"""Proxy panel — WebSocket interception UI, driven against a real (not
listening) InterceptProxy controller:

  • the 'WS Intercept' checkbox in the Manage Proxy popup (ProxySettingsDialog;
    Options ▾ ▸ Proxy holds 'Manage proxy' / 'Manage Tor'; no Manage section) flips
    controller.ws_intercept_enabled on its own (the HTTP Intercept is untouched)
    and fires on_intercept_change;
  • a held frame (controller.on_ws_trap → panel.show_ws_trap) shows direction /
    opcode / url in Request Headers and the payload in Request Body (hex for a
    binary frame), enables ▶▮ / ▶ / ✕;
  • ▶▮ forwards the EDITED body, ✕ drops, ▶ Forward all forwards and stops holding
    that connection only; the panel clears afterwards;
  • 'WS held: N' shows the frames waiting (shown + queued);
  • set_intercept_locked (a scan running) greys the HTTP Intercept button; the
    popup's refresh_ws_lock disables the WS checkbox (keeping its tick), shows
    the '(scan running …)' note, and the toggle no-ops until unlocked;
  • the popup exposes the moved CRLF / system-proxy / headers controls, and the
    Manage Tor popup the live 'Route through Tor' checkbox.

The relay thread is simulated: intercept_ws_frame runs on a worker thread
(where it blocks), and ui_call queues the panel update for the Tk thread."""
import threading
import types
import time
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
URL = 'wss://chat.test/socket'


def _frame(opcode=0x1, payload=b''):
    return {'fin': True, 'opcode': opcode,
            'opcode_name': {1: 'text', 2: 'binary'}[opcode],
            'masked': True, 'length': len(payload), 'payload': payload}


@unittest.skipIf(_root is None, 'no display for Tk')
class WSInterceptUI(unittest.TestCase):
    def setUp(self):
        self.ui_q = []
        self.ctrl = R.InterceptProxy(port=0, ui_call=self.ui_q.append)
        self.frame = tk.Frame(_root)
        self.changes = []                          # on_intercept_change calls
        self.panel = R.ProxyPanel(self.frame, controller=self.ctrl,
                                  on_intercept_change=self.changes.append)
        self.panel.pack()
        self.ctrl.on_ws_trap = self.panel.show_ws_trap
        # Route the count signal exactly as app.py does (app._ws_count_change →
        # proxy_panel._refresh_ws_count).
        app_stub = types.SimpleNamespace(proxy_panel=self.panel)
        self.ctrl.on_ws_count_change = (
            lambda d: R.app._ws_count_change(app_stub, d))
        self.results = {}
        self._popup = None
        # WS frames are only held while the master Intercept is ON (Bug 3), so
        # it is on for every test here; gate tests switch it off explicitly.
        self.ctrl.set_intercept(True)
        self._pump(0.02)
        _root.update_idletasks()

    def tearDown(self):
        self.ctrl.set_ws_intercept(False)          # release anything held
        self.ctrl.set_intercept(False)
        self._pump(0.1)
        if self._popup is not None:
            self._popup.destroy()
        self.frame.destroy()
        settle()

    # helpers
    def _options_rows(self):
        return list(self.panel._codec_btn._sm_items())

    def _manage_rows(self):
        """The Manage rows of the Options ▾ ▸ Proxy section."""
        return [(t, c) for t, c in self._proxy_rows() if t.startswith('Manage')]

    def _proxy_rows(self):
        """Rows of the Options ▾ ▸ Proxy section (up to the next divider)."""
        rows = self._options_rows()
        i = [t for t, _c in rows].index(R.divider('Proxy'))
        out = []
        for t, c in rows[i + 1:]:
            if t.startswith('—'):
                break
            out.append((t, c))
        return out

    def _dlg(self):
        """The Manage Proxy popup, wired to the panel as app._open_manage_proxy
        does (opened once per test, destroyed in tearDown)."""
        if self._popup is None:
            self.applied_headers = []
            self._popup = R.ProxySettingsDialog(
                _root, {}, lambda patch: None, panel=self.panel,
                on_apply_headers=self.applied_headers.append)
            self._popup.update_idletasks()
        return self._popup

    def _toggle_ws(self):
        """Click the WS Intercept checkbox in the Manage Proxy popup."""
        cb = self._dlg()._ws_cb
        self.assertEqual(str(cb.cget('state')), 'normal')
        cb.invoke()

    def _pump(self, secs=0.0):
        end = time.time() + secs
        while True:
            while self.ui_q:
                self.ui_q.pop(0)()
            _root.update()
            if time.time() >= end:
                return
            time.sleep(0.01)

    def _hold(self, key, payload=b'hello', opcode=0x1, direction='→',
              conn_id='A'):
        """Run intercept_ws_frame on a worker (as the relay thread would)."""
        def run():
            self.results[key] = self.ctrl.intercept_ws_frame(
                direction, URL, _frame(opcode, payload), payload,
                conn_id=conn_id)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def _wait_result(self, key, timeout=3.0):
        end = time.time() + timeout
        while key not in self.results and time.time() < end:
            self._pump(0.02)
        return self.results.get(key)

    def _wait_shown(self, timeout=3.0):
        end = time.time() + timeout
        while self.panel._ws_current is None and time.time() < end:
            self._pump(0.02)
        self.assertIsNotNone(self.panel._ws_current, 'no frame shown')

    def _req(self):
        return self.panel.req_txt.get('1.0', 'end-1c')

    def _body(self):
        return self.panel.body_txt.get('1.0', 'end-1c')

    def _fwdall_shown(self):
        """▶ Forward all is always packed now; 'shown' = enabled."""
        return str(self.panel.fwdall_btn.cget('state')) == 'normal'

    # tests
    def test_no_toolbar_button(self):
        self.assertFalse(hasattr(self.panel, 'ws_intercept_btn'))

    def test_manage_menu_only_two_popups(self):
        rows = self._manage_rows()
        self.assertEqual([t for t, _c in rows], ['Manage proxy', 'Manage Tor'])
        self.assertTrue(all(c is not None for _t, c in rows))
        labels = [t for t, _c in self._options_rows()]
        # No Manage section: both rows sit in the Proxy section.
        self.assertNotIn(R.divider('Manage'), labels)
        self.assertEqual([t for t, _c in self._proxy_rows()],
                         ['History', 'Manage proxy', 'Manage Tor',
                          'Open Browser', 'Open Console'])
        ordered = [t for t, _c in R.standard_menu_order(self._options_rows())]
        self.assertNotIn(R.divider('Manage'), ordered)
        i = ordered.index(R.divider('Proxy'))
        self.assertEqual(ordered[i + 1:i + 6],
                         ['History', 'Manage proxy', 'Manage Tor',
                          'Open Browser', 'Open Console'])
        for gone in ('WS Intercept', 'Add Headers', 'CRLF', 'system proxy',
                     'Route through Tor'):
            self.assertFalse(any(gone in t for t in labels), gone)

    def test_manage_proxy_row_calls_app_hook(self):
        called = []
        self.panel.on_manage_proxy = lambda: called.append(1)
        dict(self._manage_rows())['Manage proxy']()
        self.assertEqual(called, [1])

    def test_popup_exposes_moved_controls(self):
        d = self._dlg()
        texts = []

        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, tk.Checkbutton):
                    texts.append(str(ch.cget('text')))
                walk(ch)
        walk(d)
        self.assertIn('Send body as CRLF', texts)
        self.assertTrue(any(t.startswith('Use system proxy') for t in texts))
        self.assertIn('WS Intercept', texts)
        self.assertTrue(hasattr(d, '_headers_txt'))

    def test_popup_crlf_and_system_proxy_live(self):
        st = {'crlf': False, 'sys': False}
        with unittest.mock.patch.object(R, 'crlf_body_enabled',
                                        lambda: st['crlf']), \
             unittest.mock.patch.object(
                 R, 'toggle_crlf_body',
                 lambda: st.__setitem__('crlf', not st['crlf'])), \
             unittest.mock.patch.object(R, 'use_system_proxy_enabled',
                                        lambda: st['sys']), \
             unittest.mock.patch.object(
                 R, 'set_use_system_proxy',
                 lambda on: st.__setitem__('sys', bool(on))):
            d = self._dlg()
            d._toggle_crlf()
            self.assertEqual((st['crlf'], d._crlf_var.get()), (True, True))
            d._toggle_crlf()
            self.assertEqual((st['crlf'], d._crlf_var.get()), (False, False))
            d._toggle_sys()
            self.assertEqual((st['sys'], d._sys_var.get()), (True, True))
            d._toggle_sys()
            self.assertEqual((st['sys'], d._sys_var.get()), (False, False))

    def test_popup_headers_apply(self):
        d = self._dlg()
        d._headers_txt.insert('1.0', 'X-Test: 1')
        with unittest.mock.patch.object(type(d).__mro__[1], '_apply',
                                        lambda self: None):
            d._apply()
        self.assertEqual(self.applied_headers, ['X-Test: 1'])

    def test_tor_popup_route_toggle(self):
        st = {'on': False}
        with unittest.mock.patch.object(R, 'tor_enabled', lambda: st['on']), \
             unittest.mock.patch.object(
                 R, 'set_tor_enabled',
                 lambda on: st.__setitem__('on', bool(on))):
            t = R.TorManagerDialog(_root)
            try:
                cbs = []

                def walk(w):
                    for ch in w.winfo_children():
                        if isinstance(ch, tk.Checkbutton):
                            cbs.append(ch)
                        walk(ch)
                walk(t)
                self.assertEqual([str(c.cget('text')) for c in cbs],
                                 ['Route through Tor'])
                cbs[0].invoke()
                self.assertIs(st['on'], True)
                self.assertIs(t._route_var.get(), True)
                cbs[0].invoke()
                self.assertIs(st['on'], False)
                self.assertIs(t._route_var.get(), False)
            finally:
                t.destroy()

    def test_popup_without_panel_is_safe(self):
        d = R.ProxySettingsDialog(_root, {}, lambda patch: None)
        try:
            self.assertEqual(str(d._ws_cb.cget('state')), 'disabled')
            d._toggle_ws()                            # no panel → no-op
            self.assertIs(d._ws_var.get(), False)
        finally:
            d.destroy()

    def test_toggle(self):
        self.assertIs(self.ctrl.ws_intercept_enabled, False)
        self.assertIs(self._dlg()._ws_var.get(), False)
        self._toggle_ws()                             # OFF → ON
        self.assertIs(self.ctrl.ws_intercept_enabled, True)
        self.assertEqual(self.changes, [True])
        self.assertIs(self._dlg()._ws_var.get(), True)
        self.assertIs(self.ctrl.intercept, True, 'HTTP intercept changed too')
        self._toggle_ws()                             # ON → OFF
        self.assertIs(self.ctrl.ws_intercept_enabled, False)
        self.assertEqual(self.changes, [True, False])
        self.assertIs(self._dlg()._ws_var.get(), False)

    WS_TIP = ('Hold every WebSocket text/binary frame in the Proxy panel for '
              'edit/forward/drop, like HTTP Intercept. Frames are only held '
              'while the master Intercept toggle is ON. Disabled while a scan '
              'runs (scanning and intercepting are mutually exclusive).')

    def test_ws_checkbox_tooltip(self):
        seen = {}
        real = R.attach_tooltip

        def rec(widget, text):
            seen[str(widget)] = text
            return real(widget, text)
        with unittest.mock.patch.object(R, 'attach_tooltip', rec):
            d = self._dlg()
        self.assertEqual(seen.get(str(d._ws_cb)), self.WS_TIP)

    def test_master_off_does_not_hold(self):
        self.ctrl.set_intercept(False)
        self._toggle_ws()                             # checkbox ON
        self.assertIs(self.ctrl.ws_intercept_enabled, True)
        self._hold('r', b'free')
        self.assertEqual(self._wait_result('r'), ('forward', b'free'))
        self._pump(0.05)
        self.assertIsNone(self.panel._ws_current)
        self.assertEqual(str(self.panel.fwd_btn.cget('state')), 'disabled')

    def test_ws_off_does_not_hold(self):
        self._hold('r', b'free')                      # master ON, WS OFF
        self.assertEqual(self._wait_result('r'), ('forward', b'free'))
        self.assertIsNone(self.panel._ws_current)

    def test_utf8_text_display_and_edit(self):
        self._toggle_ws()
        for direction in ('→', '←'):
            key = 'u' + direction
            self._hold(key, 'Grüße — chat ✓'.encode('utf-8'),
                       direction=direction)
            self._wait_shown()
            self.assertEqual(self._body(), 'Grüße — chat ✓')  # not mojibake
            self.panel.body_txt.delete('1.0', 'end')
            self.panel.body_txt.insert('1.0', '<img src=x onerror=alert(1)> ü')
            self.panel.fwd_btn.invoke()
            self.assertEqual(self._wait_result(key),
                             ('forward',
                              '<img src=x onerror=alert(1)> ü'.encode('utf-8')))
            self._pump(0.05)

    def test_held_frame_rendering_and_buttons(self):
        self.assertEqual(str(self.panel.fwd_btn.cget('state')), 'disabled')
        self.assertFalse(self._fwdall_shown())
        self._toggle_ws()
        self._hold('r', b'hello')
        self._wait_shown()
        req = self._req()
        self.assertIn('client → server', req)
        self.assertIn('opcode=text', req)
        self.assertIn(URL, req)
        self.assertEqual(self._body(), 'hello')
        self.assertEqual(str(self.panel.fwd_btn.cget('state')), 'normal')
        self.assertEqual(str(self.panel.drop_btn.cget('state')), 'normal')
        self.assertTrue(self._fwdall_shown())
        self.assertEqual(str(self.panel.fwdall_btn.cget('state')), 'normal')
        self.assertNotIn('WS held', req)              # only one held
        # Response side blank while a frame is held.
        self.assertEqual(self.panel.resp_txt.get('1.0', 'end-1c').strip(), '')
        self.assertEqual(
            self.panel.resp_body_txt.get('1.0', 'end-1c').strip(), '')

    def test_forward_sends_edited_payload_and_clears(self):
        self._toggle_ws()
        self._hold('r', b'hello')
        self._wait_shown()
        self.panel.body_txt.delete('1.0', 'end')
        self.panel.body_txt.insert('1.0', 'EDITED')
        self.panel.fwd_btn.invoke()
        self.assertEqual(self._wait_result('r'), ('forward', b'EDITED'))
        self._pump(0.1)
        self.assertIsNone(self.panel._ws_current)
        self.assertFalse(self._fwdall_shown())
        self.assertEqual(str(self.panel.fwd_btn.cget('state')), 'disabled')
        self.assertEqual(self._body(), '')

    def test_drop(self):
        self._toggle_ws()
        self._hold('r', b'bye')
        self._wait_shown()
        self.panel.drop_btn.invoke()
        self.assertEqual(self._wait_result('r')[0], 'drop')

    def test_binary_frame_hex_round_trip(self):
        self._toggle_ws()
        self._hold('r', b'\x00\x01\xfe', opcode=0x2)
        self._wait_shown()
        self.assertIn('opcode=binary', self._req())
        self.assertEqual(self._body().replace(' ', '').lower(), '0001fe')
        self.panel.body_txt.delete('1.0', 'end')
        self.panel.body_txt.insert('1.0', 'ff 00')
        self.panel.fwd_btn.invoke()
        self.assertEqual(self._wait_result('r'), ('forward', b'\xff\x00'))

    def test_forward_all_is_per_connection(self):
        self._toggle_ws()
        self._hold('a1', b'a1', conn_id='A')
        self._wait_shown()
        self.panel.fwdall_btn.invoke()
        self.assertEqual(self._wait_result('a1')[0], 'forward')
        self._pump(0.1)
        self._hold('a2', b'a2', conn_id='A')          # A: no longer held
        self.assertEqual(self._wait_result('a2'), ('forward', b'a2'))
        self._hold('b1', b'b1', conn_id='B')          # B: still held
        self._wait_shown()
        self.assertNotIn('b1', self.results)
        self.assertEqual(self._body(), 'b1')
        self.panel.fwd_btn.invoke()
        self.assertEqual(self._wait_result('b1'), ('forward', b'b1'))

    def test_fallback_dialog_buttons_route(self):
        """The standalone WSInterceptDialog uses the same ▶| / ▶ / ✕ scheme,
        each wired to the matching resolve_ws action."""
        ctrl = unittest.mock.Mock()
        dlg = R.WSInterceptDialog(_root, ctrl)
        try:
            btns = [w for w in dlg._bar.winfo_children()
                    if w.winfo_class() == 'Button' or isinstance(w, tk.Button)]
            self.assertEqual([str(b.cget('text')) for b in btns],
                             ['▶▮', '▶', '✕'])
            dlg.update()
            sizes = [(b.winfo_reqwidth(), b.winfo_reqheight()) for b in btns]
            self.assertEqual(len(set(sizes)), 1, sizes)
            self.assertGreater(sizes[0][0], 1)
            self.assertFalse(any('Forward all (this stream)' in
                                 str(b.cget('text')) for b in btns))
            dlg._fallback = True
            dlg._cur_is_binary = False
            dlg.editor = R.EditText95(dlg)
            dlg.editor.insert('1.0', 'P')
            btns[0].invoke()
            ctrl.resolve_ws.assert_called_with('forward', b'P')
            btns[1].invoke()
            ctrl.resolve_ws.assert_called_with('forward_all', b'P')
            btns[2].invoke()
            ctrl.resolve_ws.assert_called_with('drop')
        finally:
            dlg.destroy()
            settle()

    def test_toolbar_tooltips(self):
        import inspect
        mod = inspect.getmodule(R.ProxyPanel)
        seen = {}
        real = mod.attach_tooltip

        def rec(widget, text):
            seen[str(widget)] = text
            return real(widget, text)
        fr = tk.Frame(_root)
        try:
            with unittest.mock.patch.object(mod, 'attach_tooltip', rec):
                p = R.ProxyPanel(fr, controller=self.ctrl)
            tip = lambda w: (lambda t: t() if callable(t) else t)(
                seen.get(str(w)))
            self.assertTrue(tip(p.fwd_btn).startswith('Forward:'))
            self.assertTrue(tip(p.fwdall_btn).startswith('Forward all:'))
            self.assertIn('turn Intercept off', tip(p.fwdall_btn))
        finally:
            fr.destroy()

    def test_count_signal_sequence(self):
        """controller.on_ws_count_change reports the depth on queue-behind and
        on each release, and 0 on intercept OFF — without re-firing
        on_ws_trap for frames queued behind the shown one."""
        counts, traps = [], []
        self.ctrl.on_ws_count_change = counts.append
        self.ctrl.on_ws_trap = traps.append
        self.ctrl.set_ws_intercept(True)
        for k in ('f1', 'f2', 'f3'):
            self._hold(k, k.encode())
            self.assertTrue(self._wait_until(
                lambda: self.ctrl.ws_held_count() == int(k[1])))
        self._pump(0.1)                               # deliver queued ui_calls
        self.assertEqual([t for t in traps if t is not None][:1][0].payload,
                         b'f1')
        self.assertEqual(len([t for t in traps if t is not None]), 1,
                         'on_ws_trap re-fired for queued frames')
        self.assertTrue(self._wait_until(lambda: counts and counts[-1] == 3),
                        counts)
        self.ctrl.resolve_ws('forward')
        self._wait_result('f1')
        self.assertTrue(self._wait_until(lambda: counts[-1] == 2), counts)
        self.ctrl.set_ws_intercept(False)
        self.assertTrue(self._wait_until(lambda: counts[-1] == 0), counts)
        self._wait_result('f2')
        self._wait_result('f3')

    def test_live_count_while_one_is_displayed(self):
        """'WS held: N' follows the queue live while one frame is shown —
        up on queue-behind, down on release, cleared on OFF — and a refresh
        never disturbs an in-progress Request Body edit."""
        self._toggle_ws()
        self._hold('f1', b'f1')
        self._wait_shown()
        self.assertNotIn('WS held', self._req())
        self.panel.body_txt.delete('1.0', 'end')
        self.panel.body_txt.insert('1.0', 'half-edited')
        self._hold('f2', b'f2')
        self.assertTrue(self._wait_until(lambda: 'WS held: 2' in self._req()),
                        self._req())
        self._hold('f3', b'f3')                       # queue → depth up
        self.assertTrue(self._wait_until(lambda: 'WS held: 3' in self._req()),
                        self._req())
        self.assertEqual(self._body(), 'half-edited')  # edit survived
        self.assertIn('client → server', self._req())
        self.assertIn(URL, self._req())
        self.panel.fwd_btn.invoke()                   # release → depth down
        self.assertEqual(self._wait_result('f1'), ('forward', b'half-edited'))
        self.assertTrue(self._wait_until(lambda: 'WS held: 2' in self._req()),
                        self._req())
        self.assertEqual(self._body(), 'f2')
        self.panel.body_txt.insert('end', '-x')       # mid-edit on f2
        self._hold('f4', b'f4')                       # queue again → 3
        self.assertTrue(self._wait_until(lambda: 'WS held: 3' in self._req()),
                        self._req())
        self.assertEqual(self._body(), 'f2-x')
        self._toggle_ws()          # OFF → 0, panel cleared
        for k in ('f2', 'f3', 'f4'):
            self.assertEqual(self._wait_result(k)[0], 'forward')
        self._pump(0.1)
        self.assertEqual(self.ctrl.ws_held_count(), 0)
        self.assertNotIn('WS held', self._req())
        self.assertIsNone(self.panel._ws_current)

    def test_forward_all_cleared_by_intercept_off(self):
        self._toggle_ws()
        self._hold('a1', b'a1', conn_id='A')
        self._wait_shown()
        self.panel.fwdall_btn.invoke()
        self._wait_result('a1')
        self._toggle_ws()          # OFF clears the suppress
        self._toggle_ws()          # ON again
        self._pump(0.1)
        self._hold('a2', b'a2', conn_id='A')          # A is held again
        self._wait_shown()
        self.assertNotIn('a2', self.results)
        self.panel.fwd_btn.invoke()
        self.assertEqual(self._wait_result('a2'), ('forward', b'a2'))

    def test_toolbar_order_and_icons(self):
        p = self.panel
        self.assertFalse(hasattr(p, 'ws_fwdall_btn'))
        self.assertFalse(hasattr(p, '_show_ws_fwdall'))
        self.assertEqual(str(p.fwd_btn.cget('text')), '▶▮')
        self.assertEqual(str(p.fwdall_btn.cget('text')), '▶')
        self.assertEqual(str(p.drop_btn.cget('text')), '✕')
        # The three action buttons render at identical size.
        _root.update()
        # (requested size: the test root is withdrawn, so mapped size is 1×1)
        sizes = [(b.winfo_reqwidth(), b.winfo_reqheight())
                 for b in (p.fwd_btn, p.fwdall_btn, p.drop_btn)]
        self.assertEqual(len(set(sizes)), 1, sizes)
        self.assertGreater(sizes[0][0], 1)
        bar = p.fwd_btn.master
        order = bar.pack_slaves()
        i = order.index(p.intercept_btn)
        self.assertEqual(order[i:i + 4],
                         [p.intercept_btn, p.fwd_btn, p.fwdall_btn, p.drop_btn])

    def test_held_count(self):
        self._toggle_ws()
        for k in ('f1', 'f2', 'f3'):
            self._hold(k, k.encode())
            time.sleep(0.05)
        self._wait_shown()
        self.assertTrue(self._wait_until(lambda: self.ctrl.ws_held_count() == 3))
        self.panel.fwd_btn.invoke()                   # f1 → next shown
        self._wait_result('f1')
        self._pump(0.1)
        self.assertEqual(self.ctrl.ws_held_count(), 2)
        self.assertIn('WS held: 2', self._req())
        self.panel.fwd_btn.invoke()
        self._wait_result('f2')
        self._pump(0.1)
        self.assertEqual(self.ctrl.ws_held_count(), 1)
        self.assertNotIn('WS held', self._req())

    def _wait_until(self, cond, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            self._pump(0.02)
        return cond()

    def _check_lock(self, ticked):
        d = self._dlg()
        self.panel.set_intercept_locked(True)
        d.refresh_ws_lock()                           # as app._lock_scan_intercept
        self.assertEqual(str(self.panel.intercept_btn.cget('state')), 'disabled')
        self.assertEqual(str(d._ws_cb.cget('state')), 'disabled')
        self.assertIn('scan running', str(d._ws_note.cget('text')))
        # Locked: the note is packed, directly after the WS checkbox.
        self.assertEqual(d._ws_note.winfo_manager(), 'pack')
        order = d._ws_cb.master.pack_slaves()
        self.assertIs(order[order.index(d._ws_cb) + 1], d._ws_note)
        self.assertIs(d._ws_var.get(), ticked)        # tick kept
        n = len(self.changes)
        d._ws_cb.invoke()                             # disabled click: nothing
        d._toggle_ws()                                # direct call no-ops
        self.panel._toggle_ws_intercept()             # panel path no-ops too
        self.assertIs(self.ctrl.ws_intercept_enabled, ticked)
        self.assertEqual(len(self.changes), n)
        self.assertIs(d._ws_var.get(), ticked)
        self.panel.set_intercept_locked(False)
        d.refresh_ws_lock()
        self.assertEqual(str(self.panel.intercept_btn.cget('state')), 'normal')
        self.assertEqual(str(d._ws_cb.cget('state')), 'normal')
        self.assertEqual(str(d._ws_note.cget('text')), '')
        # Idle: unpacked, so it reserves no gap.
        self.assertEqual(d._ws_note.winfo_manager(), '')

    def test_scan_lock_off(self):
        self._check_lock(False)
        self._toggle_ws()                             # unlocked → works again
        self.assertIs(self.ctrl.ws_intercept_enabled, True)
        self.assertEqual(self.changes, [True])

    def test_scan_lock_while_on(self):
        self._toggle_ws()
        self._check_lock(True)
        self.assertIs(self.ctrl.ws_intercept_enabled, True)
        self._toggle_ws()
        self.assertIs(self.ctrl.ws_intercept_enabled, False)

    def test_app_lock_refreshes_open_popup(self):
        d = self._dlg()
        stub = types.SimpleNamespace(
            _scan_active=lambda: True, proxy=self.ctrl, proxy_panel=self.panel,
            scan_btn=tk.Button(self.frame),
            _manage_popups={'proxy': d})
        R.app._lock_scan_intercept(stub)
        self.assertEqual(str(d._ws_cb.cget('state')), 'disabled')
        stub._scan_active = lambda: False
        R.app._lock_scan_intercept(stub)
        self.assertEqual(str(d._ws_cb.cget('state')), 'normal')

    def test_toggle_off_clears_panel(self):
        self._toggle_ws()
        self._hold('r', b'x')
        self._wait_shown()
        self._toggle_ws()          # OFF releases unchanged
        self.assertEqual(self._wait_result('r'), ('forward', b'x'))
        self._pump(0.1)
        self.assertIsNone(self.panel._ws_current)
        self.assertFalse(self._fwdall_shown())


if __name__ == '__main__':
    unittest.main()
