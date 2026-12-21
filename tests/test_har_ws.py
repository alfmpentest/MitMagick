"""HAR export/import of WebSocket traffic — "show exactly as captured" model:

  • a WS connection is ONE real upgrade row (GET → 101, Upgrade headers, url
    ws:// / wss://) carrying the handshake; frame rows (WS→/WS←) carry the
    payload only (no ws_handshake key).
  • build_har: the upgrade row IS the WebSocket entry (url wss://) with its frames
    as `_webSocketMessages` {type send|receive, time, opcode(int), data} — no
    duplicate / no WS-method entry; legacy frames with no upgrade row → one
    synthesized GET→101 entry (ws_handshakes[url] or minimal headers);
    HTTP-only HAR has no _webSocketMessages.
  • parse_har: the upgrade row comes back BEFORE its frame rows; 2nd round-trip
    stable; import_har registers the upgrade row's handshake into the controller.
  • live capture records the upgrade row through on_node before any frame.
Known limits (not asserted against): time is 0.0, binary data is the
'[binary N bytes] …' history summary."""
import json
import os
import tempfile
import types
import unittest

from _bootstrap import mitmagick as R
from test_ws_proxy import WSClient, WSServer, _wait

WS1 = 'wss://chat.test/socket'
WS2 = 'ws://plain.test/ws'
HS = {'Host': 'chat.test', 'Origin': 'https://chat.test', 'Cookie': 'sid=abc',
      'X-Forwarded-For': '1.1.1.1', 'Upgrade': 'websocket',
      'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13'}


def _http(url, method='GET', body=''):
    return {'method': method, 'url': url, 'status': 200, 'reason': 'OK',
            'req_headers': {'Host': 'chat.test'},
            'resp_headers': {'Content-Type': 'text/plain'},
            'req_head': f'{method} / HTTP/1.1', 'resp_head': 'HTTP/1.1 200 OK',
            'req_body': body, 'resp_body': 'hello'}


def _upgrade(url, headers):
    return {'method': 'GET', 'url': url, 'status': 101,
            'reason': 'Switching Protocols', 'req_headers': dict(headers),
            'resp_headers': {'Upgrade': 'websocket', 'Connection': 'Upgrade'},
            'req_head': 'GET /socket HTTP/1.1',
            'resp_head': 'HTTP/1.1 101 Switching Protocols',
            'req_body': '', 'resp_body': ''}


def _ws(direction, url, text, op='text'):
    send = direction == '→'
    return {'method': 'WS' + direction, 'url': url, 'status': None,
            'reason': op, 'req_headers': {}, 'resp_headers': {},
            'req_body': text if send else '', 'resp_body': '' if send else text}


RECS = [_http('https://chat.test/'),
        _upgrade(WS1, HS),
        _ws('→', WS1, '{"m":"hi ✓"}'),
        _ws('←', WS1, 'echo ✓'),
        _ws('←', WS2, '[binary 3 bytes] 00 ff 10', 'binary'),   # legacy: no upgrade
        _http('https://chat.test/api', 'POST', 'a=1'),
        _ws('→', WS1, 'bye')]


def _sig(rows):
    out = []
    for r in rows:
        if r['method'].startswith('WS'):
            out.append((r['method'], r['url'], r['reason'],
                        r['req_body'] or r['resp_body']))
        else:
            out.append((r['method'], r['url'], r['status'], r['req_body'],
                        r['resp_body']))
    return out


def _hdr(entry):
    return {h['name']: h['value'] for h in entry['request']['headers']}


class BuildHarWS(unittest.TestCase):
    def _entries(self, recs=RECS, **kw):
        har = R.build_har(recs, **kw)
        json.dumps(har)                                   # serialisable
        return har['log']['entries']

    def test_upgrade_row_is_the_ws_entry(self):
        ents = self._entries()
        self.assertFalse(any(e['request']['method'].startswith('WS')
                             for e in ents))
        ws = [e for e in ents if '_webSocketMessages' in e]
        self.assertEqual([e['request']['url'] for e in ws], [WS1, WS2])  # no dup
        up = ws[0]
        self.assertEqual((up['request']['method'], up['response']['status']),
                         ('GET', 101))
        self.assertEqual(_hdr(up), HS)                    # the real handshake
        self.assertEqual(
            [(m['type'], m['opcode'], m['data'])
             for m in up['_webSocketMessages']],
            [('send', 0x1, '{"m":"hi ✓"}'), ('receive', 0x1, 'echo ✓'),
             ('send', 0x1, 'bye')])
        http = [e['request']['url'] for e in ents if '_webSocketMessages' not in e]
        self.assertEqual(http, ['https://chat.test/', 'https://chat.test/api'])

    def test_legacy_frames_synthesized(self):
        ws = {e['request']['url']: e for e in self._entries()
              if '_webSocketMessages' in e}
        e2 = ws[WS2]
        self.assertEqual((e2['request']['method'], e2['response']['status']),
                         ('GET', 101))
        self.assertEqual(_hdr(e2), {'Host': 'plain.test', 'Upgrade': 'websocket',
                                    'Connection': 'Upgrade',
                                    'Origin': 'http://plain.test'})
        self.assertEqual([(m['type'], m['opcode'])
                          for m in e2['_webSocketMessages']], [('receive', 0x2)])
        cap = {'Host': 'plain.test', 'Cookie': 'k=v'}
        ws = {e['request']['url']: e for e in self._entries(
            ws_handshakes={WS2: cap}) if '_webSocketMessages' in e}
        self.assertEqual(_hdr(ws[WS2]), cap)

    def test_https_upgrade_url_shown_as_wss(self):
        recs = [_upgrade('https://chat.test/socket', HS),
                _ws('→', WS1, 'x')]
        ws = [e for e in self._entries(recs) if '_webSocketMessages' in e]
        self.assertEqual([e['request']['url'] for e in ws], [WS1])
        self.assertEqual(len(ws[0]['_webSocketMessages']), 1)

    def test_http_only_has_no_ws_messages(self):
        ents = self._entries([_http('https://a.test/'), _http('https://b.test/')])
        self.assertEqual(len(ents), 2)
        self.assertFalse(any('_webSocketMessages' in e for e in ents))

    def test_round_trip(self):
        rows = R.parse_har(R.build_har(RECS))
        ups = [r for r in rows if r.get('status') == 101]
        self.assertEqual([r['url'] for r in ups], [WS1, WS2])  # one per conn
        up = ups[0]
        self.assertEqual(up['method'], 'GET')
        self.assertEqual({k: v for k, v in up['req_headers'].items()}, HS)
        for r in rows:
            self.assertNotIn('ws_handshake', r)
        # Each connection's frames follow right after its upgrade row.
        i = rows.index(up)
        self.assertEqual(_sig(rows[i + 1:i + 4]),
                         [s for s in _sig(RECS) if s[0].startswith('WS')
                          and s[1] == WS1])
        j = rows.index(ups[1])
        self.assertEqual(_sig(rows[j + 1:j + 2]),
                         [('WS←', WS2, 'binary', '[binary 3 bytes] 00 ff 10')])
        self.assertEqual(len(rows), len(RECS) + 1)        # + synthesized WS2 101
        again = R.parse_har(json.loads(json.dumps(R.build_har(rows))))
        self.assertEqual(_sig(again), _sig(rows))          # stable, no growth


class ImportRegistersHandshake(unittest.TestCase):
    def test_import_har_registers_upgrade_handshake(self):
        har = R.build_har(RECS)
        fd, path = tempfile.mkstemp(suffix='.har')
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(har, fh)
        self.addCleanup(os.remove, path)
        ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())
        panel = types.SimpleNamespace(history=[], _history_win=None)
        app = types.SimpleNamespace(
            graph_panel=types.SimpleNamespace(nodes=[]), proxy=ctrl,
            proxy_panel=panel, session=None, root=None, status=[],
            _har_graph_add=lambda node: None)
        app._status = app.status.append
        from _progress_app import wire, pump_until, capture_popups, done
        wire(app)
        with capture_popups() as pops:
            R.app.import_har(app, path)
            self.assertTrue(pump_until(app, lambda: done(pops)))
        self.assertEqual(pops[0].state, 'ok')
        self.assertEqual(ctrl.ws_handshake(WS1), HS)
        self.assertEqual(ctrl.ws_handshake('https://chat.test/'), {})
        self.assertEqual(len(panel.history), len(RECS) + 1)


class LiveCaptureUpgradeRow(unittest.TestCase):
    def test_upgrade_recorded_before_frames(self):
        events, lock = [], __import__('threading').Lock()

        def on_node(flow):
            with lock:
                events.append(('node', flow))

        def on_ws(meta):
            with lock:
                events.append(('ws', meta))
        proxy = R.InterceptProxy(port=0, on_node=on_node, on_ws=on_ws,
                                 ui_call=lambda fn: fn())
        self.assertTrue(proxy.start_any())
        srv = WSServer()
        try:
            cli = WSClient(proxy.port, srv.port,
                           extra='X-Forwarded-For: 7.7.7.7\r\n')
            self.assertIn(b' 101 ', cli.status_line)
            cli.send('hi')
            self.assertIsNotNone(cli.recv())
            self.assertTrue(_wait(lambda: sum(k == 'ws' for k, _ in events) >= 2))
            cli.close()
        finally:
            srv.close()
            proxy.stop()
        nodes = [f for k, f in events if k == 'node']
        self.assertEqual(len(nodes), 1)
        up = nodes[0]
        self.assertEqual((up.method, up.status), ('GET', 101))
        self.assertTrue(up.url.startswith('ws://'), up.url)
        low = {k.lower(): v for k, v in up.req_headers.items()}
        self.assertEqual(low.get('x-forwarded-for'), '7.7.7.7')
        self.assertEqual(low.get('upgrade', '').lower(), 'websocket')
        self.assertEqual(events[0][0], 'node')            # before any frame
        frames = [m for k, m in events if k == 'ws']
        self.assertTrue(all(m['url'] == up.url for m in frames))
        self.assertTrue(all('ws_handshake' not in m for m in frames))


class FrameRecordShape(unittest.TestCase):
    """A frame is one directional message: an info line + payload on its own
    side only (→ request side, ← response side), no url descriptor."""

    def _app(self):
        panel = types.SimpleNamespace(history=[], _history_win=None)
        return types.SimpleNamespace(proxy_panel=panel, session=None), panel

    def test_live_frames_one_sided(self):
        app, panel = self._app()
        proxy = R.InterceptProxy(
            port=0, on_ws=lambda meta: R.app._proxy_ws(app, meta),
            ui_call=lambda fn: fn())
        self.assertTrue(proxy.start_any())
        srv = WSServer()
        try:
            cli = WSClient(proxy.port, srv.port)
            cli.send('ping')
            self.assertIsNotNone(cli.recv())
            self.assertTrue(_wait(lambda: len(panel.history) >= 2))
            cli.close()
        finally:
            srv.close()
            proxy.stop()
        out = next(r for r in panel.history if r['method'] == 'WS→')
        inn = next(r for r in panel.history if r['method'] == 'WS←')
        self.assertEqual(out['req_head'], 'opcode=text  fin=1  len=4  masked=yes')
        self.assertEqual((out['req_body'], out['resp_head'], out['resp_body']),
                         ('ping', '', ''))
        self.assertEqual(inn['resp_head'],
                         'opcode=text  fin=1  len=9  masked=no')
        self.assertEqual((inn['resp_body'], inn['req_head'], inn['req_body']),
                         ('echo:ping', '', ''))
        for r in (out, inn):
            blob = r['req_head'] + r['resp_head']
            self.assertNotIn('ws://', blob)
            self.assertNotIn('WS ', blob)
        self.assertEqual((out['ws_fin'], out['ws_masked']), (True, True))
        self.assertEqual((inn['ws_fin'], inn['ws_masked']), (True, False))

    def test_har_round_trip_fin_masked(self):
        out = _ws('→', WS1, 'hello')
        out.update(ws_fin=True, ws_masked=True)
        frag = _ws('←', WS1, '[binary 3 bytes] 00 ff 10', 'binary')
        frag.update(ws_fin=False, ws_masked=False)
        recs = [_upgrade(WS1, HS), out, frag]
        har = R.build_har(recs)
        msgs = next(e for e in har['log']['entries']
                    if '_webSocketMessages' in e)['_webSocketMessages']
        self.assertEqual([(m['type'], m['opcode'], m['fin'], m['masked'])
                          for m in msgs],
                         [('send', 0x1, True, True), ('receive', 0x2, False,
                                                      False)])
        rows = R.parse_har(json.loads(json.dumps(har)))
        o = next(r for r in rows if r['method'] == 'WS→')
        f = next(r for r in rows if r['method'] == 'WS←')
        self.assertEqual(o['req_head'], 'opcode=text  fin=1  len=5  masked=yes')
        self.assertEqual((o['req_body'], o['resp_head'], o['resp_body']),
                         ('hello', '', ''))
        self.assertTrue(f['resp_head'].startswith('opcode=binary  fin=0  len='))
        self.assertTrue(f['resp_head'].endswith('masked=no'))
        self.assertEqual((f['req_head'], f['req_body']), ('', ''))
        self.assertEqual(f['resp_body'], '[binary 3 bytes] 00 ff 10')
        up = [r for r in rows if r.get('status') == 101]
        self.assertEqual(len(up), 1)                      # connection row intact
        self.assertEqual(up[0]['req_headers'], HS)
        again = R.parse_har(json.loads(json.dumps(R.build_har(rows))))
        strip = lambda rs: [(r['method'], r['req_head'], r['req_body'],
                             r['resp_head'], r['resp_body']) for r in rs]
        self.assertEqual(strip(again), strip(rows))       # stable

    def test_parse_derives_when_absent(self):
        recs = [_ws('→', WS2, 'a'), _ws('←', WS2, 'bb')]   # no ws_fin/ws_masked
        rows = R.parse_har(R.build_har(recs))
        o = next(r for r in rows if r['method'] == 'WS→')
        i = next(r for r in rows if r['method'] == 'WS←')
        self.assertEqual(o['req_head'], 'opcode=text  fin=1  len=1  masked=yes')
        self.assertEqual(i['resp_head'], 'opcode=text  fin=1  len=2  masked=no')


if __name__ == '__main__':
    unittest.main()
