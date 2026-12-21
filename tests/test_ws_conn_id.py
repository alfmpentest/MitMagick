"""WebSocket connection identity: every frame row carries `ws_conn`, the id of
its own GET → 101 upgrade row, so two connections to the SAME url stay apart.

  • build_har: each upgrade row gets only its own connection's frames (two
    connections to one url used to get BOTH lists → duplicated frames).
  • legacy frames (no ws_conn) go to the latest upgrade row with their url that
    precedes them; with none, they are synthesized as before.
  • parse_har stamps ws_conn on imported frames → round trip keeps them apart.
  • controller handshake store: ws_handshake(url, conn_id) returns THAT
    connection's handshake, not the newest one for the url.
  • export_har passes per-connection handshakes for frames whose upgrade row
    isn't in the exported records.
"""
import json
import os
import tempfile
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R

URL = 'wss://chat.test/socket'
HS_A = {'Host': 'chat.test', 'Cookie': 'sid=AAA', 'Upgrade': 'websocket',
        'Connection': 'Upgrade'}
HS_B = {'Host': 'chat.test', 'Cookie': 'sid=BBB', 'Upgrade': 'websocket',
        'Connection': 'Upgrade'}


def _upgrade(rid, headers, url=URL):
    return {'id': rid, 'method': 'GET', 'url': url, 'status': 101,
            'reason': 'Switching Protocols', 'req_headers': dict(headers),
            'resp_headers': {'Upgrade': 'websocket', 'Connection': 'Upgrade'},
            'req_head': 'GET /socket HTTP/1.1',
            'resp_head': 'HTTP/1.1 101 Switching Protocols',
            'req_body': '', 'resp_body': ''}


def _ws(rid, direction, text, conn=None, url=URL):
    send = direction == '→'
    rec = {'id': rid, 'method': 'WS' + direction, 'url': url, 'status': None,
           'reason': 'text', 'req_headers': {}, 'resp_headers': {},
           'req_body': text if send else '', 'resp_body': '' if send else text}
    if conn is not None:
        rec['ws_conn'] = conn
    return rec


def _ws_entries(recs, **kw):
    har = R.build_har(recs, **kw)
    json.dumps(har)
    return [e for e in har['log']['entries'] if '_webSocketMessages' in e]


def _datas(entry):
    return [m['data'] for m in entry['_webSocketMessages']]


def _cookie(entry):
    return {h['name']: h['value'] for h in entry['request']['headers']}.get(
        'Cookie')


# Two interleaved connections to the same url (two browser tabs).
TWO = [_upgrade(1, HS_A),
       _ws(2, '→', 'a1', conn=1),
       _upgrade(3, HS_B),
       _ws(4, '→', 'b1', conn=3),
       _ws(5, '←', 'a2', conn=1),
       _ws(6, '←', 'b2', conn=3)]


class BuildHarPerConnection(unittest.TestCase):
    def test_same_url_connections_not_duplicated(self):
        ws = _ws_entries(TWO)
        self.assertEqual(len(ws), 2)
        self.assertEqual((_cookie(ws[0]), _datas(ws[0])), ('sid=AAA', ['a1', 'a2']))
        self.assertEqual((_cookie(ws[1]), _datas(ws[1])), ('sid=BBB', ['b1', 'b2']))

    def test_legacy_frames_go_to_preceding_upgrade(self):
        recs = [_upgrade(1, HS_A), _ws(2, '→', 'a1'),
                _upgrade(3, HS_B), _ws(4, '→', 'b1'), _ws(5, '←', 'b2')]
        ws = _ws_entries(recs)
        self.assertEqual([_datas(e) for e in ws], [['a1'], ['b1', 'b2']])

    def test_orphan_conn_frames_synthesized_with_their_handshake(self):
        # Upgrade row not in the exported set (e.g. deleted): one synthesized
        # entry per connection, using that connection's handshake.
        recs = [_ws(2, '→', 'a1', conn=1), _ws(4, '→', 'b1', conn=3)]
        ws = _ws_entries(recs, ws_handshakes={1: HS_A, 3: HS_B})
        self.assertEqual([(_cookie(e), _datas(e)) for e in ws],
                         [('sid=AAA', ['a1']), ('sid=BBB', ['b1'])])


class ParseHarStampsConn(unittest.TestCase):
    def test_round_trip_keeps_connections_apart(self):
        rows = R.parse_har(R.build_har(TWO))
        ups = [r for r in rows if r.get('status') == 101]
        self.assertEqual(len(ups), 2)
        for up in ups:
            mine = [r for r in rows if r.get('ws_conn') == up['id']]
            self.assertEqual(len(mine), 2)
        again = _ws_entries(rows)
        self.assertEqual([_datas(e) for e in again], [['a1', 'a2'], ['b1', 'b2']])


class HandshakeStorePerConnection(unittest.TestCase):
    def setUp(self):
        self.ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())

    def test_conn_id_returns_its_own_handshake(self):
        self.ctrl.record_ws_handshake(URL, HS_A, conn_id=1)
        self.ctrl.record_ws_handshake(URL, HS_B, conn_id=3)
        self.assertEqual(self.ctrl.ws_handshake(URL, conn_id=1), HS_A)
        self.assertEqual(self.ctrl.ws_handshake(URL, conn_id=3), HS_B)
        self.assertEqual(self.ctrl.ws_handshake(URL), HS_B)        # newest by url
        self.assertEqual(self.ctrl.ws_handshake(URL, conn_id=99), HS_B)  # fallback


class ExportHarPerConnection(unittest.TestCase):
    def test_export_asks_per_connection(self):
        hist = [_ws(2, '→', 'a1', conn=1), _ws(4, '→', 'b1', conn=3)]
        proxy = unittest.mock.Mock()
        proxy.ws_handshake.side_effect = (
            lambda u, conn_id=None: {1: HS_A, 3: HS_B}.get(conn_id, {}))
        app = types.SimpleNamespace(
            proxy_panel=types.SimpleNamespace(history=hist), proxy=proxy,
            root=None, status=[])
        app._status = app.status.append
        fd, path = tempfile.mkstemp(suffix='.har')
        os.close(fd)
        self.addCleanup(os.remove, path)
        from _progress_app import wire, pump_until, capture_popups, done
        wire(app)
        with capture_popups() as pops:
            R.app.export_har(app, path)
            self.assertTrue(pump_until(app, lambda: done(pops)))
        self.assertEqual(pops[0].state, 'ok')
        with open(path, encoding='utf-8') as fh:
            ents = json.load(fh)['log']['entries']
        self.assertEqual([_cookie(e) for e in ents], ['sid=AAA', 'sid=BBB'])



def _hist_row(rec):
    base = {'source': 'proxy', 'req_size': 0, 'resp_size': 0,
            'req_head': '', 'resp_head': '', 'tags': [], 'note': '', 'flag': ''}
    base.update(rec)
    return base


class HistoryShowConnection(unittest.TestCase):
    """Options ▸ WebSocket ▸ Show this connection narrows the History list to
    the selected row's connection; Show all (and the filter bar's Clear)
    brings everything back."""

    def setUp(self):
        from _tk import root as _tk_root
        self.root = _tk_root()
        if self.root is None:
            self.skipTest('no display for Tk')
        http = _hist_row({'id': 9, 'method': 'GET', 'url': 'https://chat.test/',
                          'status': 200, 'reason': 'OK', 'req_headers': {},
                          'resp_headers': {}, 'req_body': '', 'resp_body': ''})
        self.panel = types.SimpleNamespace(
            history=[http] + [_hist_row(r) for r in TWO], _history_win=None,
            controller=R.InterceptProxy(port=0, ui_call=lambda fn: fn()),
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        self.win = R.ProxyHistoryDialog(self.root, self.panel)
        self.win.update()

    def tearDown(self):
        from _tk import settle
        self.win.destroy()
        settle()

    def _select(self, rid):
        self.win.tree.selection_set([str(rid)])
        self.win.tree.focus(str(rid))
        self.win.update()

    def _labels(self):
        return [r[0] for r in self.win._history_options() if r[1] is not None]

    def _listed(self):
        return [int(i) for i in self.win.tree.get_children()]

    def test_show_this_connection_then_all(self):
        self._select(4)                                   # a frame of conn 3
        self.assertIn('Show this connection', self._labels())
        self.assertNotIn('Show all', self._labels())
        self.win._show_ws_connection()
        self.assertEqual(self._listed(), [3, 4, 6])       # upgrade + its frames
        self.assertIn('#3', self.win.title())
        self.assertIn('Show all', self._labels())
        self.win._clear_ws_connection()
        self.assertEqual(self._listed(), [9, 1, 2, 3, 4, 5, 6])
        self.assertEqual(self.win.title(), 'Proxy History')

    def test_upgrade_row_selects_its_own_connection(self):
        self._select(1)
        self.win._show_ws_connection()
        self.assertEqual(self._listed(), [1, 2, 5])

    def test_not_offered_for_http_rows(self):
        self._select(9)
        labels = self._labels()
        self.assertNotIn('Show this connection', labels)
        self.assertNotIn('Show all', labels)

    def test_clear_filters_drops_connection_filter(self):
        self._select(2)
        self.win._show_ws_connection()
        self.win._clear_filters()
        self.assertEqual(len(self._listed()), 7)
        self.assertEqual(self.win.title(), 'Proxy History')


if __name__ == '__main__':
    unittest.main()
