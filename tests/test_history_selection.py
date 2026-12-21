"""Proxy History popup bug fixes:

  1. Selection survives list rebuilds: new traffic (add_row), sort and scope
     rebuilds keep the selected row + focus, without re-calling _show (no
     spurious box reload / blanking); a selected row that leaves the list
     clears the boxes exactly once (_show(None)).
  2. Send targets by protocol: a WS frame row offers ONLY "Send to WS
     a WS frame row offers only the unified "Send to Repeater"; an HTTP row also
     gets Fuzzer/Graph/Deobfuscator/Disassembler (Options ▾ and right-click)."""
import json
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

HTTP_SENDS = ['Send to Repeater', 'Send to Fuzzer', 'Save in Site Structure',
              'Send to Deobfuscator', 'Send to Disassembler']


def _rec(i, method, url, body=''):
    return {'id': i, 'source': 'proxy', 'method': method, 'url': url,
            'status': 200, 'reason': 'OK', 'req_size': 0, 'resp_size': 0,
            'req_headers': {}, 'resp_headers': {},
            'req_head': '%s %s HTTP/1.1' % (method, url), 'req_body': body,
            'resp_head': 'HTTP/1.1 200 OK', 'resp_body': '',
            'tags': [], 'note': '', 'flag': ''}


@unittest.skipIf(_root is None, 'no display for Tk')
class _Base(unittest.TestCase):
    def setUp(self):
        self.ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())
        self.panel = types.SimpleNamespace(
            history=[_rec(1, 'GET', 'https://a.test/one'),
                     _rec(2, 'POST', 'https://a.test/two', 'x=1'),
                     _rec(3, 'GET', 'https://b.test/three'),
                     _rec(4, 'WS→', 'wss://a.test/chat', '{"m":1}')],
            _history_win=None, controller=self.ctrl,
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        self.win = R.ProxyHistoryDialog(_root, self.panel)
        self.win.update()

    def tearDown(self):
        self.win.destroy()
        settle()

    def _select(self, rid):
        self.win.tree.selection_set([str(rid)])
        self.win.tree.focus(str(rid))
        self.win.update()                       # real <<TreeviewSelect>> → _show


class SelectionSurvivesRebuild(_Base):
    def _arm(self, rid=2):
        self._select(rid)
        self.head = self.win.req_head_txt.get('1.0', 'end-1c')
        self.assertIn('/two', self.head)        # boxes show the selected row
        self.show = unittest.mock.Mock(wraps=self.win._show)
        p = unittest.mock.patch.object(self.win, '_show', self.show)
        p.start()
        self.addCleanup(p.stop)

    def _kept(self, rid=2):
        self.win.update()                       # drain the idle select events
        self.assertEqual(self.win.tree.selection(), (str(rid),))
        self.assertEqual(self.win.tree.focus(), str(rid))
        self.show.assert_not_called()
        self.assertEqual(self.win.req_head_txt.get('1.0', 'end-1c'), self.head)
        self.assertIs(self.win._suppress_select, False)

    def test_new_traffic_keeps_selection(self):
        self._arm()
        new = _rec(5, 'GET', 'https://a.test/new')
        self.panel.history.append(new)
        self.win.add_row(new)
        self._kept()
        self.assertIn('5', self.win.tree.get_children())

    def test_sort_keeps_selection(self):
        self._arm()
        self.win._on_sort('method')
        self._kept()
        self.win._on_sort('method')
        self._kept()

    def test_scope_rebuild_keeps_selection(self):
        self._arm()
        self.ctrl.set_scope('https://a.test')
        self.win._rebuild_list()
        self._kept()
        self.assertNotIn('3', self.win.tree.get_children())   # scoped out

    def test_removed_selection_clears_boxes_once(self):
        self._arm()
        self.ctrl.set_scope('https://b.test')                # row 2 leaves
        self.win._rebuild_list()
        self.win.update()
        self.assertEqual(self.win.tree.selection(), ())
        self.show.assert_called_once_with(None)

    def test_user_click_still_loads_boxes(self):
        self._select(1)
        self.win.add_row(self.panel.history[0])
        self.win.update()
        self._select(3)                                       # after a rebuild
        self.assertIn('/three', self.win.req_head_txt.get('1.0', 'end-1c'))


class SendTargetsByProtocol(_Base):
    def _labels(self, view):
        return [r[0] for r in self.win._history_options(view)]

    def test_ws_row_only_repeater(self):
        self._select(4)
        for view in (True, False):                  # Options ▾ / right-click
            labels = self._labels(view)
            self.assertEqual(labels.count('Send to Repeater'), 1)
            self.assertNotIn('Send to WS Repeater', labels)
            for item in HTTP_SENDS[1:]:             # no HTTP follow-ups
                self.assertNotIn(item, labels, (item, view))

    def test_http_row_http_items_no_ws(self):
        for rid in (1, 2):
            self._select(rid)
            for view in (True, False):
                labels = self._labels(view)
                for item in HTTP_SENDS:
                    self.assertIn(item, labels, (rid, item, view))
                self.assertNotIn('Send to WS Repeater', labels)




class WSAsCaptured(_Base):
    """"Show exactly as captured": a WS frame row shows ONLY its payload; the
    connection's GET→101 upgrade row (a normal transaction) shows the handshake
    + 101. Routing: both go to the Repeater's WS mode (upgrade → its own
    handshake + empty composer; frame → payload prefill); neither offers the
    HTTP follow-ups; plain HTTP rows are unchanged."""
    HS = {'Host': 'a.test', 'Origin': 'https://a.test', 'Cookie': 'sid=abc',
          'X-Forwarded-For': '1.1.1.1', 'Upgrade': 'websocket',
          'Connection': 'Upgrade', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZQ==',
          'Sec-WebSocket-Version': '13'}

    def setUp(self):
        super().setUp()
        up = _rec(6, 'GET', 'wss://a.test/chat')
        up.update(status=101, reason='Switching Protocols',
                  req_headers=dict(self.HS),
                  resp_headers={'Upgrade': 'websocket', 'Connection': 'Upgrade'},
                  req_head='GET /chat HTTP/1.1\n' + '\n'.join(
                      '%s: %s' % kv for kv in self.HS.items()),
                  resp_head='HTTP/1.1 101 Switching Protocols\n'
                            'Upgrade: websocket\nConnection: Upgrade',
                  req_body='', resp_body='')
        frame = self.panel.history[3]                     # WS→ '{"m":1}'
        frame.update(req_head='opcode=text  fin=1  len=7  masked=yes',
                     resp_head='', resp_body='')      # one-sided outbound
        self.panel.history.insert(3, up)
        self.win._rebuild_list()
        self.win.update()
        # Even with a handshake on the controller, frames must not show it.
        self.ctrl.record_ws_handshake('wss://a.test/chat', self.HS)
        self.opened = unittest.mock.Mock()
        p = unittest.mock.patch.object(R, 'open_ws_repeater', self.opened)
        p.start()
        self.addCleanup(p.stop)

    def _boxes(self):
        w = self.win
        return tuple(b.get('1.0', 'end-1c') for b in (
            w.req_head_txt, w.resp_head_txt, w.req_body_txt, w.resp_body_txt))

    def test_frame_row_shows_payload_only(self):
        self._select(4)
        rh, sh, rb, sb = self._boxes()
        self.assertEqual(rh, 'opcode=text  fin=1  len=7  masked=yes')
        self.assertEqual((sh, sb), ('', ''))              # one-sided
        self.assertEqual(json.loads(rb), {'m': 1})
        blob = rh + sh + rb + sb
        for leak in ('Cookie', 'sid=abc', 'X-Forwarded-For', 'Sec-WebSocket',
                     '101', 'GET /chat'):
            self.assertNotIn(leak, blob, leak)

    def test_upgrade_row_shows_handshake_and_101(self):
        self._select(6)
        rh, sh, rb, sb = self._boxes()
        lines = rh.splitlines()
        self.assertEqual(lines[0], 'GET /chat HTTP/1.1')
        for k, v in self.HS.items():
            self.assertIn('%s: %s' % (k, v), lines)
        self.assertTrue(sh.startswith('HTTP/1.1 101 Switching Protocols'))
        self.assertEqual((rb, sb), ('', ''))

    def test_upgrade_row_routes_to_ws_with_own_handshake(self):
        self.ctrl.record_ws_handshake('wss://a.test/chat', {'Host': 'other'})
        self._select(6)
        self.assertTrue(self.win._selected_is_ws())
        self.win._repeat_selected()
        kw = self.opened.call_args[1]
        self.assertEqual(kw['url'], 'wss://a.test/chat')
        self.assertEqual(kw['headers'], self.HS)          # the row's own
        self.assertEqual(kw['message'], '')

    def test_frame_row_routes_with_prefill(self):
        self._select(4)
        self.win._repeat_selected()
        kw = self.opened.call_args[1]
        self.assertEqual(kw['headers'], self.HS)          # from the controller
        self.assertEqual(kw['message'], '{"m":1}')

    def test_menus(self):
        for rid in (6, 4):                                # upgrade, frame
            self._select(rid)
            labels = [r[0] for r in self.win._history_options(False)]
            self.assertEqual(labels.count('Send to Repeater'), 1)
            for item in HTTP_SENDS[1:]:
                self.assertNotIn(item, labels, (rid, item))
        self._select(2)
        labels = [r[0] for r in self.win._history_options(False)]
        for item in HTTP_SENDS:
            self.assertIn(item, labels)

    def test_http_row_unchanged(self):
        nodes = []
        self.panel.on_repeat_node = nodes.append
        self._select(2)
        rh, sh, rb, sb = self._boxes()
        self.assertEqual((rh, sh, rb), ('POST https://a.test/two HTTP/1.1',
                                        'HTTP/1.1 200 OK', 'x=1'))
        self.win._repeat_selected()
        self.opened.assert_not_called()
        self.assertEqual(len(nodes), 1)
        self.win._show(None)
        self.assertEqual(self._boxes(), ('', '', '', ''))


if __name__ == '__main__':
    unittest.main()
