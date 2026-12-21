"""Response time (ms): measured once in upstream_request and shown in the Fuzzer
results (between Length and Payload), the History table and the Repeater's
bottom-right corner — the signal for time-based blind injection."""
import http.server
import threading
import time
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class _Slow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if 'sleep' in self.path:
            time.sleep(0.3)
        body = b'ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _server(tc):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tc.addCleanup(srv.server_close)
    tc.addCleanup(srv.shutdown)
    return 'http://127.0.0.1:%d' % srv.server_address[1]


class TimingTest(unittest.TestCase):
    def test_slow_responses_are_measured_as_slow(self):
        base = _server(self)
        host = base.split('//')[1]
        fast, _ = R.send_raw_request(f'GET /x HTTP/1.1\nHost: {host}\n\n', base)
        slow, _ = R.send_raw_request(f'GET /sleep HTTP/1.1\nHost: {host}\n\n', base)
        self.assertGreaterEqual(R.response_time_ms(slow), 300)
        self.assertLess(R.response_time_ms(fast), R.response_time_ms(slow))

    def test_format(self):
        self.assertEqual(R.fmt_ms(301.6), '302')
        self.assertEqual(R.fmt_ms(None), '')
        self.assertEqual(R.fmt_ms(-1), '')
        self.assertIsNone(R.response_time_ms(None))

    def test_history_records_and_har_keep_the_time(self):
        panel = types.SimpleNamespace(history=[], _history_win=None)
        resp = types.SimpleNamespace(status_code=200, reason='OK', headers={},
                                     content=b'ok', mm_time_ms=512.0)
        R.ProxyPanel.record_external(panel, 'GET /a HTTP/1.1\nHost: h\n\n',
                                     'http://h', resp, 'HTTP/1.1 200 OK\n\nok')
        rec = panel.history[0]
        self.assertEqual(rec['time_ms'], 512.0)
        har = R.build_har([rec])
        self.assertEqual(har['log']['entries'][0]['time'], 512.0)
        back = R.parse_har(har)
        self.assertEqual(back[0]['time_ms'], 512.0)

    def test_history_time_column_after_the_size_columns(self):
        ids = [c[0] for c in R.ProxyHistoryDialog._COLS]
        # body sizes, then the header sizes, then Time.
        self.assertEqual(ids[ids.index('resp_size') + 1:ids.index('time_ms') + 1],
                         ['req_hdr', 'resp_hdr', 'time_ms'])


@unittest.skipIf(_root is None, 'no display')
class UiTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.base = _server(self)
        self.node = R.SiteNode(self.base + '/sleep')
        self.node.req_method = 'GET'
        self.node.req_url = self.base + '/sleep'

    def tearDown(self):
        self.top.destroy()
        settle()

    def _wait(self, w, done, secs=10):
        end = time.time() + secs
        while time.time() < end and not done():
            w.update()
            time.sleep(0.02)

    def test_fuzzer_time_column_sits_between_resp_size_and_payload(self):
        d = R.inspector.fuzzer(self.top, self.node)
        self.addCleanup(d.destroy)
        cols = list(d.results_tv['columns'])
        # Req. Size, Resp. Size, then the header sizes, then Time, then Payload.
        self.assertEqual(cols[cols.index('req_size') + 1], 'resp_size')
        self.assertEqual(cols[cols.index('resp_size') + 1:cols.index('time') + 1],
                         ['req_hdr', 'resp_hdr', 'time'])
        self.assertEqual(cols[cols.index('time') + 1], 'payload')

    def test_repeater_shows_the_time_bottom_right(self):
        d = R.inspector.repeater(self.top, self.node)
        self.addCleanup(d.destroy)
        d.req_txt.delete('1.0', 'end')
        d.req_txt.insert('1.0', 'GET /sleep HTTP/1.1\nHost: %s\n'
                         % self.base.split('//')[1])
        d._send_http()
        self._wait(d, lambda: d.time_lbl.cget('text'))
        text = d.time_lbl.cget('text')
        self.assertRegex(text, r'^Time: \d+ ms$')
        self.assertGreaterEqual(int(text.split()[1]), 300)
        self.assertEqual(d.time_lbl.pack_info()['side'], 'right')

    def test_repeater_shows_the_length_just_left_of_the_time(self):
        d = R.inspector.repeater(self.top, self.node)
        self.addCleanup(d.destroy)
        d.req_txt.delete('1.0', 'end')
        d.req_txt.insert('1.0', 'GET /sleep HTTP/1.1\nHost: %s\n'
                         % self.base.split('//')[1])
        self.assertEqual(d.len_lbl.cget('text'), '')       # blank before a send
        d._send_http()
        self._wait(d, lambda: d.len_lbl.cget('text'))
        self.assertEqual(d.len_lbl.cget('text'), 'Length: 2')   # body b'ok'
        d.update_idletasks()
        lx = d.len_lbl.winfo_rootx() + d.len_lbl.winfo_width()
        self.assertLessEqual(lx, d.time_lbl.winfo_rootx())
        self.assertEqual(d.len_lbl.winfo_rooty(), d.time_lbl.winfo_rooty())


if __name__ == '__main__':
    unittest.main()
