"""Fuzzer results table: the Payload column shows the PROCESSED payload (after
the encoder/encrypter chain), and the payload counter left of the loading bar
grows as payloads are sent. The network is mocked, so no sockets are opened.
"""
import base64
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


class _FakeResp:
    status_code = 200
    text = 'ok'
    content = b'ok'
    headers = {'Content-Type': 'text/plain'}


@unittest.skipIf(_root is None, 'no display for Tk')
class ProcessedPayloads(unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update()
        self._orig_send = R.send_raw_request
        R.send_raw_request = lambda *a, **k: (_FakeResp(),
                                              'HTTP/1.1 200 OK\r\n\r\nok')

    def tearDown(self):
        R.send_raw_request = self._orig_send
        self.d.destroy()
        settle()

    def _run(self, payloads, chain=None):
        self.d.req_txt.insert('end', ' §FUZZ1§')
        self.d._do_pos_refresh()
        self.d.update()
        self.d.payloads_txt.set_content('\n'.join(payloads))
        if chain is not None:
            self.d.pos_chain = {1: chain}
        self.d._start()
        end = time.time() + 8
        while self.d._running and time.time() < end:
            self.d.update()
            time.sleep(0.01)
        self.d.update()
        self.assertFalse(self.d._running)
        return [row[0] for row in self.d.results]

    def test_payload_column_shows_base64_processed_value(self):
        shown = self._run(['admin', 'root'],
                          chain=[{'kind': 'encoder', 'mode': 'base64',
                                  'prefix': '', 'suffix': ''}])
        self.assertIn(base64.b64encode(b'admin').decode(), shown)
        self.assertIn(base64.b64encode(b'root').decode(), shown)
        self.assertNotIn('admin', shown)          # the RAW payload is not shown

    def test_prefix_suffix_are_part_of_the_processed_value(self):
        shown = self._run(['x'],
                          chain=[{'kind': 'encoder', 'mode': 'base64',
                                  'prefix': 'p:', 'suffix': ':s'}])
        self.assertEqual(shown, [base64.b64encode(b'p:x:s').decode()])

    def test_no_chain_shows_the_raw_payload(self):
        self.assertEqual(sorted(self._run(['a', 'b'])), ['a', 'b'])

    def test_counter_shows_the_total_upfront_not_a_running_count(self):
        self.assertEqual(self.d._count_var.get(), '0 payloads')   # default
        self.d.req_txt.insert('end', ' §FUZZ1§')
        self.d._do_pos_refresh()
        self.d.update()
        self.d.payloads_txt.set_content('a\nb\nc')
        self.d._start()
        # Set synchronously from `total` inside _start, BEFORE any result row is
        # drained — so it's the full count, not sent-so-far.
        self.assertEqual(self.d._count_var.get(), '3 payloads')
        end = time.time() + 8
        while self.d._running and time.time() < end:
            self.d.update()
            time.sleep(0.01)
        self.d.update()
        self.assertEqual(self.d._count_var.get(), '3 payloads')   # unchanged
        self.d._clear_results()
        self.assertEqual(self.d._count_var.get(), '0 payloads')   # reset on clear


if __name__ == '__main__':
    unittest.main()
