"""Feature #1 (live-frame interception): ws_should_break (pure), bytes_to_hex/
hex_to_bytes (strict, editor-binary), and the controller gate
intercept_ws_frame/resolve_ws (threaded; no network). ws_replay graceful-fail.

InterceptProxy(port=0) is side-effect-free (lazy ProxyCA) and never listens here.
"""
import threading
import time
import unittest

from _bootstrap import mitmagick

ws_should_break = mitmagick.ws_should_break
bytes_to_hex = mitmagick.bytes_to_hex
hex_to_bytes = mitmagick.hex_to_bytes
ws_replay = mitmagick.ws_replay
BP = mitmagick.BreakpointRule


def frame(payload=b"", opcode=0x1):
    return {"payload": payload, "opcode": opcode, "opcode_name": "text"}


class ShouldBreak(unittest.TestCase):
    def test_no_rules_never_breaks(self):
        # Unlike the HTTP gate there is NO legacy break-all for WS.
        self.assertFalse(ws_should_break([], "→", "wss://x/ws", frame(b"a")))

    def test_all_disabled_never_breaks(self):
        self.assertFalse(ws_should_break(
            [BP(body_regex="a", enabled=False)], "→", "wss://x/ws", frame(b"a")))

    def test_body_regex_match_outbound(self):
        self.assertTrue(ws_should_break(
            [BP(body_regex="secret")], "→", "wss://x/ws",
            frame(b'{"t":"secret"}')))
        self.assertFalse(ws_should_break(
            [BP(body_regex="secret")], "→", "wss://x/ws", frame(b"clean")))

    def test_url_regex_match(self):
        self.assertTrue(ws_should_break(
            [BP(url_regex=r"/chat")], "→", "wss://x/chat", frame(b"a")))
        self.assertFalse(ws_should_break(
            [BP(url_regex=r"/chat")], "→", "wss://x/other", frame(b"a")))

    def test_direction_phase(self):
        # '←' is response phase: a request-only rule must NOT match it.
        req_rule = BP(on="request", body_regex="a")
        self.assertFalse(ws_should_break([req_rule], "←", "wss://x", frame(b"a")))
        # an on='both' rule matches either direction
        both = BP(on="both", body_regex="a")
        self.assertTrue(ws_should_break([both], "←", "wss://x", frame(b"a")))
        self.assertTrue(ws_should_break([both], "→", "wss://x", frame(b"a")))


class HexEditor(unittest.TestCase):
    def test_bytes_to_hex(self):
        self.assertEqual(bytes_to_hex(b"AB"), "41 42")
        self.assertEqual(bytes_to_hex(b""), "")

    def test_round_trip(self):
        for b in (b"", b"\x00\x01\xff", bytes(range(256)), b"Hello"):
            self.assertEqual(hex_to_bytes(bytes_to_hex(b)), b)

    def test_tolerant_parse(self):
        self.assertEqual(hex_to_bytes("41 42"), b"AB")
        self.assertEqual(hex_to_bytes("0x41,0x42"), b"AB")
        self.assertEqual(hex_to_bytes("4142"), b"AB")
        self.assertEqual(hex_to_bytes("41\n42\t"), b"AB")

    def test_odd_length_token_raises(self):
        # Strict (unlike the editor's tolerant display→payload which drops it).
        with self.assertRaises(ValueError):
            hex_to_bytes("486")
        with self.assertRaises(ValueError):
            hex_to_bytes("41 6")


class ReplayGracefulFail(unittest.TestCase):
    def test_unreachable_returns_empty(self):
        self.assertEqual(ws_replay("ws://127.0.0.1:1/x", ["hi"], timeout=1), [])


class ControllerGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.px = mitmagick.InterceptProxy(port=0, on_status=lambda m: None)

    def setUp(self):
        self.px.intercept = False
        self.px.set_breakpoints([])
        self.px._ws_suppressed_conns.clear()
        self.px._ws_pending.clear()
        self.px._ws_current = None

    def _call_in_thread(self, direction, url, fr, payload):
        box = {}
        t = threading.Thread(
            target=lambda: box.setdefault(
                "r", self.px.intercept_ws_frame(direction, url, fr, payload)))
        t.start()
        return t, box

    def _wait_for_pause(self, timeout=2.0):
        end = time.time() + timeout
        while time.time() < end:
            if self.px._ws_current is not None:
                return True
            time.sleep(0.005)
        return False

    def test_intercept_off_immediate_forward(self):
        self.px.intercept = False
        self.px.set_breakpoints([BP(body_regex="x")])
        self.assertEqual(
            self.px.intercept_ws_frame("→", "wss://x", frame(b"x"), b"x"),
            ("forward", b"x"))

    def test_non_matching_immediate_forward(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex="nope")])
        self.assertEqual(
            self.px.intercept_ws_frame("→", "wss://x", frame(b"abc"), b"abc"),
            ("forward", b"abc"))

    def test_matching_blocks_then_forward_edited(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex="secret")])
        t, box = self._call_in_thread("→", "wss://x", frame(b"secret"), b"secret")
        self.assertTrue(self._wait_for_pause(), "frame did not pause")
        self.assertNotIn("r", box)  # still blocked
        self.px.resolve_ws("forward", b"EDITED")
        t.join(2)
        self.assertEqual(box["r"], ("forward", b"EDITED"))

    def test_matching_blocks_then_drop(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex="secret")])
        t, box = self._call_in_thread("→", "wss://x", frame(b"secret"), b"secret")
        self.assertTrue(self._wait_for_pause())
        self.px.resolve_ws("drop")
        t.join(2)
        self.assertEqual(box["r"][0], "drop")

    def test_forward_all_suppresses_subsequent(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex="secret")])
        t, box = self._call_in_thread("→", "wss://x", frame(b"secret"), b"s1")
        self.assertTrue(self._wait_for_pause())
        self.px.resolve_ws("forward_all")
        t.join(2)
        self.assertEqual(box["r"][0], "forward")
        # a later matching frame now passes straight through (suppressed)
        self.assertEqual(
            self.px.intercept_ws_frame("→", "wss://x", frame(b"secret"), b"s2"),
            ("forward", b"s2"))

    def test_set_intercept_off_releases_paused(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex="secret")])
        t, box = self._call_in_thread("→", "wss://x", frame(b"secret"), b"s")
        self.assertTrue(self._wait_for_pause())
        self.px.set_intercept(False)  # must release the trap
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(box["r"][0], "forward")


if __name__ == "__main__":
    unittest.main()
