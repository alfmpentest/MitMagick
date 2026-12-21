"""Feature #1 (part 1): pure WebSocket frame codec + SSE parser.

Tunnel wiring is separate; these are the pure codecs.
"""
import unittest

from _bootstrap import mitmagick

enc = mitmagick.ws_encode_frame
dec = mitmagick.ws_decode_frame
iter_frames = mitmagick.ws_iter_frames
parse_sse = mitmagick.parse_sse
sse_iter = mitmagick.sse_iter_events


class WsRoundTrip(unittest.TestCase):
    def test_text_frame(self):
        frame, consumed = dec(enc("hello", opcode=0x1))
        self.assertEqual(frame["payload"], b"hello")
        self.assertEqual(frame["opcode"], 0x1)
        self.assertEqual(frame["opcode_name"], "text")
        self.assertTrue(frame["fin"])
        self.assertFalse(frame["masked"])
        self.assertEqual(consumed, 7)

    def test_binary_frame(self):
        frame, _c = dec(enc(b"\x00\x01\x02", opcode=0x2))
        self.assertEqual(frame["payload"], b"\x00\x01\x02")
        self.assertEqual(frame["opcode_name"], "binary")

    def test_masked_client_frame_unmasks(self):
        data = enc("secret", opcode=0x1, mask=True, mask_key=b"abcd")
        frame, _c = dec(data)
        self.assertTrue(frame["masked"])
        self.assertEqual(frame["mask_key"], b"abcd")
        self.assertEqual(frame["payload"], b"secret")  # decoded payload unmasked

    def test_extended_16bit_length(self):
        payload = b"x" * 200          # >=126 -> 16-bit extended length
        frame, _c = dec(enc(payload, opcode=0x2))
        self.assertEqual(frame["length"], 200)
        self.assertEqual(frame["payload"], payload)

    def test_extended_64bit_length(self):
        payload = b"y" * 70000        # >=65536 -> 64-bit extended length
        frame, consumed = dec(enc(payload, opcode=0x2))
        self.assertEqual(frame["length"], 70000)
        self.assertEqual(len(frame["payload"]), 70000)
        self.assertEqual(consumed, len(enc(payload, opcode=0x2)))

    def test_control_opcodes(self):
        self.assertEqual(dec(enc(b"", opcode=0x9))[0]["opcode_name"], "ping")
        self.assertEqual(dec(enc(b"", opcode=0xA))[0]["opcode_name"], "pong")
        self.assertEqual(mitmagick.ws_opcode_name(0x8), "close")


class WsPartial(unittest.TestCase):
    def test_truncated_returns_none(self):
        data = enc(b"x" * 200, opcode=0x2)
        self.assertEqual(dec(data[:3]), (None, 0))  # header says 200, not here

    def test_empty_returns_none(self):
        self.assertEqual(dec(b""), (None, 0))

    def test_iter_frames_with_leftover(self):
        buf = enc("a", opcode=0x1) + enc("b", opcode=0x1)
        partial = enc(b"x" * 200, opcode=0x2)[:4]
        frames, leftover = iter_frames(buf + partial)
        self.assertEqual([f["payload"] for f in frames], [b"a", b"b"])
        self.assertEqual(leftover, partial)

    def test_iter_frames_no_leftover(self):
        buf = enc("a", opcode=0x1) + enc("b", opcode=0x1)
        frames, leftover = iter_frames(buf)
        self.assertEqual(len(frames), 2)
        self.assertEqual(leftover, b"")


class Sse(unittest.TestCase):
    def test_multiline_data_and_fields(self):
        events = parse_sse("event: ping\ndata: a\ndata: b\nid: 7\n"
                           "retry: 3000\n\n")
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["event"], "ping")
        self.assertEqual(e["data"], "a\nb")        # multi-line joined by \n
        self.assertEqual(e["id"], "7")
        self.assertEqual(e["retry"], 3000)         # retry parsed to int

    def test_event_defaults_to_message(self):
        self.assertEqual(parse_sse("data: x\n\n")[0]["event"], "message")

    def test_comment_lines_skipped(self):
        events = parse_sse(": this is a comment\ndata: real\n\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["data"], "real")

    def test_two_events(self):
        events = parse_sse("data: one\n\ndata: two\n\n")
        self.assertEqual([e["data"] for e in events], ["one", "two"])

    def test_iter_holds_back_unterminated_tail(self):
        events, leftover = sse_iter("data: done\n\ndata: partial")
        self.assertEqual([e["data"] for e in events], ["done"])
        self.assertIn("partial", leftover)


if __name__ == "__main__":
    unittest.main()
