"""Feature #1 (WS-frame editor): pure payload display/parse conversions + banner.

The WSFrameEditor widget needs a Tk root (manual checklist); these pure fns don't.
"""
import unittest

from _bootstrap import mitmagick

to_display = mitmagick.ws_payload_to_display
to_payload = mitmagick.ws_display_to_payload
banner = mitmagick.ws_frame_banner


class BinaryRoundTrip(unittest.TestCase):
    def test_round_trip_arbitrary_bytes(self):
        for b in (b"", b"\x00\x01\x02\xff", bytes(range(256)), b"Hello"):
            self.assertEqual(to_payload(to_display(b, True), True), b)

    def test_display_is_spaced_lowercase_hex(self):
        self.assertEqual(to_display(b"Hi", True), "48 69")

    def test_parse_spaced_hex(self):
        self.assertEqual(to_payload("48 69", True), b"Hi")

    def test_parse_0x_comma_form(self):
        self.assertEqual(to_payload("0x48,0x69", True), b"Hi")

    def test_parse_contiguous_hex(self):
        self.assertEqual(to_payload("4869", True), b"Hi")

    def test_odd_trailing_nibble_dropped(self):
        self.assertEqual(to_payload("48 6", True), b"\x48")

    def test_parse_tolerates_newlines_and_whitespace(self):
        self.assertEqual(to_payload("48\n69\t", True), b"Hi")


class TextRoundTrip(unittest.TestCase):
    def test_round_trip_utf8(self):
        for s in ("", "hello", "héllo", "ünïçødé ☃", '{"a":1}'):
            self.assertEqual(
                to_payload(to_display(s.encode(), False), False), s.encode())

    def test_text_display_is_utf8(self):
        self.assertEqual(to_display(b"hello", False), "hello")


class Banner(unittest.TestCase):
    def test_text_frame_banner(self):
        b = banner({"direction": "→", "dir_label": "client → server",
                    "opcode": 0x1, "opcode_name": "text", "length": 5,
                    "fin": True})
        for frag in ("→", "client → server", "text (0x1)", "5 bytes", "FIN"):
            self.assertIn(frag, b)

    def test_continuation_non_fin(self):
        b = banner({"direction": "←", "dir_label": "server → client",
                    "opcode": 0x2, "opcode_name": "binary", "length": 0,
                    "fin": False})
        self.assertIn("0x2", b)
        self.assertIn("cont", b)    # fin False -> 'cont' (to be continued)
        self.assertNotIn("FIN", b)


if __name__ == "__main__":
    unittest.main()
