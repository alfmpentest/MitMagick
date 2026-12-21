"""Media display backend (mitmagick/media.py) + resp_bytes persistence + the
`show_media` setting.

Contract: docs/backend-contracts.md (media section), as sent by backend:
  detect_media(ctype, body_bytes, body_text=None) -> [ {kind, mime, label, data,
      source: 'body'|'data-uri', duration} ]   ([] for non-media)
  is_media / sniff_mime / media_kind / media_ext / write_temp / open_external /
  media_record_fields, MEDIA_MAX_BYTES, MEDIA_DIR
  resp_bytes round-trips via SessionStore, build_har/parse_har, SiteNode.
  DEFAULT_SETTINGS['show_media'] is True; get_show_media()/set_show_media().

Sample files: tests/fixtures/media/ (regenerate with _gen_media_fixtures.py).
"""
import base64
import io
import json
import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "fixtures", "media")
LANDED = hasattr(mitmagick, "detect_media")
need_media = unittest.skipUnless(LANDED, "mitmagick/media.py not landed yet")


def fixture(name) -> bytes:
    with open(os.path.join(FIXTURES, name), "rb") as f:
        return f.read()


# fixture → (kind, mime-check). mime check is either an exact string or a
# predicate for formats with several legit spellings (audio/wav vs audio/x-wav).
SAMPLES = {
    "sample.png":       ("image", "image/png"),
    "sample.jpg":       ("image", "image/jpeg"),
    "sample.gif":       ("gif",   "image/gif"),
    "sample.webp":      ("image", "image/webp"),
    "sample.svg":       ("image", "image/svg+xml"),
    "sample.mp3":       ("audio", "audio/mpeg"),
    "sample_noid3.mp3": ("audio", "audio/mpeg"),
    "sample.ogg":       ("audio", lambda m: m in ("audio/ogg", "application/ogg")),
    "sample.wav":       ("audio", lambda m: m in ("audio/wav", "audio/x-wav",
                                                  "audio/wave", "audio/vnd.wave")),
    "sample.mp4":       ("video", "video/mp4"),
    "sample.webm":      ("video", "video/webm"),
}


def _mime_ok(check, mime):
    return check(mime) if callable(check) else mime == check


@need_media
class MagicBytesDetection(unittest.TestCase):
    """No/neutral Content-Type: detection must come from the bytes alone."""

    def _check(self, ctype):
        for name, (kind, mime) in SAMPLES.items():
            with self.subTest(fixture=name, ctype=ctype):
                data = fixture(name)
                items = mitmagick.detect_media(ctype, data)
                self.assertEqual(len(items), 1, items)
                it = items[0]
                self.assertEqual(it["kind"], kind)
                self.assertTrue(_mime_ok(mime, it["mime"]), it["mime"])
                self.assertEqual(it["source"], "body")
                self.assertEqual(it["data"], data)
                self.assertIsInstance(it["data"], bytes)
                for key in ("label", "duration"):
                    self.assertIn(key, it)

    def test_no_content_type(self):
        self._check("")

    def test_octet_stream(self):
        self._check("application/octet-stream")

    def test_none_content_type(self):
        items = mitmagick.detect_media(None, fixture("sample.png"))
        self.assertEqual(items[0]["mime"], "image/png")

    def test_sniff_mime(self):
        for name, (_kind, mime) in SAMPLES.items():
            with self.subTest(fixture=name):
                self.assertTrue(_mime_ok(mime, mitmagick.sniff_mime(fixture(name))))

    def test_sniff_mime_unknown(self):
        self.assertEqual(mitmagick.sniff_mime(b"hello world"), "")
        self.assertEqual(mitmagick.sniff_mime(b""), "")

    def test_svg_with_xml_prolog_and_bare(self):
        bare = b'<svg xmlns="http://www.w3.org/2000/svg"></svg>'
        for body in (fixture("sample.svg"), bare):
            with self.subTest(body=body[:20]):
                self.assertEqual(mitmagick.sniff_mime(body), "image/svg+xml")

    def test_plain_xml_is_not_svg(self):
        self.assertEqual(mitmagick.detect_media(
            "", b'<?xml version="1.0"?><rss><channel/></rss>'), [])

    def test_gif87a(self):
        data = b"GIF87a" + fixture("sample.gif")[6:]
        self.assertEqual(mitmagick.detect_media("", data)[0]["kind"], "gif")

    def test_riff_not_confused(self):
        """WEBP and WAVE are both RIFF containers; the form type decides."""
        self.assertEqual(mitmagick.sniff_mime(fixture("sample.webp")), "image/webp")
        self.assertTrue(mitmagick.sniff_mime(fixture("sample.wav")).startswith("audio/"))


@need_media
class ContentTypeDetection(unittest.TestCase):
    def test_ctype_with_params(self):
        items = mitmagick.detect_media("image/png; charset=binary",
                                      fixture("sample.png"))
        self.assertEqual([i["mime"] for i in items], ["image/png"])

    def test_ctype_case_insensitive(self):
        items = mitmagick.detect_media("IMAGE/GIF", fixture("sample.gif"))
        self.assertEqual(items[0]["kind"], "gif")

    def test_image_ctype_with_unrecognised_bytes_still_reported(self):
        items = mitmagick.detect_media("image/x-icon-unknown", b"\x00\x01garbage")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["mime"], "image/x-icon-unknown")
        self.assertEqual(items[0]["kind"], "image")

    def test_audio_video_ctype_unrecognised_bytes(self):
        for ctype, kind in (("audio/mpeg", "audio"), ("video/mp4", "video")):
            with self.subTest(ctype=ctype):
                items = mitmagick.detect_media(ctype, b"\x00\x00not-real")
                self.assertEqual([i["kind"] for i in items], [kind])


@need_media
class WrongContentType(unittest.TestCase):
    """Magic wins over a lying/wrong Content-Type."""

    def test_png_served_as_text(self):
        for ctype in ("text/plain", "text/html", "application/json"):
            with self.subTest(ctype=ctype):
                items = mitmagick.detect_media(ctype, fixture("sample.png"))
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["mime"], "image/png")
                self.assertEqual(items[0]["kind"], "image")

    def test_gif_labelled_as_jpeg(self):
        items = mitmagick.detect_media("image/jpeg", fixture("sample.gif"))
        self.assertEqual(items[0]["mime"], "image/gif")
        self.assertEqual(items[0]["kind"], "gif")

    def test_mp4_labelled_as_audio(self):
        items = mitmagick.detect_media("audio/mpeg", fixture("sample.mp4"))
        self.assertEqual(items[0]["mime"], "video/mp4")


@need_media
class NonMedia(unittest.TestCase):
    CASES = [
        ("text/html", b"<html><body>hi</body></html>"),
        ("application/json", b'{"a": 1}'),
        ("text/css", b"body { color: red }"),
        ("application/javascript", b"var a = 1;"),
        ("text/plain", b"GIF is a nice format"),      # magic only at offset 0
        ("", b""),
        ("application/octet-stream", b"\x00\x01\x02\x03"),
    ]

    def test_non_media_empty(self):
        for ctype, body in self.CASES:
            with self.subTest(ctype=ctype, body=body[:20]):
                self.assertEqual(mitmagick.detect_media(ctype, body), [])
                self.assertFalse(mitmagick.is_media(ctype, body))

    def test_none_body_tolerated(self):
        self.assertEqual(mitmagick.detect_media("text/html", None), [])
        self.assertFalse(mitmagick.is_media("", None))

    def test_is_media_true(self):
        self.assertTrue(mitmagick.is_media("", fixture("sample.png")))
        self.assertTrue(mitmagick.is_media("text/plain", fixture("sample.webm")))

    def test_truncated_magic_does_not_crash(self):
        for name in SAMPLES:
            data = fixture(name)
            for n in (1, 2, 3, 4, 7):
                with self.subTest(fixture=name, n=n):
                    mitmagick.detect_media("", data[:n])   # must not raise


@need_media
class DataUris(unittest.TestCase):
    def setUp(self):
        self.png = fixture("sample.png")
        self.gif = fixture("sample.gif")
        self.b64png = base64.b64encode(self.png).decode()
        self.b64gif = base64.b64encode(self.gif).decode()

    def _detect(self, ctype, text):
        return mitmagick.detect_media(ctype, text.encode(), text)

    def test_html_img_data_uri(self):
        html = f'<html><img src="data:image/png;base64,{self.b64png}"></html>'
        items = self._detect("text/html", html)
        self.assertEqual(len(items), 1)
        it = items[0]
        self.assertEqual(it["source"], "data-uri")
        self.assertEqual(it["kind"], "image")
        self.assertEqual(it["mime"], "image/png")
        self.assertEqual(it["data"], self.png)

    def test_css_url_data_uri(self):
        css = (".a{background:url(data:image/gif;base64,%s)}\n"
               ".b{background:url('data:image/png;base64,%s')}"
               % (self.b64gif, self.b64png))
        items = self._detect("text/css", css)
        self.assertEqual([i["kind"] for i in items], ["gif", "image"])
        self.assertEqual([i["data"] for i in items], [self.gif, self.png])
        self.assertTrue(all(i["source"] == "data-uri" for i in items))

    def test_audio_video_data_uris(self):
        mp3 = base64.b64encode(fixture("sample.mp3")).decode()
        mp4 = base64.b64encode(fixture("sample.mp4")).decode()
        html = (f'<audio src="data:audio/mpeg;base64,{mp3}"></audio>'
                f'<video src="data:video/mp4;base64,{mp4}"></video>')
        kinds = sorted(i["kind"] for i in self._detect("text/html", html))
        self.assertEqual(kinds, ["audio", "video"])

    def test_non_media_data_uri_ignored(self):
        html = ('<a href="data:text/plain;base64,aGVsbG8=">x</a>'
                '<a href="data:application/pdf;base64,JVBERi0=">y</a>')
        self.assertEqual(self._detect("text/html", html), [])

    def test_html_without_data_uri(self):
        self.assertEqual(self._detect("text/html", "<img src='/a.png'>"), [])

    def test_invalid_base64_does_not_crash(self):
        html = '<img src="data:image/png;base64,@@@not*base64@@@">'
        items = self._detect("text/html", html)   # must not raise
        for it in items:
            self.assertIsInstance(it["data"], bytes)


@need_media
class QaRegressions(unittest.TestCase):
    """Gaps found by QA exploratory probes, fixed by backend."""

    def _detect(self, ctype, text):
        return mitmagick.detect_media(ctype, text.encode(), text)

    # 1. non-base64 SVG data URIs (url-encoded / ;utf8,)
    def test_svg_data_uri_urlencoded(self):
        css = ("a{background:url(\"data:image/svg+xml,%3Csvg xmlns="
               "%27http://www.w3.org/2000/svg%27%3E%3C/svg%3E\")}")
        [it] = self._detect("text/css", css)
        self.assertEqual(it["data"],
                         b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
        self.assertEqual((it["kind"], it["mime"], it["source"]),
                         ("image", "image/svg+xml", "data-uri"))

    def test_svg_data_uri_utf8_literal(self):
        html = ("<img src=\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org"
                "/2000/svg'><rect/></svg>\">")
        [it] = self._detect("text/html", html)
        self.assertTrue(it["data"].startswith(b"<svg"), it["data"])
        self.assertTrue(it["data"].endswith(b"</svg>"), it["data"])
        self.assertEqual((it["kind"], it["mime"], it["source"]),
                         ("image", "image/svg+xml", "data-uri"))

    def test_svg_and_base64_uris_together(self):
        b = base64.b64encode(fixture("sample.png")).decode()
        css = (".a{background:url(data:image/svg+xml,%3Csvg%3E%3C/svg%3E)}"
               f".b{{background:url(data:image/png;base64,{b})}}")
        mimes = [i["mime"] for i in self._detect("text/css", css)]
        self.assertEqual(sorted(mimes), ["image/png", "image/svg+xml"])

    # 2. text body under a media ctype (error page served as image/png)
    def test_text_body_under_media_ctype_not_media(self):
        bodies = [b"<!DOCTYPE html><html>404</html>", b"<html>404 not found</html>",
                  b"  \r\n<HTML><body>x</body></HTML>", b"\xef\xbb\xbf<!doctype html>",
                  b"<head></head>", b"<body>err</body>", b'{"error": "nope"}',
                  b"[1, 2]", b"<?php echo 1; ?>"]
        for ctype in ("image/png", "image/jpeg", "audio/mpeg", "video/mp4"):
            for body in bodies:
                with self.subTest(ctype=ctype, body=body[:16]):
                    self.assertEqual(mitmagick.detect_media(ctype, body), [])
                    self.assertFalse(mitmagick.is_media(ctype, body))
                    self.assertEqual(mitmagick.media_record_fields(ctype, body), {})

    def test_binary_garbage_under_image_ctype_still_media(self):
        self.assertTrue(mitmagick.is_media("image/png", b"\x00\x01garbage"))

    def test_svg_under_image_ctype_still_media(self):
        """`<svg` / `<?xml…<svg` must not be swallowed by the text-body rule."""
        for body in (fixture("sample.svg"), b"  <svg></svg>"):
            with self.subTest(body=body[:12]):
                self.assertTrue(mitmagick.is_media("image/svg+xml", body))

    # 3. data-URI items obey MEDIA_MAX_BYTES
    def test_data_uri_over_cap_skipped(self):
        png = fixture("sample.png")
        html = f'<img src="data:image/png;base64,{base64.b64encode(png).decode()}">'
        with mock.patch.object(mitmagick, "MEDIA_MAX_BYTES", len(png) - 1):
            self.assertEqual(self._detect("text/html", html), [])
        with mock.patch.object(mitmagick, "MEDIA_MAX_BYTES", len(png)):
            self.assertEqual(len(self._detect("text/html", html)), 1)


def _wav(seconds, rate=8000, channels=2, width=2):
    import wave
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(width)
        w.setframerate(rate)
        w.writeframes(b"\x00" * int(rate * seconds) * channels * width)
    return b.getvalue()


# MPEG-1 Layer III, 128 kbps, 44.1 kHz, no padding, joint stereo → 417-byte frames
_MP3_HDR = b"\xff\xfb\x90\x64"
_MP3_FRAME = _MP3_HDR + b"\x00" * (417 - 4)
_ID3 = b"ID3\x03\x00\x00\x00\x00\x00\x0a" + b"\x00" * 10   # 10-byte tag body


def _mp3_cbr(frames, id3=True):
    return (_ID3 if id3 else b"") + _MP3_FRAME * frames


def _mp3_xing(frames_declared, frames_present=3):
    # Xing tag sits after the 4-byte header + 32-byte side info (MPEG-1 stereo)
    xing = b"Xing" + struct.pack(">II", 1, frames_declared)
    first = _MP3_HDR + b"\x00" * 32 + xing
    first += b"\x00" * (417 - len(first))
    return first + _MP3_FRAME * frames_present


@need_media
class Duration(unittest.TestCase):
    def setUp(self):
        if not hasattr(mitmagick, "media_duration"):
            self.skipTest("media_duration not landed")

    def test_wav_exact(self):
        self.assertEqual(mitmagick.media_duration("audio/wav", _wav(3)), 3.0)
        self.assertEqual(mitmagick.media_duration("audio/wav",
                                                 _wav(1.5, 22050, 1, 1)), 1.5)

    def test_wav_fixture(self):
        self.assertEqual(mitmagick.media_duration("audio/wav", fixture("sample.wav")),
                         0.001)        # 8 samples @ 8 kHz

    def test_wav_in_detect_media_item(self):
        [it] = mitmagick.detect_media("", _wav(2))
        self.assertEqual(it["duration"], 2.0)

    def test_mp3_xing_exact(self):
        self.assertEqual(mitmagick.media_duration("audio/mpeg", _mp3_xing(500)), 13.061)

    def test_mp3_cbr_estimate(self):
        for frames, id3 in ((100, True), (100, False), (1000, True)):
            with self.subTest(frames=frames, id3=id3):
                want = frames * 1152 / 44100
                got = mitmagick.media_duration("audio/mpeg", _mp3_cbr(frames, id3))
                self.assertIsNotNone(got)
                self.assertAlmostEqual(got, want, delta=want * 0.02)

    def test_mp3_in_detect_media_item(self):
        [it] = mitmagick.detect_media("audio/mpeg", _mp3_cbr(200))
        self.assertAlmostEqual(it["duration"], 200 * 1152 / 44100, delta=0.2)

    def test_rounded_to_3_decimals(self):
        d = mitmagick.media_duration("audio/mpeg", _mp3_cbr(77))
        self.assertEqual(d, round(d, 3))

    def test_none_cases(self):
        cases = [("audio/mpeg", b"ID3garbage"), ("audio/wav", b"RIFF\x00\x00"),
                 ("audio/wav", b""), ("audio/mpeg", b""),
                 ("image/png", fixture("sample.png")),
                 ("video/mp4", fixture("sample.mp4")),
                 ("audio/ogg", fixture("sample.ogg"))]
        for mime, data in cases:
            with self.subTest(mime=mime, data=data[:10]):
                self.assertIsNone(mitmagick.media_duration(mime, data))

    def test_non_audio_items_have_none(self):
        for name in ("sample.png", "sample.gif", "sample.mp4", "sample.webm"):
            with self.subTest(fixture=name):
                self.assertIsNone(mitmagick.detect_media("", fixture(name))[0]["duration"])

    def test_truncated_wav_no_crash(self):
        data = _wav(1)
        for n in (12, 20, 36, 44, 45):
            with self.subTest(n=n):
                d = mitmagick.media_duration("audio/wav", data[:n])
                self.assertTrue(d is None or isinstance(d, float))

    def test_declared_size_larger_than_data(self):
        """A truncated download: the header claims more than was captured —
        must not crash; any value returned must be finite and non-negative."""
        d = mitmagick.media_duration("audio/wav", _wav(5)[:2000])
        self.assertTrue(d is None or 0 <= d <= 5.0)


@need_media
class MimeHelpers(unittest.TestCase):
    def test_media_kind(self):
        cases = {"image/png": "image", "image/jpeg": "image", "image/gif": "gif",
                 "image/svg+xml": "image", "audio/mpeg": "audio",
                 "audio/ogg": "audio", "video/mp4": "video", "video/webm": "video",
                 "text/html": "", "application/json": "", "": ""}
        for mime, kind in cases.items():
            with self.subTest(mime=mime):
                self.assertEqual(mitmagick.media_kind(mime), kind)

    def test_media_ext(self):
        cases = {"image/png": (".png",), "image/jpeg": (".jpg", ".jpeg"),
                 "image/gif": (".gif",), "image/webp": (".webp",),
                 "image/svg+xml": (".svg",), "audio/mpeg": (".mp3",),
                 "audio/ogg": (".ogg", ".oga"), "audio/wav": (".wav",),
                 "video/mp4": (".mp4",), "video/webm": (".webm",)}
        for mime, exts in cases.items():
            with self.subTest(mime=mime):
                self.assertIn(mitmagick.media_ext(mime), exts)

    def test_media_ext_fallback(self):
        for mime in ("application/x-whatever", "", "nonsense"):
            with self.subTest(mime=mime):
                self.assertEqual(mitmagick.media_ext(mime), ".bin")


@need_media
class WriteTempAndOpen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mitmagick-media-test-")
        p = mock.patch.object(mitmagick, "MEDIA_DIR", Path(self.tmp))
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_write_temp_item(self):
        item = mitmagick.detect_media("", fixture("sample.gif"))[0]
        path = mitmagick.write_temp(item)
        self.assertTrue(os.path.isfile(path))
        self.assertTrue(str(path).endswith(".gif"))
        self.assertEqual(Path(path).read_bytes(), fixture("sample.gif"))
        self.assertTrue(os.path.abspath(path).startswith(os.path.abspath(self.tmp)),
                        "MEDIA_DIR patch not honoured — would litter ~/.mitmagick")

    def test_write_temp_data_mime(self):
        path = mitmagick.write_temp(fixture("sample.wav"), "audio/wav")
        self.assertTrue(str(path).endswith(".wav"))
        self.assertEqual(Path(path).read_bytes(), fixture("sample.wav"))

    def test_write_temp_unknown_mime_bin(self):
        path = mitmagick.write_temp(b"\x00\x01", "application/x-nope")
        self.assertTrue(str(path).endswith(".bin"))

    def test_two_writes_do_not_clobber(self):
        a = mitmagick.write_temp(fixture("sample.png"), "image/png")
        b = mitmagick.write_temp(fixture("sample.gif"), "image/png")
        if a == b:
            self.skipTest("write_temp reuses one path per mime (by design?)")
        self.assertEqual(Path(a).read_bytes(), fixture("sample.png"))


@need_media
class OpenExternal(unittest.TestCase):
    """open_external on Linux and WSL (MitMagick targets Linux + WSL). Every
    launcher is mocked: nothing is opened, and it must never block."""

    PATH = "/home/u/.mitmagick/media/media-1.mp4"
    WINPATH = r"\\wsl.localhost\Ubuntu-24.04\home\u\.mitmagick\media\media-1.mp4"

    def setUp(self):
        self.popen_calls, self.run_calls = [], []
        self.missing = set()          # launcher names that raise FileNotFoundError
        self.wslpath_out = self.WINPATH + "\n"
        self.wslpath_exc = None

        def fake_popen(argv, *a, **kw):
            self.popen_calls.append((list(argv), kw))
            if argv[0] in self.missing:
                raise FileNotFoundError(argv[0])
            return mock.Mock()

        def fake_run(argv, *a, **kw):
            self.run_calls.append((list(argv), kw))
            if self.wslpath_exc:
                raise self.wslpath_exc
            return mock.Mock(returncode=0, stdout=self.wslpath_out, stderr="")

        for name, fn in (("Popen", fake_popen), ("run", fake_run)):
            p = mock.patch.object(mitmagick.subprocess, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(mitmagick.sys, "platform", "linux")
        p.start()
        self.addCleanup(p.stop)

    def wsl(self, on):
        p = mock.patch.object(mitmagick, "_media_is_wsl", return_value=on)
        p.start()
        self.addCleanup(p.stop)

    def launched(self):
        return [argv for argv, _kw in self.popen_calls]

    def test_linux_xdg_open(self):
        self.wsl(False)
        self.assertIs(mitmagick.open_external(self.PATH), True)
        self.assertEqual(self.launched(), [["xdg-open", self.PATH]])
        self.assertEqual(self.run_calls, [])

    def test_wsl_prefers_wslview(self):
        self.wsl(True)
        self.assertIs(mitmagick.open_external(self.PATH), True)
        self.assertEqual(self.launched(), [["wslview", self.PATH]])
        self.assertEqual(self.run_calls, [], "wslpath not needed when wslview works")

    def test_wsl_explorer_with_wslpath_when_no_wslview(self):
        self.wsl(True)
        self.missing = {"wslview"}
        self.assertIs(mitmagick.open_external(self.PATH), True)
        self.assertEqual(self.run_calls[0][0], ["wslpath", "-w", self.PATH])
        self.assertEqual(self.launched()[-1], ["explorer.exe", self.WINPATH],
                         "explorer.exe must get the Windows path, stripped")
        self.assertIn("timeout", self.run_calls[0][1], "wslpath must not hang")

    def test_wsl_wslpath_failure_falls_back_to_raw_path(self):
        self.wsl(True)
        self.missing = {"wslview"}
        self.wslpath_exc = FileNotFoundError("wslpath")
        self.assertIs(mitmagick.open_external(self.PATH), True)
        self.assertEqual(self.launched()[-1], ["explorer.exe", self.PATH])

    def test_wsl_wslpath_empty_output_uses_raw_path(self):
        self.wsl(True)
        self.missing = {"wslview"}
        self.wslpath_out = ""
        mitmagick.open_external(self.PATH)
        self.assertEqual(self.launched()[-1], ["explorer.exe", self.PATH])

    def test_wsl_no_interop_falls_back_to_xdg_open(self):
        """WSL with Windows interop disabled: no wslview, no explorer.exe."""
        self.wsl(True)
        self.missing = {"wslview", "explorer.exe"}
        self.assertIs(mitmagick.open_external(self.PATH), True)
        self.assertEqual(self.launched(), [["wslview", self.PATH],
                                           ["explorer.exe", self.WINPATH],
                                           ["xdg-open", self.PATH]])

    def test_nothing_available_returns_false(self):
        for wsl in (True, False):
            with self.subTest(wsl=wsl):
                self.popen_calls.clear()
                with mock.patch.object(mitmagick, "_media_is_wsl", return_value=wsl):
                    self.missing = {"wslview", "explorer.exe", "xdg-open"}
                    self.assertIs(mitmagick.open_external(self.PATH), False)

    def test_non_blocking_and_detached_stdio(self):
        self.wsl(True)
        mitmagick.open_external(self.PATH)
        for argv, kw in self.popen_calls:
            for stream in ("stdin", "stdout", "stderr"):
                self.assertEqual(kw.get(stream), mitmagick.subprocess.DEVNULL,
                                 f"{argv[0]} {stream} not detached")
        for argv, kw in self.run_calls:
            self.assertLessEqual(kw.get("timeout", 999), 10)

    def test_path_object_accepted(self):
        self.wsl(False)
        self.assertTrue(mitmagick.open_external(Path(self.PATH)))
        self.assertEqual(self.launched(), [["xdg-open", self.PATH]])

    def test_path_with_spaces_is_one_argv_item(self):
        self.wsl(True)
        p = "/tmp/my media/clip one.mp4"
        mitmagick.open_external(p)
        self.assertEqual(self.launched(), [["wslview", p]])


@need_media
class WslDetection(unittest.TestCase):
    def _detect(self, text=None, exc=None):
        fake = mock.Mock()
        if exc:
            fake.return_value.read_text.side_effect = exc
        else:
            fake.return_value.read_text.return_value = text
        with mock.patch.object(mitmagick, "Path", fake):
            out = mitmagick._media_is_wsl()
        fake.assert_called_with("/proc/version")
        return out

    def test_wsl2_kernel(self):
        self.assertTrue(self._detect(
            "Linux version 6.18.33.2-microsoft-standard-WSL2 (root@...)"))

    def test_wsl1_kernel(self):
        self.assertTrue(self._detect("Linux version 4.4.0-19041-Microsoft"))

    def test_plain_linux(self):
        self.assertFalse(self._detect("Linux version 6.8.0-45-generic (buildd@...)"))

    def test_unreadable(self):
        self.assertFalse(self._detect(exc=OSError("no /proc")))


@need_media
class RecordFields(unittest.TestCase):
    def test_media_gives_resp_bytes(self):
        png = fixture("sample.png")
        self.assertEqual(mitmagick.media_record_fields("image/png", png),
                         {"resp_bytes": png})

    def test_non_media_empty(self):
        self.assertEqual(mitmagick.media_record_fields("text/html", b"<p>x</p>"), {})
        self.assertEqual(mitmagick.media_record_fields("", b""), {})

    def test_cap(self):
        self.assertEqual(mitmagick.MEDIA_MAX_BYTES, 25 * 1024 * 1024)
        png = fixture("sample.png")
        with mock.patch.object(mitmagick, "MEDIA_MAX_BYTES", len(png) - 1):
            self.assertEqual(mitmagick.media_record_fields("image/png", png), {})
        with mock.patch.object(mitmagick, "MEDIA_MAX_BYTES", len(png)):
            self.assertEqual(mitmagick.media_record_fields("image/png", png),
                             {"resp_bytes": png})


def media_rec(rec_id=1, data=None, ctype="image/png"):
    data = fixture("sample.png") if data is None else data
    return {"id": rec_id, "source": "proxy", "method": "GET",
            "url": f"https://ex.com/img{rec_id}.png", "status": 200,
            "reason": "OK", "req_headers": {}, "resp_headers": {"Content-Type": ctype},
            "req_head": "GET /img.png HTTP/1.1", "req_body": "",
            "resp_head": f"HTTP/1.1 200 OK\nContent-Type: {ctype}",
            "resp_body": "", "resp_bytes": data,
            "tags": [], "note": "", "flag": ""}


# every byte value — catches any utf-8/latin-1 text coercion along the way
ALL_BYTES = bytes(range(256)) * 4


@need_media
class SessionStoreRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mitmagick-test-")
        self.store = mitmagick.SessionStore(os.path.join(self.tmp, "s.db"))
        self.assertNotEqual(os.path.abspath(self.store.path),
                            os.path.abspath(str(mitmagick.SESSION_DB_FILE)))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.store.close)

    def test_put_load_history_bytes(self):
        for data in (fixture("sample.png"), fixture("sample.mp4"), ALL_BYTES):
            with self.subTest(n=len(data)):
                self.store.clear_history()
                self.store.put_history(media_rec(7, data))
                [rec] = self.store.load_history()
                self.assertIsInstance(rec["resp_bytes"], bytes)
                self.assertEqual(rec["resp_bytes"], data)

    def test_reopen_db(self):
        self.store.put_history(media_rec(1, ALL_BYTES))
        self.store.close()
        other = mitmagick.SessionStore(self.store.path)
        try:
            self.assertEqual(other.load_history()[0]["resp_bytes"], ALL_BYTES)
        finally:
            other.close()

    def test_export_import_json(self):
        self.store.put_history(media_rec(3, ALL_BYTES))
        exported = self.store.export_json()
        text = json.dumps(exported)     # export must be JSON-serialisable
        other = mitmagick.SessionStore(os.path.join(self.tmp, "t.db"))
        try:
            other.import_json(json.loads(text))
            [rec] = other.load_history()
            self.assertEqual(rec["resp_bytes"], ALL_BYTES)
        finally:
            other.close()

    def test_record_without_bytes_unchanged(self):
        rec = media_rec(2)
        del rec["resp_bytes"]
        self.store.put_history(rec)
        [back] = self.store.load_history()
        self.assertNotIn("resp_bytes", back)
        self.assertEqual(back["resp_body"], "")

    def test_user_dict_with_b64_lookalike_key_not_corrupted(self):
        """A plain string field must not be mistaken for an encoded blob."""
        rec = media_rec(4)
        rec["note"] = "__b64__"
        self.store.put_history(rec)
        self.assertEqual(self.store.load_history()[0]["note"], "__b64__")


@need_media
class HarRoundTrip(unittest.TestCase):
    def test_build_har_base64_content(self):
        rec = media_rec(1, fixture("sample.png"))
        har = mitmagick.build_har([rec])
        json.dumps(har)                                  # no raw bytes in HAR
        content = har["log"]["entries"][0]["response"]["content"]
        self.assertEqual(content.get("encoding"), "base64")
        self.assertEqual(base64.b64decode(content["text"]), fixture("sample.png"))
        self.assertEqual(content.get("mimeType"), "image/png")
        self.assertEqual(content.get("size"), len(fixture("sample.png")))

    def test_parse_build_roundtrip(self):
        for name in ("sample.png", "sample.gif", "sample.mp3", "sample.webm"):
            with self.subTest(fixture=name):
                data = fixture(name)
                har = mitmagick.build_har([media_rec(1, data, "application/octet-stream")])
                [rec] = mitmagick.parse_har(json.dumps(har))
                self.assertIsInstance(rec.get("resp_bytes"), bytes)
                self.assertEqual(rec["resp_bytes"], data)

    def test_parse_har_external_base64_image(self):
        """A HAR exported by a browser/ZAP: base64 image content."""
        png = fixture("sample.png")
        har = {"log": {"version": "1.2", "entries": [{
            "request": {"method": "GET", "url": "https://ex.com/a.png", "headers": []},
            "response": {"status": 200, "statusText": "OK",
                         "headers": [{"name": "Content-Type", "value": "image/png"}],
                         "content": {"mimeType": "image/png", "encoding": "base64",
                                     "text": base64.b64encode(png).decode()}}}]}}
        [rec] = mitmagick.parse_har(har)
        self.assertEqual(rec["resp_bytes"], png)

    def test_parse_har_base64_non_media_no_resp_bytes(self):
        har = {"log": {"entries": [{
            "request": {"method": "GET", "url": "https://ex.com/", "headers": []},
            "response": {"status": 200, "headers": [],
                         "content": {"mimeType": "text/html", "encoding": "base64",
                                     "text": base64.b64encode(b"<p>hi</p>").decode()}}}]}}
        [rec] = mitmagick.parse_har(har)
        self.assertNotIn("resp_bytes", rec)

    def test_text_records_unchanged(self):
        rec = media_rec(1)
        del rec["resp_bytes"]
        rec["resp_body"] = "hello"
        content = mitmagick.build_har([rec])["log"]["entries"][0]["response"]["content"]
        self.assertEqual(content["text"], "hello")
        self.assertNotIn("encoding", content)


@need_media
class SiteNodeRoundTrip(unittest.TestCase):
    def test_resp_bytes_roundtrip(self):
        n = mitmagick.SiteNode("https://ex.com/a.gif", "endpoint")
        n.resp_bytes = fixture("sample.gif")
        d = n.to_dict()
        self.assertIsInstance(d.get("resp_bytes_b64"), str)
        back = mitmagick.SiteNode.from_dict(json.loads(json.dumps(d)))
        self.assertEqual(back.resp_bytes, fixture("sample.gif"))

    def test_legacy_dict_without_key(self):
        n = mitmagick.SiteNode("https://ex.com/", "endpoint")
        d = n.to_dict()
        d.pop("resp_bytes_b64", None)
        back = mitmagick.SiteNode.from_dict(d)
        self.assertFalse(getattr(back, "resp_bytes", b""))


@need_media
class ShowMediaSetting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mitmagick-settings-test-")
        sdir = Path(self.tmp)
        for name, val in (("SETTINGS_DIR", sdir),
                          ("SETTINGS_FILE", sdir / "settings.json")):
            p = mock.patch.object(mitmagick, name, val)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.file = sdir / "settings.json"

    def test_default_true(self):
        self.assertIs(mitmagick.DEFAULT_SETTINGS["show_media"], True)
        self.assertIs(mitmagick.load_settings()["show_media"], True)
        self.assertIs(mitmagick.get_show_media(), True)

    def test_set_persists(self):
        mitmagick.set_show_media(False)
        self.assertTrue(self.file.exists(), "set_show_media must persist to SETTINGS_FILE")
        self.assertIs(json.loads(self.file.read_text())["show_media"], False)
        self.assertIs(mitmagick.get_show_media(), False)
        self.assertIs(mitmagick.load_settings()["show_media"], False)
        mitmagick.set_show_media(True)
        self.assertIs(mitmagick.get_show_media(), True)

    def test_set_preserves_other_settings(self):
        s = mitmagick.load_settings()
        s["font_size"] = 13
        s["zz_custom"] = "keep"
        mitmagick.save_settings(s)
        mitmagick.set_show_media(False)
        saved = json.loads(self.file.read_text())
        self.assertEqual(saved.get("zz_custom"), "keep")
        self.assertEqual(saved.get("font_size"), 13)

    def test_old_settings_file_without_key(self):
        self.file.write_text(json.dumps({"font_size": 10}))
        self.assertIs(mitmagick.get_show_media(), True)

    def test_live_settings_dict_updated_and_persisted(self):
        live = mitmagick.load_settings()
        mitmagick.set_show_media(False, live)
        self.assertIs(live["show_media"], False)
        self.assertIs(json.loads(self.file.read_text())["show_media"], False)

    def test_get_reads_live_dict_first(self):
        mitmagick.set_show_media(True)                    # file says True
        self.assertIs(mitmagick.get_show_media({"show_media": False}), False)
        self.assertIs(mitmagick.get_show_media({}), True)   # missing key → default

    def test_syncs_live_app_settings(self):
        """The app's in-memory settings must follow, or its next save reverts it."""
        app = mock.Mock()
        app.settings = mitmagick.load_settings()
        mitmagick.set_live_app(app)
        try:
            mitmagick.set_show_media(False)
            self.assertIs(app.settings["show_media"], False)
            self.assertIs(mitmagick.get_show_media(), False)
            mitmagick.set_show_media(True)
            self.assertIs(app.settings["show_media"], True)
        finally:
            mitmagick.set_live_app(None)

    def test_truthy_coercion(self):
        self.file.write_text(json.dumps({"show_media": 0}))
        self.assertIs(mitmagick.get_show_media(), False)


if __name__ == "__main__":
    unittest.main()
