"""Inline media previews — the pure half (mitmagick/media.py):
media_tool / media_probe / media_preview / media_video_argv / media_audio_argv /
media_preview_file and the MEDIA_PREVIEW_* / MEDIA_VIDEO_MAX_FPS caps.

The fixtures under tests/fixtures/media are tiny stubs, so real media is
generated here with ffmpeg (lavfi testsrc / sine) into a temp dir. Tests that
need ffmpeg skip without it; the missing-tool fallbacks are simulated by
patching media_tool's cache.
"""
import io
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R

try:
    from PIL import Image
except Exception:              # pragma: no cover
    Image = None

FFMPEG = shutil.which('ffmpeg')
need_pil = unittest.skipUnless(Image is not None, 'Pillow not installed')
need_ff = unittest.skipUnless(FFMPEG and shutil.which('ffprobe'),
                              'ffmpeg/ffprobe not installed')

_TMP = None
_FILES = {}


def _gen():
    """Real media samples, generated once per run."""
    global _TMP
    if _TMP is not None or not FFMPEG:
        return
    _TMP = tempfile.mkdtemp(prefix='rc-media-test-')
    specs = {
        'anim.gif': ['-f', 'lavfi', '-i', 'testsrc=size=320x240:rate=10', '-t', '3'],
        'vid.mp4': ['-f', 'lavfi', '-i', 'testsrc=size=640x360:rate=25',
                    '-f', 'lavfi', '-i', 'sine=f=440', '-t', '4',
                    '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-c:a', 'aac',
                    '-shortest'],
        'mute.mp4': ['-f', 'lavfi', '-i', 'testsrc=size=320x240:rate=30', '-t', '2',
                     '-c:v', 'libx264', '-pix_fmt', 'yuv420p'],
        'aud.wav': ['-f', 'lavfi', '-i', 'sine=f=440', '-t', '3'],
        'big.png': ['-f', 'lavfi', '-i', 'testsrc=size=1920x1080', '-frames:v', '1'],
    }
    for name, args in specs.items():
        p = os.path.join(_TMP, name)
        subprocess.run([FFMPEG, '-v', 'error', '-y'] + args + [p], check=True,
                       stdin=subprocess.DEVNULL)
        with open(p, 'rb') as f:
            _FILES[name] = f.read()


def tearDownModule():
    if _TMP:
        shutil.rmtree(_TMP, True)


def item(kind, mime, data):
    return {'kind': kind, 'mime': mime, 'label': mime, 'data': data,
            'source': 'body', 'duration': None}


def png(w, h, color=(255, 0, 0)):
    b = io.BytesIO()
    Image.new('RGB', (w, h), color).save(b, 'PNG')
    return b.getvalue()


def gif(n, size=(40, 30), dur=50):
    b = io.BytesIO()
    fr = [Image.new('RGB', size, (i * 7 % 256, 0, 0)) for i in range(n)]
    fr[0].save(b, 'GIF', save_all=True, append_images=fr[1:], duration=dur, loop=0)
    return b.getvalue()


class NoTools:
    """Context: pretend the given CLI tools are not installed."""

    def __init__(self, *names):
        self.names = names

    def __enter__(self):
        self._saved = dict(R._MEDIA_TOOLS)
        for n in self.names:
            R._MEDIA_TOOLS[n] = None
        return self

    def __exit__(self, *a):
        R._MEDIA_TOOLS.clear()
        R._MEDIA_TOOLS.update(self._saved)


class TestConstantsAndTool(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(R.MEDIA_PREVIEW_MAX, (640, 480))
        self.assertEqual(R.MEDIA_PREVIEW_MAX_FRAMES, 1000)
        self.assertEqual(R.MEDIA_PREVIEW_MAX_PIXELS, 40_000_000)
        self.assertEqual(R.MEDIA_VIDEO_MAX_FPS, 15)

    def test_media_tool_missing_and_cached(self):
        R._MEDIA_TOOLS.pop('definitely-not-a-tool-xyz', None)
        with mock.patch.object(R.shutil, 'which', return_value=None) as w:
            self.assertIsNone(R.media_tool('definitely-not-a-tool-xyz'))
            self.assertIsNone(R.media_tool('definitely-not-a-tool-xyz'))
            self.assertEqual(w.call_count, 1)        # cached
        R._MEDIA_TOOLS.pop('definitely-not-a-tool-xyz', None)

    @need_ff
    def test_media_tool_found(self):
        self.assertTrue(os.path.isabs(R.media_tool('ffmpeg')))


class TestArgv(unittest.TestCase):
    def test_video_argv(self):
        with mock.patch.dict(R._MEDIA_TOOLS, {'ffmpeg': '/x/ffmpeg'}):
            a = R.media_video_argv('/t/v.mp4', 2.5, (320, 180), 15)
        self.assertEqual(a[0], '/x/ffmpeg')
        self.assertEqual(a[a.index('-ss') + 1], '2.500')
        self.assertLess(a.index('-ss'), a.index('-i'))        # fast input seek
        self.assertEqual(a[a.index('-i') + 1], '/t/v.mp4')
        self.assertIn('fps=15,scale=320:180', a)
        self.assertEqual(a[a.index('-pix_fmt') + 1], 'rgb24')
        self.assertEqual(a[a.index('-f') + 1], 'rawvideo')
        self.assertIn('-an', a)
        self.assertEqual(a[-1], '-')

    def test_video_argv_negative_pos_clamped(self):
        with mock.patch.dict(R._MEDIA_TOOLS, {'ffmpeg': '/x/ffmpeg'}):
            a = R.media_video_argv('/t/v.mp4', -3, (2, 2), 10)
        self.assertEqual(a[a.index('-ss') + 1], '0.000')

    def test_audio_argv(self):
        with mock.patch.dict(R._MEDIA_TOOLS, {'ffplay': '/x/ffplay'}):
            a = R.media_audio_argv('/t/a.wav', 7)
        self.assertEqual(a[0], '/x/ffplay')
        for flag in ('-nodisp', '-autoexit', '-vn'):
            self.assertIn(flag, a)
        self.assertEqual(a[a.index('-ss') + 1], '7.000')
        self.assertEqual(a[-1], '/t/a.wav')

    def test_argv_none_without_tools(self):
        with NoTools('ffmpeg', 'ffplay'):
            self.assertIsNone(R.media_video_argv('/t/v.mp4', 0, (2, 2), 10))
            self.assertIsNone(R.media_audio_argv('/t/a.wav', 0))


class TestPreviewFile(unittest.TestCase):
    def test_writes_bytes_with_ext(self):
        p = R.media_preview_file(item('image', 'image/png', b'\x89PNGxyz'))
        try:
            self.assertTrue(p.endswith('.png'))
            with open(p, 'rb') as f:
                self.assertEqual(f.read(), b'\x89PNGxyz')
        finally:
            os.unlink(p)

    def test_recreates_dir_if_removed(self):
        p = R.media_preview_file(item('image', 'image/png', b'a'))
        shutil.rmtree(os.path.dirname(p))
        p2 = R.media_preview_file(item('image', 'image/png', b'b'))
        self.assertTrue(os.path.isfile(p2))
        os.unlink(p2)


@need_ff
class TestProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _gen()

    def _probe(self, name):
        return R.media_probe(os.path.join(_TMP, name))

    def test_video_with_audio(self):
        p = self._probe('vid.mp4')
        self.assertTrue(p['has_video'])
        self.assertTrue(p['has_audio'])
        self.assertEqual((p['width'], p['height']), (640, 360))
        self.assertAlmostEqual(p['fps'], 25, delta=0.5)
        self.assertAlmostEqual(p['duration'], 4, delta=0.3)

    def test_mute_video(self):
        p = self._probe('mute.mp4')
        self.assertTrue(p['has_video'])
        self.assertFalse(p['has_audio'])

    def test_audio(self):
        p = self._probe('aud.wav')
        self.assertTrue(p['has_audio'])
        self.assertFalse(p['has_video'])
        self.assertIsNone(p['width'])
        self.assertAlmostEqual(p['duration'], 3, delta=0.1)

    def test_garbage_and_missing(self):
        g = os.path.join(_TMP, 'garbage.bin')
        with open(g, 'wb') as f:
            f.write(os.urandom(4096))
        self.assertEqual(R.media_probe(g), {})
        self.assertEqual(R.media_probe(os.path.join(_TMP, 'nope.mp4')), {})

    def test_no_ffprobe(self):
        with NoTools('ffprobe'):
            self.assertEqual(self._probe('vid.mp4'), {})


@need_pil
class TestPreviewImages(unittest.TestCase):
    def test_still_png(self):
        p = R.media_preview(item('image', 'image/png', png(100, 50)))
        self.assertEqual(p['type'], 'image')
        self.assertEqual(len(p['frames']), 1)
        self.assertEqual(p['size'], (100, 50))
        self.assertEqual(p['frames'][0].mode, 'RGBA')
        self.assertIsNone(p['path'])

    def test_big_image_fits_default_box(self):
        p = R.media_preview(item('image', 'image/png', png(1920, 1080)))
        w, h = p['frames'][0].size
        self.assertLessEqual(w, 640)
        self.assertLessEqual(h, 480)
        self.assertEqual(p['size'], (1920, 1080))         # native size kept

    def test_custom_box(self):
        p = R.media_preview(item('image', 'image/png', png(1000, 1000)), (480, 270))
        self.assertLessEqual(max(p['frames'][0].size), 270)

    def test_small_image_not_upscaled(self):
        p = R.media_preview(item('image', 'image/png', png(16, 16)))
        self.assertEqual(p['frames'][0].size, (16, 16))

    def test_huge_jpeg_uses_draft(self):
        b = io.BytesIO()
        Image.new('RGB', (6000, 4000), (0, 128, 0)).save(b, 'JPEG')
        t = time.monotonic()
        p = R.media_preview(item('image', 'image/jpeg', b.getvalue()))
        self.assertLess(time.monotonic() - t, 5)
        self.assertEqual(p['size'], (6000, 4000))
        self.assertLessEqual(p['frames'][0].size[0], 640)

    def test_animated_gif(self):
        p = R.media_preview(item('gif', 'image/gif', gif(12, dur=80)))
        self.assertEqual(p['type'], 'anim')
        self.assertEqual(len(p['frames']), 12)
        self.assertEqual(p['durations'], [80] * 12)
        self.assertAlmostEqual(p['duration'], 0.96)

    def test_gif_zero_duration_floor(self):
        p = R.media_preview(item('gif', 'image/gif', gif(3, dur=0)))
        self.assertTrue(all(d >= 20 for d in p['durations']))

    def test_single_frame_gif_is_still(self):
        p = R.media_preview(item('gif', 'image/gif', gif(1)))
        self.assertEqual(p['type'], 'image')

    def test_frame_cap(self):
        with mock.patch.object(R, 'MEDIA_PREVIEW_MAX_FRAMES', 5):
            p = R.media_preview(item('gif', 'image/gif', gif(20)))
        self.assertEqual(len(p['frames']), 5)

    def test_pixel_budget(self):
        # 40x30 frames = 1200 px each; a 5000 px budget keeps 4
        with mock.patch.object(R, 'MEDIA_PREVIEW_MAX_PIXELS', 5000):
            p = R.media_preview(item('gif', 'image/gif', gif(20)))
        self.assertEqual(len(p['frames']), 4)

    def test_pixel_budget_keeps_first_frame(self):
        with mock.patch.object(R, 'MEDIA_PREVIEW_MAX_PIXELS', 1):
            p = R.media_preview(item('gif', 'image/gif', gif(5)))
        self.assertEqual(len(p['frames']), 1)

    def test_bomb_guard_skips_decode(self):
        b = io.BytesIO()
        Image.new('RGB', (10000, 8000)).save(b, 'PNG', compress_level=1)
        t = time.monotonic()
        self.assertIsNone(R.media_preview(item('image', 'image/png', b.getvalue())))
        self.assertLess(time.monotonic() - t, 0.5)          # never decoded

    def test_bomb_guard_threshold(self):
        with mock.patch.object(R, 'MEDIA_PREVIEW_MAX_SOURCE_PIXELS', 100 * 100):
            self.assertIsNotNone(R.media_preview(item('image', 'image/png', png(100, 100))))
            self.assertIsNone(R.media_preview(item('image', 'image/png', png(101, 100))))

    def test_corrupt_image(self):
        with NoTools('ffmpeg'):
            self.assertIsNone(R.media_preview(
                item('image', 'image/png', b'\x89PNG\r\n\x1a\n' + os.urandom(500))))

    def test_truncated_png(self):
        data = png(300, 300)[:200]
        with NoTools('ffmpeg'):
            p = R.media_preview(item('image', 'image/png', data))
        self.assertTrue(p is None or p['type'] == 'image')

    def test_empty_data(self):
        self.assertIsNone(R.media_preview(item('image', 'image/png', b'')))
        self.assertIsNone(R.media_preview(item('image', 'image/png', None)))

    def test_no_pillow(self):
        import builtins
        real = builtins.__import__

        def imp(name, *a, **k):
            if name == 'PIL' or name.startswith('PIL.'):
                raise ImportError(name)
            return real(name, *a, **k)
        with mock.patch.object(builtins, '__import__', imp):
            self.assertIsNone(R.media_preview(item('image', 'image/png', png(4, 4))))

    def test_unknown_kind(self):
        self.assertIsNone(R.media_preview(item('font', 'font/woff2', b'abc')))

    @need_ff
    def test_svg(self):
        svg = (b'<svg xmlns="http://www.w3.org/2000/svg" width="20" height="10">'
               b'<rect width="20" height="10" fill="red"/></svg>')
        p = R.media_preview(item('image', 'image/svg+xml', svg))
        self.assertIsNotNone(p)
        self.assertEqual(p['type'], 'image')
        self.assertGreaterEqual(max(p['frames'][0].size), 20)


@need_pil
@need_ff
class TestPreviewAV(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _gen()

    def tearDown(self):
        for p in getattr(self, '_paths', []):
            if p and os.path.exists(p):
                os.unlink(p)

    def _prev(self, kind, mime, name, box=R.MEDIA_PREVIEW_MAX):
        p = R.media_preview(item(kind, mime, _FILES[name]), box)
        self._paths = getattr(self, '_paths', []) + [p and p.get('path')]
        return p

    def test_video(self):
        p = self._prev('video', 'video/mp4', 'vid.mp4')
        self.assertEqual(p['type'], 'video')
        self.assertEqual(len(p['frames']), 1)
        self.assertLessEqual(p['frames'][0].size[0], 640)
        self.assertEqual(p['size'], (640, 360))
        self.assertTrue(p['has_audio'])
        self.assertEqual(p['fps'], 15)                     # 25 capped to 15
        self.assertAlmostEqual(p['duration'], 4, delta=0.3)
        self.assertTrue(os.path.isfile(p['path']))

    def test_video_poster_fits_multi_box(self):
        p = self._prev('video', 'video/mp4', 'vid.mp4', (480, 270))
        w, h = p['frames'][0].size
        self.assertLessEqual(w, 480)
        self.assertLessEqual(h, 270)

    def test_mute_video(self):
        p = self._prev('video', 'video/mp4', 'mute.mp4')
        self.assertFalse(p['has_audio'])
        self.assertEqual(p['fps'], 15)

    def test_audio_waveform(self):
        p = self._prev('audio', 'audio/wav', 'aud.wav')
        self.assertEqual(p['type'], 'audio')
        self.assertEqual(len(p['frames']), 1)
        self.assertTrue(p['has_audio'])
        self.assertAlmostEqual(p['duration'], 3, delta=0.1)

    def test_real_gif_animation(self):
        p = self._prev('gif', 'image/gif', 'anim.gif')
        self.assertEqual(p['type'], 'anim')
        self.assertEqual(len(p['frames']), 30)
        self.assertAlmostEqual(p['duration'], 3, delta=0.1)

    def test_temp_files_removed_after_decode(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"/>'
        R.media_preview(item('image', 'image/svg+xml', svg))
        R.media_preview(item('video', 'video/mp4', b'\0\0\0\x18ftypmp42' + os.urandom(999)))
        d = R._media_tmp_dir
        self.assertEqual(os.listdir(d) if d and os.path.isdir(d) else [], [])

    def test_no_ffmpeg_video_and_audio(self):
        with NoTools('ffmpeg'):
            self.assertIsNone(self._prev('video', 'video/mp4', 'vid.mp4'))
            self.assertIsNone(self._prev('audio', 'audio/wav', 'aud.wav'))

    def test_no_ffmpeg_gif_still_works(self):
        with NoTools('ffmpeg', 'ffprobe', 'ffplay'):
            p = self._prev('gif', 'image/gif', 'anim.gif')
        self.assertEqual(p['type'], 'anim')

    def test_no_ffprobe_video_falls_back(self):
        with NoTools('ffprobe'):
            p = self._prev('video', 'video/mp4', 'vid.mp4')
        self.assertEqual(p['type'], 'video')
        self.assertEqual(p['fps'], R.MEDIA_VIDEO_MAX_FPS)

    def test_corrupt_video(self):
        t = time.monotonic()
        p = R.media_preview(item('video', 'video/mp4',
                                 b'\x00\x00\x00\x18ftypmp42' + os.urandom(3000)))
        self.assertIsNone(p)
        self.assertLess(time.monotonic() - t, 25)

    def test_truncated_video(self):
        p = R.media_preview(item('video', 'video/mp4', _FILES['vid.mp4'][:5000]))
        self.assertIsNone(p)


if __name__ == '__main__':
    unittest.main()
