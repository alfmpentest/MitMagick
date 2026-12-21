"""Response Body media view — the Tk half (mitmagick/helpers.py MediaView +
_MediaPlayer, _preview_key / _preview_cache_put / _fmt_secs).

Drives a real MediaView over a body box built like dialogs.py's cell()
(Text95 + scrollbar packed in a wrap frame). Needs a display (run under
`xvfb-run -a`); skipped otherwise. Real media is generated with ffmpeg.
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

from _tk import tk, root as _tk_root, settle, settings_stamp

_SETTINGS0 = settings_stamp()

_root = _tk_root()
if _root is not None:
    _root.deiconify()
    _root.geometry('800x700')

try:
    from PIL import Image
except Exception:              # pragma: no cover
    Image = None

FFMPEG = shutil.which('ffmpeg')
need_tk = unittest.skipUnless(_root is not None and Image is not None,
                              'needs a display and Pillow')
need_ff = unittest.skipUnless(FFMPEG and shutil.which('ffprobe'), 'needs ffmpeg')

_TMP = tempfile.mkdtemp(prefix='rc-mview-test-')
_FILES = {}


def media(name):
    if name not in _FILES:
        specs = {
            'anim.gif': ['-f', 'lavfi', '-i', 'testsrc=size=160x120:rate=10', '-t', '1'],
            'vid.mp4': ['-f', 'lavfi', '-i', 'testsrc=size=320x240:rate=25',
                        '-f', 'lavfi', '-i', 'sine=f=440', '-t', '20',
                        '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-c:a', 'aac',
                        '-shortest'],
            'aud.wav': ['-f', 'lavfi', '-i', 'sine=f=440', '-t', '20'],
        }
        p = os.path.join(_TMP, name)
        subprocess.run([FFMPEG, '-v', 'error', '-y'] + specs[name] + [p],
                       check=True, stdin=subprocess.DEVNULL)
        with open(p, 'rb') as f:
            _FILES[name] = f.read()
    return _FILES[name]


def png(w, h):
    b = io.BytesIO()
    Image.new('RGB', (w, h), (0, 0, 255)).save(b, 'PNG')
    return b.getvalue()




def _check_settings_untouched():
    if settings_stamp() != _SETTINGS0:
        raise AssertionError('~/.mitmagick/settings.json was modified by %s' % __name__)


def tearDownModule():
    _check_settings_untouched()
    shutil.rmtree(_TMP, True)


def pump(cond=lambda: False, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        _root.update()
        if cond():
            return True
        time.sleep(0.02)
    return cond()


def children_named(*names):
    """PIDs of live (non-zombie) child processes of this test with one of `names`."""
    out = []
    for n in names:
        r = subprocess.run(['pgrep', '-P', str(os.getpid()), '-x', n],
                           stdout=subprocess.PIPE, text=True)
        for pid in r.stdout.split():
            try:
                with open('/proc/%s/stat' % pid) as f:
                    if f.read().split(')')[-1].split()[0] != 'Z':
                        out.append(int(pid))
            except OSError:
                pass
    return out


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


@need_tk
class Base(unittest.TestCase):
    def setUp(self):
        self._show = True
        self._p = [mock.patch.object(R, 'get_show_media', lambda: self._show,
                                     create=True),
                   mock.patch.object(R, 'set_show_media',
                                     lambda on: setattr(self, '_show', on),
                                     create=True)]
        for p in self._p:
            p.start()
        R._PREVIEW_CACHE.clear()
        self.top = tk.Frame(_root, width=780, height=650)
        self.top.pack(fill='both', expand=True)
        self.top.pack_propagate(False)
        self.head = R.Text95(self.top, height=3)
        self.head.pack(fill='x')
        self.wrap = tk.Frame(self.top)
        self.wrap.pack(fill='both', expand=True)
        self.txt = R.Text95(self.wrap, height=6)
        sb = tk.Scrollbar(self.wrap, orient='vertical', command=self.txt.yview)
        self.txt.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        R.attach_syntax(self.txt, 'body', head=self.head)      # as dialogs.py does, first
        self.view = R.attach_media_view(self.txt, self.head)
        pump(timeout=0.2)

    def tearDown(self):
        self.top.destroy()
        self.view = self.top = None
        pump(timeout=0.1)
        settle()
        for p in self._p:
            p.stop()

    def show(self, data, ctype, text='LINE ONE OF THE BODY\nline two'):
        self.head.set_content('HTTP/1.1 200 OK\nContent-Type: %s\n' % ctype)
        R.set_media_bytes(self.txt, data)
        self.txt.set_content(text)
        pump(timeout=0.1)

    def wait_previews(self, timeout=20):
        ok = pump(lambda: all(p is not R._PREVIEW_LOADING
                              for p in self.view._previews), timeout)
        pump(timeout=0.1)
        return ok

    def player(self, i=0):
        self.assertTrue(self.view._players, 'no player built')
        return self.view._players[i]


class TestNoStripe(Base):
    """No stripe/buttons above the box: Show media (Options ▾, global) is the
    only switch. OFF → MediaView hidden, byte-faithful text; ON → cards."""

    def set_media(self, on):
        if R.show_media_enabled() != on:
            R.toggle_show_media()
        pump(timeout=0.1)

    def assert_nothing_above(self):
        self.assertEqual(self.wrap.pack_slaves()[0], self.txt)
        self.assertEqual(len(self.wrap.pack_slaves()), 2)          # text + scrollbar
        self.assertEqual(self.txt.winfo_y(), 0)

    def test_media_on_cards_no_bar(self):
        self.show(png(50, 50), 'image/png')
        self.assertTrue(self.view._shown)
        self.assert_nothing_above()
        self.assertEqual(self.view.winfo_manager(), 'place')
        self.assertEqual(self.view.winfo_y(), 0)
        texts = [w.cget('text') for w in walk(self.view) if 'text' in w.keys()]
        self.assertNotIn('Raw text', texts)
        self.assertFalse([t for t in texts if 'Media' in str(t) and 'Save' not in str(t)
                          and t.startswith('▣ M')])

    def test_media_off_hidden_byte_faithful_text(self):
        data = png(50, 50)
        self.set_media(False)
        self.head.set_content('HTTP/1.1 200 OK\nContent-Type: image/png\n')
        R.fill_body(self.txt, data, {'Content-Type': 'image/png'})
        pump(timeout=0.1)
        self.assertFalse(self.view._shown)
        self.assertEqual(self.view.winfo_manager(), '')
        self.assert_nothing_above()
        self.assertEqual(len(self.txt.get('1.0', 'end-1c')), len(data))
        self.assertEqual(R.read_body(self.txt), data)
        self.assertEqual(self.txt.get('1.0', '1.4'), '\x89PNG')

    def test_toggle_repeatedly_does_not_stack(self):
        self.show(png(50, 50), 'image/png')
        n0 = len(self.wrap.winfo_children())
        for _ in range(15):
            self.set_media(False)
            self.set_media(True)
        self.assertEqual(len(self.wrap.winfo_children()), n0)
        self.assertTrue(self.view._shown)
        self.assert_nothing_above()

    def test_text_response_no_view(self):
        self.show(None, 'text/html', '<html>hi</html>')
        self.assertFalse(self.view._shown)
        self.assert_nothing_above()


class TestCards(Base):
    def _card_parts(self):
        card = self.view._inner.winfo_children()[0]
        return card.pack_slaves()

    def test_still_image_preview_only(self):
        self.show(png(200, 100), 'image/png')
        self.assertTrue(self.wait_previews())
        title, facts, slot, btns = self._card_parts()
        self.assertIn('Dimensions: 200×100', facts.cget('text'))
        imgs = [w for w in slot.winfo_children() if isinstance(w, tk.Label)
                and str(w.cget('image'))]
        self.assertEqual(len(imgs), 1)
        self.assertFalse([w for w in walk(slot) if isinstance(w, tk.Canvas)],
                         'still image must not get player controls')
        texts = [w.cget('text') for w in walk(btns) if 'text' in w.keys()]
        self.assertIn('▶ Open', texts)
        self.assertIn('Save as…', texts)

    def test_data_uri_card_order(self):
        import base64
        uri = 'data:image/png;base64,' + base64.b64encode(png(30, 30)).decode()
        self.show(None, 'text/html', '<img src="%s">' % uri)
        self.assertTrue(self.view._shown)
        self.assertTrue(self.wait_previews())
        title, facts, slot, btns = self._card_parts()
        self.assertTrue(facts.cget('text').rstrip().endswith(
            'Source: embedded data: URI'))
        self.assertLess(facts.winfo_y(), slot.winfo_y())
        self.assertLessEqual(slot.winfo_y() + slot.winfo_height(), btns.winfo_y())
        self.assertTrue(slot.winfo_children())

    def test_preview_caps_single_and_multi(self):
        self.show(png(1600, 1200), 'image/png')
        self.wait_previews()
        lbl = self.player().lbl
        self.assertLessEqual(lbl.winfo_reqwidth(), 640 + 4)
        self.assertLessEqual(lbl.winfo_reqheight(), 480 + 4)
        import base64
        uri = 'data:image/png;base64,' + base64.b64encode(png(1600, 1200)).decode()
        self.show(None, 'text/html', '<img src="%s"><img src="%s">' % (uri, uri))
        self.wait_previews()
        self.assertEqual(len(self.view._players), 2)
        for p in self.view._players:
            self.assertLessEqual(p.disp[0], 480)
            self.assertLessEqual(p.disp[1], 270)

    def test_corrupt_image_falls_back_to_text_card(self):
        self.show(b'\x89PNG\r\n\x1a\n' + os.urandom(800), 'image/png')
        self.assertTrue(self.wait_previews())
        title, facts, slot, btns = self._card_parts()
        self.assertEqual(slot.winfo_children(), [])
        self.assertIn('Type: image/png', facts.cget('text'))

    def test_huge_media_does_not_block_ui(self):
        slow = lambda it: time.sleep(1.5) or None
        with mock.patch.object(R, 'media_preview', slow):
            t = time.monotonic()
            self.show(png(10, 10), 'image/png')
            self.assertLess(time.monotonic() - t, 0.8)
            title, facts, slot, btns = self._card_parts()
            texts = [w.cget('text') for w in slot.winfo_children()]
            self.assertIn('Loading preview…', texts)
            self.assertTrue(self.wait_previews(5))

    def test_switch_mid_decode_ignores_stale_result(self):
        real = R.media_preview
        with mock.patch.object(R, 'media_preview',
                               lambda it: (time.sleep(0.5), real(it))[1]):
            self.show(png(100, 100), 'image/png')
            self.show(None, 'text/plain', 'plain text now')
            pump(timeout=1.0)
        self.assertFalse(self.view._shown)
        self.assertEqual(self.view.winfo_manager(), '')

    def test_cache_hit_no_redecode(self):
        data = png(40, 40)
        self.show(data, 'image/png')
        self.wait_previews()
        with mock.patch.object(R, 'media_preview',
                               side_effect=AssertionError('re-decoded')):
            self.show(None, 'text/plain', 'x')
            self.show(data, 'image/png')
            self.assertTrue(self.wait_previews(1))
        self.assertTrue(self.view._players)


@need_ff
class TestAnim(Base):
    def test_gif_controls_and_stepping(self):
        self.show(media('anim.gif'), 'image/gif')
        self.assertTrue(self.wait_previews())
        p = self.player()
        self.assertTrue(p.playable)
        n = len(p.frames)
        self.assertEqual(n, 10)
        self.assertEqual(p._time.cget('text'), 'frame 1/%d' % n)
        p.seek(1)
        self.assertEqual(p._time.cget('text'), 'frame 2/%d' % n)
        p.seek(-1)
        p.seek(-1)
        self.assertEqual(p._time.cget('text'), 'frame %d/%d' % (n, n))   # wraps
        p.seek(1)
        self.assertEqual(p._time.cget('text'), 'frame 1/%d' % n)
        texts = [w.cget('text') for w in walk(p._play_btn.master) if 'text' in w.keys()]
        for t in ('■', '◀◀', '▶', '❚❚', '▶▶'):
            self.assertIn(t, texts)

    def test_gif_play_pause_states(self):
        self.show(media('anim.gif'), 'image/gif')
        self.wait_previews()
        p = self.player()
        self.assertEqual(str(p._play_btn.cget('state')), 'normal')
        self.assertEqual(str(p._pause_btn.cget('state')), 'disabled')
        p.play()
        self.assertEqual(str(p._play_btn.cget('state')), 'disabled')
        self.assertEqual(str(p._pause_btn.cget('state')), 'normal')
        pump(timeout=1.5)          # > one loop (1 s): keeps looping
        self.assertTrue(p.playing)
        p.pause()
        frame = p._time.cget('text')
        pump(timeout=0.3)
        self.assertEqual(p._time.cget('text'), frame)
        self.assertEqual(str(p._play_btn.cget('state')), 'normal')
        p.stop()
        self.assertEqual(p._time.cget('text'), 'frame 1/10')

    def test_gif_without_ffmpeg(self):
        saved = dict(R._MEDIA_TOOLS)
        R._MEDIA_TOOLS.update(ffmpeg=None, ffprobe=None, ffplay=None)
        try:
            self.show(media('anim.gif'), 'image/gif')
            self.wait_previews()
            self.assertTrue(self.player().playable)
        finally:
            R._MEDIA_TOOLS.clear()
            R._MEDIA_TOOLS.update(saved)


@need_ff
class TestVideoAudio(Base):
    def tearDown(self):
        super().tearDown()
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 5),
                        'orphan ffmpeg/ffplay after close: %s'
                        % children_named('ffmpeg', 'ffplay'))

    def video(self):
        self.show(media('vid.mp4'), 'video/mp4')
        self.assertTrue(self.wait_previews(30))
        return self.player()

    def test_video_play_pause_seek(self):
        p = self.video()
        self.assertEqual(p.type, 'video')
        self.assertEqual(p._time.cget('text'), '0:00 / 0:20')
        p.play()
        self.assertTrue(children_named('ffmpeg'))
        self.assertTrue(pump(lambda: p._live is not None, 5), 'no frame streamed')
        pump(timeout=1.2)
        p.pause()
        self.assertFalse(p.playing)
        self.assertGreater(p.pos, 0.5)
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3))
        self.assertEqual(str(p._play_btn.cget('state')), 'normal')
        self.assertEqual(str(p._pause_btn.cget('state')), 'disabled')
        pos = p.pos
        p.seek(1)
        self.assertAlmostEqual(p.pos, pos + 5, delta=0.01)
        self.assertFalse(p.playing)
        live = p._live
        self.assertTrue(pump(lambda: p._live is not live, 5),
                        'paused seek did not show the new frame')
        p.seek(-1)
        p.seek(-1)
        self.assertAlmostEqual(p.pos, max(0, pos - 5), delta=0.01)
        p.seek(1); p.seek(1); p.seek(1); p.seek(1); p.seek(1)
        self.assertLessEqual(p.pos, 20.1)            # clamped to duration

    def test_resize_keeps_playback(self):
        p = self.video()
        p.play()
        pump(timeout=1.0)
        for w, h in ((780, 600), (700, 640), (780, 650)):
            self.top.config(width=w, height=h)
            pump(timeout=0.5)
            self.assertIs(self.player(), p, 'resize rebuilt the player')
            self.assertTrue(p.playing, 'resize stopped playback')
        self.assertGreater(p._now(), 1.5)
        p.pause()

    def test_click_seek(self):
        p = self.video()
        w = p.prog.winfo_width()
        p._click_seek(type('E', (), {'x': w // 2})())
        self.assertAlmostEqual(p.pos, p.duration / 2, delta=p.duration * 0.05)
        self.assertEqual(p._time.cget('text'), '0:%02d / 0:20' % int(p.pos))
        p.play()
        pump(timeout=0.3)
        p._click_seek(type('E', (), {'x': w // 4})())
        self.assertTrue(p.playing)                    # seek while playing keeps playing
        self.assertLess(p._now(), p.duration / 2)

    def test_stop_back_to_start(self):
        p = self.video()
        p.play()
        pump(timeout=0.8)
        p.stop()
        self.assertEqual(p.pos, 0.0)
        self.assertEqual(p._time.cget('text'), '0:00 / 0:20')
        self.assertEqual(str(p.lbl.cget('image')), str(p._photo(0)))

    def test_switch_response_mid_playback_kills_procs(self):
        p = self.video()
        p.play()
        self.assertTrue(pump(lambda: children_named('ffmpeg'), 3))
        self.show(None, 'text/plain', 'next response')
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3),
                        children_named('ffmpeg', 'ffplay'))

    def test_media_off_mid_playback_kills_procs(self):
        p = self.video()
        p.play()
        self.assertTrue(pump(lambda: children_named('ffmpeg'), 3))
        with mock.patch.object(R, 'show_media_enabled', lambda: False):
            self.view.refresh()
        self.assertFalse(self.view._shown)
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3))

    def test_show_media_toggle_mid_playback_kills_procs(self):
        p = self.video()
        p.play()
        self.assertTrue(pump(lambda: children_named('ffmpeg'), 3))
        R.toggle_show_media()
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3))

    def test_close_mid_playback_kills_procs(self):
        p = self.video()
        p.play()
        self.assertTrue(pump(lambda: children_named('ffmpeg'), 3))
        self.top.destroy()
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3))
        self.top = tk.Frame(_root)            # for tearDown

    def test_rapid_switching_leaves_no_orphans(self):
        p = self.video()
        for i in range(8):
            with mock.patch.object(R, 'show_media_enabled', lambda: False):
                self.view.refresh()
            self.view.refresh()
            self.wait_previews()
            self.player().play()
            pump(timeout=0.05)
        self.show(None, 'text/plain', 'x')
        self.assertTrue(pump(lambda: not children_named('ffmpeg', 'ffplay'), 3))

    def test_video_without_ffplay_plays_silent(self):
        saved = dict(R._MEDIA_TOOLS)
        R._MEDIA_TOOLS['ffplay'] = None
        try:
            p = self.video()
            self.assertTrue(p.playable)
            p.play()
            self.assertTrue(pump(lambda: p._live is not None, 5))
            self.assertFalse(children_named('ffplay'))
            p.pause()
        finally:
            R._MEDIA_TOOLS.clear()
            R._MEDIA_TOOLS.update(saved)

    def test_audio_waveform_and_controls(self):
        self.show(media('aud.wav'), 'audio/wav')
        self.assertTrue(self.wait_previews(30))
        p = self.player()
        self.assertEqual(p.type, 'audio')
        self.assertTrue(p.playable)
        self.assertIsNotNone(p.lbl)                    # waveform
        p.play()
        pump(timeout=0.5)
        p.pause()
        self.assertGreater(p.pos, 0.2)

    def test_audio_without_ffplay_waveform_only(self):
        saved = dict(R._MEDIA_TOOLS)
        R._MEDIA_TOOLS['ffplay'] = None
        try:
            self.show(media('aud.wav'), 'audio/wav')
            self.wait_previews(30)
            p = self.player()
            self.assertFalse(p.playable)
            self.assertIsNotNone(p.lbl)
            self.assertFalse(hasattr(p, 'prog'))
        finally:
            R._MEDIA_TOOLS.clear()
            R._MEDIA_TOOLS.update(saved)

    def test_video_without_ffmpeg_text_card(self):
        saved = dict(R._MEDIA_TOOLS)
        R._MEDIA_TOOLS.update(ffmpeg=None)
        try:
            self.show(media('vid.mp4'), 'video/mp4')
            self.wait_previews()
            self.assertEqual(self.view._players, [])
            card = self.view._inner.winfo_children()[0]
            self.assertIn('Type: video/mp4', card.pack_slaves()[1].cget('text'))
        finally:
            R._MEDIA_TOOLS.clear()
            R._MEDIA_TOOLS.update(saved)

    def test_video_end_stops(self):
        p = self.video()
        p._jump(p.duration - 0.6)
        p.play()
        self.assertTrue(pump(lambda: not p.playing, 6), 'did not stop at the end')
        self.assertEqual(str(p._play_btn.cget('state')), 'normal')
        p.play()                                       # replay from start
        self.assertLess(p._now(), 1.0)
        p.pause()


class TestHelpers(unittest.TestCase):
    def test_fmt_secs(self):
        self.assertEqual(R._fmt_secs(0), '0:00')
        self.assertEqual(R._fmt_secs(None), '0:00')
        self.assertEqual(R._fmt_secs(-3), '0:00')
        self.assertEqual(R._fmt_secs(65.9), '1:05')
        self.assertEqual(R._fmt_secs(3600), '60:00')

    def test_preview_key(self):
        a = {'mime': 'image/png', 'data': b'abc'}
        self.assertEqual(R._preview_key(a), R._preview_key(dict(a)))
        self.assertNotEqual(R._preview_key(a),
                            R._preview_key({'mime': 'image/png', 'data': b'abd'}))
        self.assertNotEqual(R._preview_key(a),
                            R._preview_key({'mime': 'image/gif', 'data': b'abc'}))
        R._preview_key({'mime': None, 'data': None})
        R._preview_key({'mime': 'x', 'data': bytearray(b'q')})

    def test_cache_lru_and_unlink(self):
        R._PREVIEW_CACHE.clear()
        fd, path = tempfile.mkstemp(dir=_TMP)
        os.close(fd)
        R._preview_cache_put('first', {'path': path})
        for i in range(R._PREVIEW_CACHE_MAX - 1):
            R._preview_cache_put(i, None)
        self.assertTrue(os.path.exists(path))
        R._PREVIEW_CACHE.move_to_end('first')          # touch → survives
        R._preview_cache_put('new', None)
        self.assertIn('first', R._PREVIEW_CACHE)
        for i in range(R._PREVIEW_CACHE_MAX):
            R._preview_cache_put(('x', i), None)
        self.assertNotIn('first', R._PREVIEW_CACHE)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(R._PREVIEW_CACHE), R._PREVIEW_CACHE_MAX)
        R._PREVIEW_CACHE.clear()


if __name__ == '__main__':
    unittest.main()
