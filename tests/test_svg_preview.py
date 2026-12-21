"""SVG images get a real preview: cairosvg, else rsvg-convert (librsvg2-bin, which
install.sh installs), else ffmpeg. With none installed the media card says what
to install instead of showing nothing."""
import os
import stat
import sys
import tempfile
import unittest

from _bootstrap import mitmagick as R

SVG = (b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" '
       b'viewBox="0 0 400 120"><rect width="400" height="120" fill="#1A5876"/></svg>')
ITEM = {'kind': 'image', 'mime': 'image/svg+xml', 'data': SVG, 'label': 'shop.svg'}

# Stands in for rsvg-convert: writes a 400x120 PNG to stdout ('-z K' scales).
_STUB = '''#!%s
import io, sys
from PIL import Image
k = int(sys.argv[sys.argv.index('-z') + 1]) if '-z' in sys.argv else 1
buf = io.BytesIO()
Image.new('RGBA', (400 * k, 120 * k), (26, 88, 118, 255)).save(buf, 'PNG')
sys.stdout.buffer.write(buf.getvalue())
''' % sys.executable


class SvgPreviewTest(unittest.TestCase):
    def setUp(self):
        self._tools = dict(R._MEDIA_TOOLS)
        self._cairo = sys.modules.get('cairosvg')
        sys.modules['cairosvg'] = None          # import fails: force the CLI paths

    def tearDown(self):
        R._MEDIA_TOOLS.clear()
        R._MEDIA_TOOLS.update(self._tools)
        if self._cairo is None:
            sys.modules.pop('cairosvg', None)
        else:
            sys.modules['cairosvg'] = self._cairo

    def _stub(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'rsvg-convert')
        with open(p, 'w') as f:
            f.write(_STUB)
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        self.addCleanup(lambda: (os.unlink(p), os.rmdir(d)))
        return p

    def test_rsvg_convert_renders_it_without_ffmpeg(self):
        R._MEDIA_TOOLS.update({'rsvg-convert': self._stub(), 'ffmpeg': None})
        prev = R.media_preview(ITEM, (320, 240))
        self.assertIsNotNone(prev)
        self.assertEqual(prev['type'], 'image')
        self.assertLessEqual(max(prev['size']), 320)
        self.assertIsNone(R.media_preview_missing_tool(ITEM))

    def test_with_no_renderer_the_card_says_what_to_install(self):
        R._MEDIA_TOOLS.update({'rsvg-convert': None, 'ffmpeg': None})
        self.assertIsNone(R.media_preview(ITEM, (320, 240)))
        self.assertIn('librsvg2-bin', R.media_preview_missing_tool(ITEM))

    def test_raster_images_never_get_the_note(self):
        R._MEDIA_TOOLS.update({'rsvg-convert': None, 'ffmpeg': None})
        self.assertIsNone(R.media_preview_missing_tool(
            {'kind': 'image', 'mime': 'image/png', 'data': b'x'}))

    def test_installer_adds_the_renderer(self):
        with open(R.resource_path('install.sh'), encoding='utf-8') as f:
            self.assertIn('librsvg2-bin', f.read())


if __name__ == '__main__':
    unittest.main()
