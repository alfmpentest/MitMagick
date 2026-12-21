# ── mitmagick/media.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Pure and Tk-free: it carries its own imports, so it also
# works standalone. Names are prefixed `_media_` / `media_` so they cannot clash
# with the other files in the shared namespace.

# ─────────────────────────────────────────────
# Intercepted media — detect image/GIF/audio/video in a response body (by
# Content-Type AND magic bytes) plus embedded data: URIs, and hand them to an
# external viewer. Pillow isn't needed: items carry the raw bytes.
# ─────────────────────────────────────────────
import base64
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import unquote

MEDIA_MAX_BYTES = 25 * 1024 * 1024      # larger bodies are never kept/rendered
MEDIA_DIR = Path.home() / '.mitmagick' / 'media'

# mime → file extension (also the canonical list of mimes we recognise)
_MEDIA_EXT = {
    'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif',
    'image/bmp': '.bmp', 'image/x-icon': '.ico', 'image/vnd.microsoft.icon': '.ico',
    'image/webp': '.webp', 'image/svg+xml': '.svg', 'image/avif': '.avif',
    'image/tiff': '.tif', 'image/apng': '.png',
    'audio/mpeg': '.mp3', 'audio/mp3': '.mp3', 'audio/ogg': '.ogg',
    'audio/opus': '.opus', 'audio/wav': '.wav', 'audio/x-wav': '.wav',
    'audio/wave': '.wav', 'audio/flac': '.flac', 'audio/x-flac': '.flac',
    'audio/aac': '.aac', 'audio/mp4': '.m4a', 'audio/x-m4a': '.m4a',
    'audio/webm': '.weba', 'audio/midi': '.mid',
    'video/mp4': '.mp4', 'video/webm': '.webm', 'video/x-matroska': '.mkv',
    'video/quicktime': '.mov', 'video/x-msvideo': '.avi', 'video/ogg': '.ogv',
    'video/mpeg': '.mpeg', 'video/3gpp': '.3gp',
}

_MEDIA_DATA_URI = re.compile(
    r'data:((?:image|audio|video)/[\w.+-]+)(?:;[\w.+-]+=[\w.+-]+)*;base64,'
    r'([A-Za-z0-9+/=\s]+)', re.I)
# Non-base64 SVG data URIs (very common for CSS icons): percent-encoded
# (`data:image/svg+xml,%3Csvg…`) or literal (`data:image/svg+xml;utf8,<svg…</svg>`).
_MEDIA_SVG_URI = re.compile(
    r'data:image/svg\+xml(?:;(?!base64)[\w.+=-]+)*,'
    r'(<svg.{0,2000000}?</svg>|%3Csvg[^"\')\r\n]*)', re.I | re.S)
# Bodies that are clearly text (an HTML/JSON error page served as image/png…)
_MEDIA_TEXT_HEAD = (b'<!doctype html', b'<html', b'<head', b'<body', b'{', b'[',
                    b'<?php')


def sniff_mime(data) -> str:
    """The media mime type implied by `data`'s magic bytes, or '' if unknown."""
    if not data:
        return ''
    d = bytes(data[:64])
    if d.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'
    if d.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if d.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if d.startswith(b'RIFF') and len(d) >= 12:
        sub = d[8:12]
        if sub == b'WEBP':
            return 'image/webp'
        if sub == b'WAVE':
            return 'audio/wav'
        if sub == b'AVI ':
            return 'video/x-msvideo'
    if d.startswith(b'\x00\x00\x01\x00'):
        return 'image/x-icon'
    if d.startswith((b'II*\x00', b'MM\x00*')):
        return 'image/tiff'
    if d[4:8] == b'ftyp':
        brand = d[8:12]
        if brand in (b'avif', b'avis'):
            return 'image/avif'
        if brand in (b'M4A ', b'M4B ', b'M4P '):
            return 'audio/mp4'
        if brand == b'qt  ':
            return 'video/quicktime'
        if brand.startswith(b'3g'):
            return 'video/3gpp'
        return 'video/mp4'
    if d.startswith(b'\x1aE\xdf\xa3'):
        return 'video/webm' if b'webm' in bytes(data[:4096]) else 'video/x-matroska'
    if d.startswith(b'OggS'):
        head = bytes(data[:256])
        if b'OpusHead' in head:
            return 'audio/opus'
        if b'\x80theora' in head:
            return 'video/ogg'
        return 'audio/ogg'
    if d.startswith(b'fLaC'):
        return 'audio/flac'
    if d.startswith(b'ID3'):
        return 'audio/mpeg'
    if d.startswith(b'MThd'):
        return 'audio/midi'
    if len(d) >= 2 and d[0] == 0xFF and (d[1] & 0xE0) == 0xE0:
        # MPEG audio frame sync: layer bits 01 = Layer III (mp3); 00 = ADTS AAC
        return 'audio/aac' if (d[1] & 0x06) == 0 else 'audio/mpeg'
    if d.startswith(b'\x00\x00\x01\xba') or d.startswith(b'\x00\x00\x01\xb3'):
        return 'video/mpeg'
    if d.startswith(b'BM') and len(d) >= 14 and d[6:10] == b'\x00\x00\x00\x00':
        return 'image/bmp'
    # SVG: text — skip a BOM/whitespace/XML prolog/comments, look for <svg early
    head = bytes(data[:2048]).lstrip(b'\xef\xbb\xbf \t\r\n').lower()
    if head.startswith(b'<svg') or (head.startswith((b'<?xml', b'<!--', b'<!doctype svg'))
                                    and b'<svg' in head):
        return 'image/svg+xml'
    return ''


def media_kind(mime) -> str:
    """'image' | 'gif' | 'audio' | 'video' for a media mime type, else ''."""
    m = (mime or '').split(';')[0].strip().lower()
    if m == 'image/gif':
        return 'gif'
    for k in ('image', 'audio', 'video'):
        if m.startswith(k + '/'):
            return k
    return ''


def media_ext(mime) -> str:
    """The file extension (with dot) for `mime`; '.bin' when unknown."""
    m = (mime or '').split(';')[0].strip().lower()
    if m in _MEDIA_EXT:
        return _MEDIA_EXT[m]
    sub = m.split('/', 1)[1] if '/' in m else ''
    sub = re.sub(r'^x-', '', sub.split('+')[0])
    return ('.' + sub) if media_kind(m) and re.fullmatch(r'[a-z0-9]{1,5}', sub) else '.bin'


def _media_ctype(ctype) -> str:
    return (ctype or '').split(';')[0].strip().lower()


def _media_body(ctype, body_bytes, body_text=None):
    """(mime, bytes) when the response body itself is media, else (None, None).
    Magic bytes win over a wrong Content-Type; a media Content-Type with
    unrecognised bytes is still trusted. Without bytes, a media Content-Type
    recovers them from byte-preserving (latin-1) decoded text."""
    ct = _media_ctype(ctype)
    data = body_bytes
    if isinstance(data, str):
        data = data.encode('latin-1', 'ignore')
    if not data and media_kind(ct) and body_text:
        data = body_text.encode('latin-1', 'ignore')
    if not data:
        return None, None
    sniffed = sniff_mime(data)
    if sniffed:
        return sniffed, bytes(data)
    if media_kind(ct) and not bytes(data[:512]).lstrip(
            b'\xef\xbb\xbf \t\r\n').lower().startswith(_MEDIA_TEXT_HEAD):
        return ct, bytes(data)
    return None, None


def is_media(ctype, body_bytes, body_text=None) -> bool:
    """True when the response body itself is an image/GIF/audio/video."""
    return _media_body(ctype, body_bytes, body_text)[0] is not None


def detect_media(ctype, body_bytes, body_text=None) -> list:
    """Every piece of media in a response: the body itself when it is media,
    plus each embedded data:(image|audio|video)/…;base64 URI in `body_text`
    (or in the body decoded as UTF-8 when no text is given). Each item:
    {kind, mime, label, data: bytes, source: 'body'|'data-uri', duration: None}."""
    out = []
    mime, data = _media_body(ctype, body_bytes, body_text)
    if mime:
        dbg('media in body', cat='media', mime=mime, kind=media_kind(mime),
            bytes=len(data))
        out.append({'kind': media_kind(mime), 'mime': mime,
                    'label': f'{mime} (body)', 'data': data,
                    'source': 'body', 'duration': media_duration(mime, data)})
        if mime != 'image/svg+xml':
            dbg_ok('media detect done (binary body)', cat='media', items=len(out))
            return out              # binary body — no text to scan for URIs
    text = body_text
    if text is None and body_bytes and not mime:
        try:
            text = bytes(body_bytes[:MEDIA_MAX_BYTES]).decode('utf-8', 'ignore')
        except Exception:
            dbg_exc('media detect: body utf-8 decode for uri scan failed',
                    cat='media')
            text = ''
    if not text or 'data:' not in text:
        dbg('media detect done: no data: uris', cat='media', items=len(out))
        return out
    n = 0
    failed = 0
    for m in _MEDIA_DATA_URI.finditer(text):
        try:
            raw = base64.b64decode(re.sub(r'\s', '', m.group(2)))
        except Exception:
            failed += 1
            continue
        if not raw or len(raw) > MEDIA_MAX_BYTES:
            continue
        declared = m.group(1).lower()
        mime = sniff_mime(raw) or declared
        if not media_kind(mime):
            continue
        n += 1
        out.append({'kind': media_kind(mime), 'mime': mime,
                    'label': f'{mime} (data: URI #{n})', 'data': raw,
                    'source': 'data-uri', 'duration': media_duration(mime, raw)})
    if 'svg' in text.lower():
        for m in _MEDIA_SVG_URI.finditer(text):
            raw = unquote(m.group(1)).encode('utf-8', 'replace')
            if not raw or len(raw) > MEDIA_MAX_BYTES:
                continue
            n += 1
            out.append({'kind': 'image', 'mime': 'image/svg+xml',
                        'label': f'image/svg+xml (data: URI #{n})', 'data': raw,
                        'source': 'data-uri', 'duration': None})
    if failed:
        dbg_warn('media detect: some data: uris failed to decode', cat='media',
                 failed=failed)
    dbg_ok('media detect done', cat='media', items=len(out), data_uris=n)
    return out


# ── duration (seconds) for the cheap cases: WAV and MP3 ──
_MEDIA_MP3_BITRATES = {
    (1, 1): (0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
    (1, 2): (0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
    (1, 3): (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
    (2, 1): (0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
    (2, 2): (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
    (2, 3): (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
}
_MEDIA_MP3_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000),
                    0: (11025, 12000, 8000)}


def _media_wav_duration(d):
    pos, byte_rate, data_size = 12, 0, None
    while pos + 8 <= len(d):
        cid, size = d[pos:pos + 4], int.from_bytes(d[pos + 4:pos + 8], 'little')
        if cid == b'fmt ' and size >= 12:
            byte_rate = int.from_bytes(d[pos + 16:pos + 20], 'little')
        elif cid == b'data':
            data_size = min(size, len(d) - pos - 8)
            break
        pos += 8 + size + (size & 1)
    if byte_rate and data_size is not None:
        return data_size / byte_rate
    return None


def _media_mp3_duration(d):
    pos = 0
    if d[:3] == b'ID3' and len(d) >= 10:        # skip the ID3v2 tag (syncsafe size)
        size = ((d[6] & 0x7F) << 21) | ((d[7] & 0x7F) << 14) | \
               ((d[8] & 0x7F) << 7) | (d[9] & 0x7F)
        pos = 10 + size + (10 if d[5] & 0x10 else 0)
    limit = min(len(d) - 4, pos + 65536)
    while pos <= limit:
        if d[pos] == 0xFF and (d[pos + 1] & 0xE0) == 0xE0:
            b1, b2, b3 = d[pos + 1], d[pos + 2], d[pos + 3]
            ver, layer = (b1 >> 3) & 3, 4 - ((b1 >> 1) & 3)
            bi, si = b2 >> 4, (b2 >> 2) & 3
            if ver != 1 and layer != 4 and 0 < bi < 15 and si < 3:
                key = (1 if ver == 3 else 2, layer)
                kbps = _MEDIA_MP3_BITRATES[key][bi]
                rate = _MEDIA_MP3_RATES[ver][si]
                spf = 384 if layer == 1 else (1152 if layer == 2 or ver == 3 else 576)
                if layer == 3:                  # VBR: Xing/Info frame count
                    mono = (b3 >> 6) == 3
                    side = (17 if mono else 32) if ver == 3 else (9 if mono else 17)
                    x = pos + 4 + side
                    if d[x:x + 4] in (b'Xing', b'Info') and \
                            int.from_bytes(d[x + 4:x + 8], 'big') & 1:
                        frames = int.from_bytes(d[x + 8:x + 12], 'big')
                        if frames:
                            return frames * spf / rate
                return (len(d) - pos) * 8 / (kbps * 1000)   # CBR estimate
        pos += 1
    return None


def media_duration(mime, data):
    """Playback length in seconds (rounded to ms) for WAV and MP3; None for
    other formats or unparsable data."""
    try:
        m = (mime or '').lower()
        d = bytes(data or b'')
        if m in ('audio/wav', 'audio/x-wav', 'audio/wave') and d[:4] == b'RIFF':
            secs = _media_wav_duration(d)
        elif m in ('audio/mpeg', 'audio/mp3'):
            secs = _media_mp3_duration(d)
        else:
            return None
        return round(secs, 3) if secs and secs > 0 else None
    except Exception:
        dbg('media duration parse failed', cat='media', mime=(mime or '').lower())
        return None


def media_record_fields(ctype, body_bytes) -> dict:
    """Extra history-record fields for a response: {'resp_bytes': bytes} when
    the body is media and within MEDIA_MAX_BYTES, else {} (text records stay
    lean)."""
    if not body_bytes or not isinstance(body_bytes, (bytes, bytearray)):
        return {}
    if len(body_bytes) > MEDIA_MAX_BYTES:
        return {}
    return {'resp_bytes': bytes(body_bytes)} if is_media(ctype, body_bytes) else {}


def write_temp(item, mime=None) -> str:
    """Write a media item (a detect_media dict, or raw bytes + `mime`) to a file
    under ~/.mitmagick/media (falling back to the system temp dir) and return its
    path."""
    if isinstance(item, dict):
        data, mime = item.get('data') or b'', item.get('mime') or mime
    else:
        data = item or b''
    name = f'media-{uuid.uuid4().hex[:12]}{media_ext(mime)}'
    for d in (Path(MEDIA_DIR), Path(tempfile.gettempdir()) / 'mitmagick-media'):
        try:
            d.mkdir(parents=True, exist_ok=True)
            p = d / name
            p.write_bytes(bytes(data))
            dbg_ok('media written to temp', cat='media', path=str(p),
                   bytes=len(bytes(data)))
            return str(p)
        except Exception:
            dbg_warn('media temp write failed; trying next dir', cat='media',
                     dir=str(d))
            continue
    fd, p = tempfile.mkstemp(suffix=media_ext(mime))
    with os.fdopen(fd, 'wb') as f:
        f.write(bytes(data))
    return p


def _media_is_wsl() -> bool:
    try:
        return 'microsoft' in Path('/proc/version').read_text().lower()
    except Exception:
        dbg('wsl detection: /proc/version unreadable', cat='media')
        return False


def open_external(path) -> bool:
    """Open `path` in the OS default viewer/player without blocking. True when a
    launcher was started."""
    path = str(path)
    kw = {'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL,
          'stdin': subprocess.DEVNULL}
    dbg_info('open external viewer', cat='media', path=path,
             platform=sys.platform)
    try:
        if sys.platform == 'darwin':
            subprocess.Popen(['open', path], **kw)
            dbg_ok('external viewer launched', cat='media', launcher='open')
            return True
        if _media_is_wsl():
            try:
                subprocess.Popen(['wslview', path], **kw)
                dbg_ok('external viewer launched', cat='media', launcher='wslview')
                return True
            except FileNotFoundError:
                dbg('open external: wslview not found, trying explorer.exe',
                    cat='media')
            try:
                win = subprocess.run(['wslpath', '-w', path], capture_output=True,
                                     text=True, timeout=5).stdout.strip() or path
            except Exception:
                dbg_warn('open external: wslpath failed; using raw path',
                         cat='media')
                win = path
            try:
                subprocess.Popen(['explorer.exe', win], **kw)
                dbg_ok('external viewer launched', cat='media',
                       launcher='explorer.exe')
                return True
            except FileNotFoundError:
                dbg('open external: explorer.exe not found, trying xdg-open',
                    cat='media')
        subprocess.Popen(['xdg-open', path], **kw)
        dbg_ok('external viewer launched', cat='media', launcher='xdg-open')
        return True
    except Exception:
        dbg_exc('open external viewer failed', cat='media', path=path)
        return False


# ── JSON-safe bytes (SessionStore / JSON export) ──
def media_pack(obj):
    """Recursively replace bytes values with {'__b64__': '<base64>'} so a record
    can go through json.dumps. Returns a new structure (input untouched)."""
    if isinstance(obj, (bytes, bytearray)):
        return {'__b64__': base64.b64encode(bytes(obj)).decode('ascii')}
    if isinstance(obj, dict):
        return {k: media_pack(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [media_pack(v) for v in obj]
    return obj


def media_unpack(obj):
    """Inverse of media_pack: {'__b64__': s} → bytes, recursively."""
    if isinstance(obj, dict):
        if len(obj) == 1 and '__b64__' in obj:
            try:
                return base64.b64decode(obj['__b64__'])
            except Exception:
                dbg_exc('media unpack: base64 decode of stored bytes failed',
                        cat='media')
                return b''
        return {k: media_unpack(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [media_unpack(v) for v in obj]
    return obj


# ─────────────────────────────────────────────
# Inline previews — decode a detect_media item into something the Response Body
# media cards can show: still/animated images via Pillow; SVG, video posters and
# audio waveforms via the ffmpeg CLI when it is on PATH (ffprobe for duration /
# streams, ffplay for sound). Every tool is optional — a missing one just means
# no preview (the card stays text-only). Blocking: call from a worker thread.
# ─────────────────────────────────────────────
import atexit
import json
import shutil

MEDIA_PREVIEW_MAX = (640, 480)        # decoded preview frames fit inside this box
MEDIA_PREVIEW_MAX_FRAMES = 1000       # animation frame cap…
MEDIA_PREVIEW_MAX_PIXELS = 40_000_000  # …and native-pixel budget across frames
MEDIA_PREVIEW_MAX_SOURCE_PIXELS = 16_000_000  # one frame bigger than this (after
#   JPEG draft) is never decoded — a tiny PNG can claim 10000×8000 (bomb guard)
MEDIA_VIDEO_MAX_FPS = 15              # inline video playback frame-rate cap

_MEDIA_TOOLS = {}
_media_tmp_dir = None


def media_tool(name):
    """Absolute path of the CLI tool `name` (ffmpeg / ffprobe / ffplay /
    rsvg-convert), or None when it isn't installed. Cached."""
    if name not in _MEDIA_TOOLS:
        _MEDIA_TOOLS[name] = shutil.which(name)
    return _MEDIA_TOOLS[name]


def media_preview_missing_tool(item):
    """Why item has no preview when the reason is a tool that isn't installed (a
    short note naming what to install), else None."""
    kind = item.get('kind')
    mime = (item.get('mime') or '').lower()
    if mime == 'image/svg+xml':
        try:
            import cairosvg  # noqa: F401
            return None
        except Exception:
            dbg('svg preview: cairosvg not importable', cat='media')
        if media_tool('rsvg-convert') or media_tool('ffmpeg'):
            return None
        return 'No SVG renderer installed: sudo apt install librsvg2-bin'
    if kind in ('audio', 'video') and not media_tool('ffmpeg'):
        return 'Preview needs ffmpeg: sudo apt install ffmpeg'
    return None


def media_preview_file(item) -> str:
    """Write a media item's bytes to a private temp dir (removed at exit) for the
    ffmpeg tools to read, and return the path."""
    global _media_tmp_dir
    if _media_tmp_dir is None or not os.path.isdir(_media_tmp_dir):
        _media_tmp_dir = tempfile.mkdtemp(prefix='mitmagick-preview-')
        atexit.register(shutil.rmtree, _media_tmp_dir, True)
    fd, p = tempfile.mkstemp(suffix=media_ext(item.get('mime')), dir=_media_tmp_dir)
    with os.fdopen(fd, 'wb') as f:
        f.write(bytes(item.get('data') or b''))
    return p


def media_unlink(path):
    """Remove a media_preview_file temp file (missing/None is fine). Every file
    left over is also removed with the whole temp dir at exit."""
    if path:
        try:
            os.unlink(path)
        except OSError:
            dbg_exc('media temp unlink failed', cat='media', path=str(path))



def _media_run(argv, timeout=20):
    """stdout bytes of a finished CLI run, or None on any failure."""
    tool = os.path.basename(argv[0]) if argv else ''
    dbg('media tool run', cat='media', tool=tool, argc=len(argv))
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=timeout)
    except Exception:
        dbg_warn('media tool run failed', cat='media', tool=tool)
        return None
    if r.returncode == 0 and r.stdout:
        return r.stdout
    dbg_warn('media tool produced no output', cat='media', tool=tool,
             rc=r.returncode, out_len=len(r.stdout or b''))
    return None


def media_probe(path) -> dict:
    """ffprobe facts about a media file: {duration, width, height, fps,
    has_audio, has_video} (missing facts are None/False); {} without ffprobe."""
    exe = media_tool('ffprobe')
    out = exe and _media_run([exe, '-v', 'error', '-print_format', 'json',
                              '-show_streams', '-show_format', str(path)], 15)
    if not out:
        return {}
    try:
        info = json.loads(out)
    except Exception:
        dbg_warn('media probe: ffprobe json parse failed', cat='media')
        return {}
    res = {'duration': None, 'width': None, 'height': None, 'fps': None,
           'has_audio': False, 'has_video': False}
    for s in info.get('streams') or []:
        if s.get('codec_type') == 'audio':
            res['has_audio'] = True
        elif s.get('codec_type') == 'video' and not res['has_video'] and \
                not (s.get('disposition') or {}).get('attached_pic'):
            res['has_video'] = True
            res['width'], res['height'] = s.get('width'), s.get('height')
            try:
                num, den = (s.get('avg_frame_rate') or s.get('r_frame_rate')
                            or '0/1').split('/')
                res['fps'] = float(num) / float(den) if float(den) else None
            except Exception:
                dbg('media probe: fps parse failed', cat='media')
    try:
        res['duration'] = float((info.get('format') or {}).get('duration'))
    except (TypeError, ValueError):
        dbg('media probe: duration unavailable', cat='media')
    return res


def _media_png(argv):
    """Run an ffmpeg command that writes one PNG to stdout → RGBA PIL image."""
    out = _media_run(argv)
    if not out:
        return None
    try:
        from PIL import Image
        import io
        im = Image.open(io.BytesIO(out))
        im.load()
        return im.convert('RGBA')
    except Exception:
        dbg_warn('media: decode of tool png output failed', cat='media')
        return None


def _media_ffmpeg_frame(path, max_size, ss=None):
    """First (or `ss`-second) video/image frame of `path` scaled into max_size."""
    exe = media_tool('ffmpeg')
    if not exe:
        return None
    w, h = max_size
    argv = [exe, '-v', 'error', '-nostdin']
    if ss:
        argv += ['-ss', '%.3f' % ss]
    argv += ['-i', str(path), '-frames:v', '1', '-vf',
             "scale=w='min(iw,%d)':h='min(ih,%d)':force_original_aspect_ratio=decrease"
             % (w, h),
             '-f', 'image2pipe', '-vcodec', 'png', '-']
    return _media_png(argv)


def _media_svg(path, max_size):
    """Rasterise an SVG with the first renderer installed: cairosvg (pip),
    rsvg-convert (apt: librsvg2-bin, which install.sh adds), else ffmpeg's librsvg
    decoder. Tiny icons are re-rendered larger (vector), big ones shrunk to
    max_size. None when no renderer is installed or the SVG is broken."""
    try:
        import cairosvg
        from PIL import Image
        import io
        im = Image.open(io.BytesIO(cairosvg.svg2png(url=str(path))))
        im.load()
        im = im.convert('RGBA')
    except Exception:
        dbg('svg render via cairosvg unavailable; trying rsvg/ffmpeg', cat='media')
        im = None
    rsvg = media_tool('rsvg-convert')
    if im is None and rsvg:
        im = _media_png([rsvg, '-f', 'png', str(path)])
        if im is not None and max(im.size) < 96:
            k = max(1, 96 // max(1, max(im.size)))
            if k > 1:
                im = _media_png([rsvg, '-f', 'png', '-z', str(k), str(path)]) or im
    exe = media_tool('ffmpeg')
    if im is None and exe:
        base = [exe, '-v', 'error', '-nostdin']
        tail = ['-i', str(path), '-frames:v', '1', '-f', 'image2pipe',
                '-vcodec', 'png', '-']
        im = _media_png(base + tail)
        if im is not None and max(im.size) < 96:
            k = max(1, 96 // max(1, max(im.size)))
            if k > 1:
                big = _media_png(base + ['-width', str(im.size[0] * k), '-height',
                                         str(im.size[1] * k)] + tail)
                im = big or im
    if im is not None:
        im.thumbnail(max_size)
    return im


def _media_waveform(path, max_size):
    """An audio waveform picture (ffmpeg showwavespic), or None."""
    exe = media_tool('ffmpeg')
    if not exe:
        return None
    w = max_size[0]
    h = max(40, min(96, max_size[1] // 3))
    return _media_png([exe, '-v', 'error', '-nostdin', '-i', str(path),
                       '-filter_complex',
                       'aformat=channel_layouts=mono,'
                       'showwavespic=s=%dx%d:colors=0x000080' % (w, h),
                       '-frames:v', '1', '-f', 'image2pipe', '-vcodec', 'png', '-'])


def _media_pil_frames(data, max_size):
    """Pillow-decode (all frames of) an image, each fitted into max_size.
    Every frame's NATIVE size is checked before it is decoded: a first frame
    over MEDIA_PREVIEW_MAX_SOURCE_PIXELS → 'too-big'; later frames stop once
    MEDIA_PREVIEW_MAX_PIXELS native pixels are spent.
    → (frames, durations_ms, native (w, h)) | 'too-big' | None."""
    try:
        from PIL import Image, ImageSequence
        import io
        im = Image.open(io.BytesIO(data))
        native = im.size
        if getattr(im, 'format', '') == 'JPEG':
            im.draft('RGB', max_size)        # cheap DCT downscale for huge JPEGs
        if im.size[0] * im.size[1] > MEDIA_PREVIEW_MAX_SOURCE_PIXELS:
            return 'too-big'
        frames, durs, budget = [], [], MEDIA_PREVIEW_MAX_PIXELS
        for fr in ImageSequence.Iterator(im):
            budget -= fr.size[0] * fr.size[1]       # header size — nothing decoded yet
            if frames and (budget < 0 or len(frames) >= MEDIA_PREVIEW_MAX_FRAMES):
                break
            f = fr.convert('RGBA')
            f.thumbnail(max_size)
            frames.append(f)
            durs.append(max(20, int(fr.info.get('duration') or 100)))
        return (frames, durs, native) if frames else None
    except Exception:
        dbg_warn('media: pillow frame decode failed', cat='media')
        return None


def media_preview(item, max_size=MEDIA_PREVIEW_MAX):
    """Decode a detect_media item for an inline preview. Returns None when no
    preview is possible, else a dict:
      type      'image' (still) | 'anim' (multi-frame image) | 'video' | 'audio'
      frames    [RGBA PIL images] — the still / every animation frame / the video
                poster / the audio waveform (may be [] for audio)
      durations per-frame ms (animations)
      duration  seconds or None;  path  temp file (video/audio) or None
      has_audio, fps (video), size (native w, h when known, else None)."""
    try:
        from PIL import Image  # noqa: F401  — the UI needs Pillow for any preview
    except Exception:
        dbg_warn('media preview skipped: pillow unavailable', cat='media')
        return None
    kind = item.get('kind')
    mime = (item.get('mime') or '').lower()
    data = bytes(item.get('data') or b'')
    if not data:
        return None
    dbg('media preview: start', cat='media', kind=kind, mime=mime, bytes=len(data))
    res = {'type': None, 'frames': [], 'durations': [], 'duration': None,
           'path': None, 'has_audio': False, 'fps': None, 'size': None}
    if kind in ('image', 'gif'):
        if mime == 'image/svg+xml':
            path = media_preview_file(item)
            im = _media_svg(path, max_size)
            media_unlink(path)
            dec = ([im], [0], im.size) if im is not None else None
        else:
            dec = _media_pil_frames(data, max_size)
            if dec == 'too-big':
                return None
            if dec is None:                       # e.g. AVIF without the plugin
                path = media_preview_file(item)
                im = _media_ffmpeg_frame(path, max_size)
                media_unlink(path)
                dec = ([im], [0], im.size) if im is not None else None
        if dec is None:
            return None
        res['frames'], res['durations'], res['size'] = dec
        if len(dec[0]) > 1:
            res['type'] = 'anim'
            res['duration'] = sum(dec[1]) / 1000.0
        else:
            res['type'] = 'image'
        return res
    if kind not in ('audio', 'video') or not media_tool('ffmpeg'):
        return None
    path = media_preview_file(item)
    try:
        res = _media_av_preview(item, path, res, max_size)
    except Exception:
        dbg_exc('media av preview failed', cat='media', kind=kind)
        res = None
    if res is None:
        media_unlink(path)
    return res


def _media_av_preview(item, path, res, max_size):
    """media_preview for audio/video already written to `path`; None = no preview
    (the caller then removes the file)."""
    kind = item.get('kind')
    info = media_probe(path)
    res['path'] = path
    res['duration'] = info.get('duration') or item.get('duration')
    res['has_audio'] = info.get('has_audio', kind == 'audio')
    if kind == 'video' or info.get('has_video'):
        poster = _media_ffmpeg_frame(path, max_size)
        if poster is None:
            return None
        res['type'] = 'video'
        res['frames'] = [poster]
        res['fps'] = min(MEDIA_VIDEO_MAX_FPS, info.get('fps') or MEDIA_VIDEO_MAX_FPS)
        if info.get('width') and info.get('height'):
            res['size'] = (info['width'], info['height'])
        return res
    res['type'] = 'audio'
    wave = _media_waveform(path, max_size)
    res['frames'] = [wave] if wave is not None else []
    return res


def media_video_argv(path, pos, size, fps):
    """ffmpeg argv streaming `path`'s video from `pos` seconds as raw RGB24
    frames of exactly `size` (w, h) at `fps` to stdout, or None without ffmpeg."""
    exe = media_tool('ffmpeg')
    if not exe:
        return None
    w, h = size
    return [exe, '-v', 'error', '-nostdin', '-ss', '%.3f' % max(0.0, pos),
            '-i', str(path), '-an', '-sn',
            '-vf', 'fps=%g,scale=%d:%d' % (fps, w, h),
            '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-']


def media_audio_argv(path, pos):
    """ffplay argv playing `path`'s sound (no window) from `pos` seconds, or None
    without ffplay."""
    exe = media_tool('ffplay')
    if not exe:
        return None
    return [exe, '-nodisp', '-autoexit', '-vn', '-loglevel', 'quiet',
            '-ss', '%.3f' % max(0.0, pos), str(path)]


# ─────────────────────────────────────────────
# Byte-faithful body text — what a body box shows for raw body bytes. Valid
# UTF-8 (or text in its declared charset) shows as text; anything else maps
# 1 byte → 1 char (latin-1), like a proxy's raw tab. body_bytes() is the exact
# inverse. Tk's Text truncates at NUL, so boxes additionally show C0 controls as
# Unicode control pictures (body_pictures) — still one char per byte.
# ─────────────────────────────────────────────
BODY_DISPLAY_MAX = 2 * 1024 * 1024    # read-only boxes show at most this many chars

_BODY_TEXTUAL = re.compile(
    r'^(text/|application/(?:[\w.+-]*\+)?(?:json|xml|javascript|ecmascript|'
    r'x-www-form-urlencoded|graphql|ld\+json|x-javascript)\b)', re.I)
# C0 controls except TAB / LF / CR, plus DEL → U+2400… control pictures
_BODY_TO_PIC = {c: 0x2400 + c for c in range(0x20) if c not in (9, 10, 13)}
_BODY_TO_PIC[0x7F] = 0x2421
_BODY_FROM_PIC = {v: k for k, v in _BODY_TO_PIC.items()}


def _body_charset(ctype):
    m = re.search(r'charset\s*=\s*"?([\w.:-]+)', ctype or '', re.I)
    return m.group(1).lower() if m else ''


def body_text(data, ctype='') -> tuple:
    """(text, binary) for raw body bytes. Strict UTF-8 → (text, False); a
    textual Content-Type whose declared charset decodes strictly → (text,
    False); anything else → (latin-1 text, True): every byte one char, nothing
    replaced or dropped."""
    data = bytes(data or b'')
    try:
        return data.decode('utf-8'), False
    except UnicodeDecodeError:
        pass
    cs = _body_charset(ctype)
    if cs and cs not in ('utf-8', 'utf8') and _BODY_TEXTUAL.match(
            (ctype or '').strip()):
        try:
            return data.decode(cs), False
        except (LookupError, UnicodeDecodeError):
            pass
    return data.decode('latin-1'), True


def body_bytes(text, binary, ctype='') -> bytes:
    """Inverse of body_text: the bytes a (possibly edited) body text stands for.
    Binary text maps each char ≤ U+00FF back to its byte; a char typed beyond
    that (an edit) goes in as UTF-8."""
    text = text or ''
    if not binary:
        cs = _body_charset(ctype)
        if cs and cs not in ('utf-8', 'utf8'):
            try:
                return text.encode(cs)
            except (LookupError, UnicodeEncodeError):
                pass
        return text.encode('utf-8', 'surrogatepass')
    try:
        return text.encode('latin-1')
    except UnicodeEncodeError:
        return b''.join(bytes([ord(ch)]) if ord(ch) < 256 else ch.encode('utf-8')
                        for ch in text)


def body_pictures(text) -> str:
    """Show control chars as control pictures (␀ ␁ … ␡), 1:1 — Tk-safe."""
    return (text or '').translate(_BODY_TO_PIC)


def body_unpictures(text) -> str:
    """Inverse of body_pictures."""
    return (text or '').translate(_BODY_FROM_PIC)


def body_size_label(n) -> str:
    for unit in ('B', 'KB', 'MB'):
        if n < 1024 or unit == 'MB':
            return ('%d %s' % (n, unit)) if unit == 'B' else ('%.1f %s' % (n, unit))
        n /= 1024.0
