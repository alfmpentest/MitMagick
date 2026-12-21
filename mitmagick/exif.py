# ── mitmagick/exif.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, Btn, Text95, …) are
# already defined when this runs; this file is NOT meant to import standalone.
#
# A native ExifTool-style metadata workbench: read the magic bytes, every
# JPEG marker / PNG chunk / GIF block, the parsed EXIF (IFD0 + ExifIFD) and the
# embedded comments of an image, show them all, and WRITE editable text fields
# (Comment, and the common EXIF/text tags) back out — the polyglot technique
# (a real image whose Comment metadata carries a payload, saved as e.g.
# `polyglot.php`) done with zero external dependencies: no exiftool, no Pillow.
#
# The engine (every `exif_*` / `_exif_*` function) is pure and Tk-free, so QA
# tests it directly; the MetachangerDialog at the bottom is the Options ▾ ▸ Tools
# popup over it.

import struct as _exif_struct
import zlib as _exif_zlib
import fractions as _exif_fractions
import re as _exif_re


# ─────────────────────────────────────────────
# Engine — format detection + hex view
# ─────────────────────────────────────────────

import collections as _exif_collections

# ── Field registry ──────────────────────────────────────────────────────────
# Every metadata field the engine reads AND writes (and the UI offers), in the
# order they appear in the UI. One source of truth for the engine and the popup.
#   group      — UI tab / section. The tab groups, in order, are
#                'EXIF · Image' (TIFF IFD0) | 'EXIF · Camera' (Exif sub-IFD) |
#                'GPS' | 'XMP' | 'IPTC'. 'Comment' is special: not a tab, it is
#                the single multi-line box shown under the tabs.
#   container  — where the value is stored:
#       'com'  the JPEG COM comment (PNG tEXt 'Comment' / GIF comment); spec None
#       'exif' a TIFF tag; spec = (ifd, tag, enc), ifd in ifd0/exif/gps and enc in
#              ascii/short/long/rational/srational/usercomment/gpslat/gpslon/gpsalt
#       'xmp'  spec = (prefix, localname, kind), kind in text/alt/seq/bag
#       'iptc' spec = (record, dataset)
#   multiline  — shown as the big box under the tabs (Comment only) vs a tab cell.
# The two EXIF tabs split strictly on the TIFF IFD the tag lives in: IFD0 (the
# main image directory) → Image, the Exif sub-IFD (0x8769) → Camera.
_F = _exif_collections.namedtuple('_F', 'name group container spec multiline')

_EXIF_IMAGE = 'EXIF · Image'
_EXIF_CAMERA = 'EXIF · Camera'

_FIELDS = [
    _F('Comment', 'Comment', 'com', None, True),
    # EXIF · Image — IFD0 (text)
    _F('ImageDescription', _EXIF_IMAGE, 'exif', ('ifd0', 0x010E, 'ascii'), False),
    _F('Artist', _EXIF_IMAGE, 'exif', ('ifd0', 0x013B, 'ascii'), False),
    _F('Copyright', _EXIF_IMAGE, 'exif', ('ifd0', 0x8298, 'ascii'), False),
    _F('Software', _EXIF_IMAGE, 'exif', ('ifd0', 0x0131, 'ascii'), False),
    _F('Make', _EXIF_IMAGE, 'exif', ('ifd0', 0x010F, 'ascii'), False),
    _F('Model', _EXIF_IMAGE, 'exif', ('ifd0', 0x0110, 'ascii'), False),
    _F('DateTime', _EXIF_IMAGE, 'exif', ('ifd0', 0x0132, 'ascii'), False),
    _F('DocumentName', _EXIF_IMAGE, 'exif', ('ifd0', 0x010D, 'ascii'), False),
    _F('HostComputer', _EXIF_IMAGE, 'exif', ('ifd0', 0x013C, 'ascii'), False),
    _F('ProcessingSoftware', _EXIF_IMAGE, 'exif', ('ifd0', 0x000B, 'ascii'), False),
    # EXIF · Image — IFD0 (numeric)
    _F('Orientation', _EXIF_IMAGE, 'exif', ('ifd0', 0x0112, 'short'), False),
    _F('Rating', _EXIF_IMAGE, 'exif', ('ifd0', 0x4746, 'short'), False),
    _F('XResolution', _EXIF_IMAGE, 'exif', ('ifd0', 0x011A, 'rational'), False),
    _F('YResolution', _EXIF_IMAGE, 'exif', ('ifd0', 0x011B, 'rational'), False),
    _F('ResolutionUnit', _EXIF_IMAGE, 'exif', ('ifd0', 0x0128, 'short'), False),
    # EXIF · Camera — Exif sub-IFD (free text first, then capture details)
    _F('UserComment', _EXIF_CAMERA, 'exif', ('exif', 0x9286, 'usercomment'), False),
    _F('DateTimeOriginal', _EXIF_CAMERA, 'exif', ('exif', 0x9003, 'ascii'), False),
    _F('CreateDate', _EXIF_CAMERA, 'exif', ('exif', 0x9004, 'ascii'), False),
    _F('OffsetTime', _EXIF_CAMERA, 'exif', ('exif', 0x9010, 'ascii'), False),
    _F('SubSecTime', _EXIF_CAMERA, 'exif', ('exif', 0x9290, 'ascii'), False),
    _F('CameraOwnerName', _EXIF_CAMERA, 'exif', ('exif', 0xA430, 'ascii'), False),
    _F('BodySerialNumber', _EXIF_CAMERA, 'exif', ('exif', 0xA431, 'ascii'), False),
    _F('LensMake', _EXIF_CAMERA, 'exif', ('exif', 0xA433, 'ascii'), False),
    _F('LensModel', _EXIF_CAMERA, 'exif', ('exif', 0xA434, 'ascii'), False),
    _F('LensSerialNumber', _EXIF_CAMERA, 'exif', ('exif', 0xA435, 'ascii'), False),
    _F('ImageUniqueID', _EXIF_CAMERA, 'exif', ('exif', 0xA420, 'ascii'), False),
    # EXIF · Camera — Exif sub-IFD (numeric)
    _F('ExposureTime', _EXIF_CAMERA, 'exif', ('exif', 0x829A, 'rational'), False),
    _F('FNumber', _EXIF_CAMERA, 'exif', ('exif', 0x829D, 'rational'), False),
    _F('ISO', _EXIF_CAMERA, 'exif', ('exif', 0x8827, 'short'), False),
    _F('FocalLength', _EXIF_CAMERA, 'exif', ('exif', 0x920A, 'rational'), False),
    _F('ShutterSpeedValue', _EXIF_CAMERA, 'exif', ('exif', 0x9201, 'srational'), False),
    # GPS
    _F('GPSLatitude', 'GPS', 'exif', ('gps', 0x0002, 'gpslat'), False),
    _F('GPSLongitude', 'GPS', 'exif', ('gps', 0x0004, 'gpslon'), False),
    _F('GPSAltitude', 'GPS', 'exif', ('gps', 0x0006, 'gpsalt'), False),
    # XMP
    _F('Title', 'XMP', 'xmp', ('dc', 'title', 'alt'), False),
    _F('Creator', 'XMP', 'xmp', ('dc', 'creator', 'seq'), False),
    _F('Description', 'XMP', 'xmp', ('dc', 'description', 'alt'), False),
    _F('Subject', 'XMP', 'xmp', ('dc', 'subject', 'bag'), False),
    _F('Rights', 'XMP', 'xmp', ('dc', 'rights', 'alt'), False),
    _F('CreatorTool', 'XMP', 'xmp', ('xmp', 'CreatorTool', 'text'), False),
    _F('Label', 'XMP', 'xmp', ('xmp', 'Label', 'text'), False),
    # IPTC (APP13 / Photoshop IRB)
    _F('By-line', 'IPTC', 'iptc', (2, 80), False),
    _F('Caption', 'IPTC', 'iptc', (2, 120), False),
    _F('Headline', 'IPTC', 'iptc', (2, 105), False),
    _F('Keywords', 'IPTC', 'iptc', (2, 25), False),
    _F('CopyrightNotice', 'IPTC', 'iptc', (2, 116), False),
    _F('City', 'IPTC', 'iptc', (2, 90), False),
    _F('Province-State', 'IPTC', 'iptc', (2, 95), False),
    _F('Country', 'IPTC', 'iptc', (2, 101), False),
    _F('Credit', 'IPTC', 'iptc', (2, 110), False),
    _F('Source', 'IPTC', 'iptc', (2, 115), False),
]

_FIELD_BY_NAME = {f.name: f for f in _FIELDS}
EXIF_FIELDS = [f.name for f in _FIELDS]          # all field names, UI order
_MULTILINE_FIELDS = [f.name for f in _FIELDS if f.multiline]
_GROUPS = [_EXIF_IMAGE, _EXIF_CAMERA, 'GPS', 'XMP', 'IPTC']   # tab order

# XMP namespace URIs by prefix.
_XMP_NS = {'dc': 'http://purl.org/dc/elements/1.1/',
           'xmp': 'http://ns.adobe.com/xap/1.0/'}

# TIFF value types.
_T_BYTE, _T_ASCII, _T_SHORT, _T_LONG, _T_RATIONAL, _T_UNDEF, _T_SRATIONAL = (
    1, 2, 3, 4, 5, 7, 10)
_T_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
_EXIF_SUBIFD = 0x8769
_EXIF_GPSIFD = 0x8825

# id→name map for the read-only EXIF report (superset of the editable tags).
_EXIF_TAG_NAMES = {f.spec[1]: f.name for f in _FIELDS
                   if f.container == 'exif' and f.spec[0] in ('ifd0', 'exif')}
_EXIF_TAG_NAMES.update({
    0x0213: 'YCbCrPositioning', 0x8769: 'ExifIFD', 0x8825: 'GPSInfo',
    0xA002: 'PixelXDimension', 0xA003: 'PixelYDimension',
    0x0100: 'ImageWidth', 0x0101: 'ImageLength'})

# JPEG marker names (second byte of FFxx), for the segment report.
_JPEG_MARKERS = {
    0xC0: 'SOF0 (baseline)', 0xC1: 'SOF1', 0xC2: 'SOF2 (progressive)',
    0xC3: 'SOF3', 0xC4: 'DHT (Huffman table)', 0xC5: 'SOF5', 0xC6: 'SOF6',
    0xC7: 'SOF7', 0xC9: 'SOF9', 0xCA: 'SOF10', 0xCB: 'SOF11', 0xCD: 'SOF13',
    0xCE: 'SOF14', 0xCF: 'SOF15', 0xCC: 'DAC', 0xD8: 'SOI (start of image)',
    0xD9: 'EOI (end of image)', 0xDA: 'SOS (start of scan)',
    0xDB: 'DQT (quantization table)', 0xDC: 'DNL', 0xDD: 'DRI',
    0xE0: 'APP0 (JFIF)', 0xE1: 'APP1 (EXIF / XMP)', 0xE2: 'APP2',
    0xE3: 'APP3', 0xE4: 'APP4', 0xE5: 'APP5', 0xE6: 'APP6', 0xE7: 'APP7',
    0xE8: 'APP8', 0xE9: 'APP9', 0xEA: 'APP10', 0xEB: 'APP11', 0xEC: 'APP12',
    0xED: 'APP13 (Photoshop IRB)', 0xEE: 'APP14 (Adobe)', 0xEF: 'APP15',
    0xFE: 'COM (comment)',
}

_PNG_SIG = b'\x89PNG\r\n\x1a\n'


def exif_format(data):
    """Detect an image container by its magic bytes. Returns (name, mime, ext);
    ('Unknown', 'application/octet-stream', '.bin') for anything unrecognised."""
    if data[:3] == b'\xff\xd8\xff':
        return 'JPEG', 'image/jpeg', '.jpg'
    if data[:8] == _PNG_SIG:
        return 'PNG', 'image/png', '.png'
    if data[:6] in (b'GIF87a', b'GIF89a'):
        return 'GIF', 'image/gif', '.gif'
    if data[:2] == b'BM':
        return 'BMP', 'image/bmp', '.bmp'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'WEBP', 'image/webp', '.webp'
    if data[:4] in (b'II*\x00', b'MM\x00*'):
        return 'TIFF', 'image/tiff', '.tif'
    if data[:4] == b'\x00\x00\x01\x00':
        return 'ICO', 'image/x-icon', '.ico'
    return 'Unknown', 'application/octet-stream', '.bin'


def exif_hexdump(data, limit=512):
    """A classic offset | hex | ASCII dump of the first `limit` bytes; `limit=
    None` dumps the whole file. A trailing line counts any bytes left out."""
    out = []
    chunk = data if limit is None else data[:limit]
    for off in range(0, len(chunk), 16):
        row = chunk[off:off + 16]
        hexs = ' '.join('%02x' % b for b in row)
        hexs = '%-47s' % hexs
        ascii_ = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
        out.append('%08x  %s  %s' % (off, hexs, ascii_))
    if limit is not None and len(data) > limit:
        out.append('… (%d more bytes)' % (len(data) - limit))
    return '\n'.join(out)


def _exif_u16(data, off, le=False):
    return _exif_struct.unpack_from('<H' if le else '>H', data, off)[0]


def _exif_u32(data, off, le=False):
    return _exif_struct.unpack_from('<I' if le else '>I', data, off)[0]


# ── JPEG ────────────────────────────────────────────────────────────────────
def _exif_jpeg_segments(data):
    """Walk a JPEG's marker segments. Returns a list of dicts
    {marker, name, offset, length} up to (and including) SOS; the entropy-coded
    scan and everything after it are not broken down further. Robust to a
    truncated / malformed stream (stops cleanly)."""
    segs = []
    if data[:2] != b'\xff\xd8':
        return segs
    segs.append({'marker': 0xD8, 'name': _JPEG_MARKERS[0xD8],
                 'offset': 0, 'length': 2})
    pos = 2
    n = len(data)
    while pos + 1 < n:
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xFF:              # fill byte, skip
            pos += 1
            continue
        if marker == 0xD9:              # EOI
            segs.append({'marker': 0xD9, 'name': _JPEG_MARKERS[0xD9],
                         'offset': pos, 'length': 2})
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:   # standalone, no length
            segs.append({'marker': marker,
                         'name': _JPEG_MARKERS.get(marker, 'marker %02X' % marker),
                         'offset': pos, 'length': 2})
            pos += 2
            continue
        if pos + 3 >= n:
            break
        length = _exif_u16(data, pos + 2)
        segs.append({'marker': marker,
                     'name': _JPEG_MARKERS.get(marker, 'APP/marker %02X' % marker),
                     'offset': pos, 'length': length + 2})
        if marker == 0xDA:              # SOS — scan data follows, stop walking
            break
        pos += 2 + length
    return segs


def _exif_jpeg_comments(data):
    """Every COM (FF FE) segment's text, decoded leniently (latin-1)."""
    out = []
    for s in _exif_jpeg_segments(data):
        if s['marker'] == 0xFE:
            o = s['offset']
            payload = data[o + 4:o + s['length']]
            out.append(payload.decode('latin-1'))
    return out


def _exif_jpeg_app1_exif(data):
    """The TIFF block inside the first APP1 'Exif\\0\\0' segment, or None."""
    for s in _exif_jpeg_segments(data):
        if s['marker'] == 0xE1:
            o = s['offset']
            payload = data[o + 4:o + s['length']]
            if payload[:6] == b'Exif\x00\x00':
                return payload[6:]
    return None


def _exif_jpeg_xmp(data):
    """The XMP packet (XML) from an APP1 'http://ns.adobe.com/xap/1.0/' segment."""
    tag = b'http://ns.adobe.com/xap/1.0/\x00'
    for s in _exif_jpeg_segments(data):
        if s['marker'] == 0xE1:
            o = s['offset']
            payload = data[o + 4:o + s['length']]
            if payload[:len(tag)] == tag:
                return payload[len(tag):].decode('utf-8', 'replace')
    return None


def _exif_jpeg_dims(data):
    """(width, height) from the first SOFn marker, or (None, None)."""
    for s in _exif_jpeg_segments(data):
        if 0xC0 <= s['marker'] <= 0xCF and s['marker'] not in (0xC4, 0xC8, 0xCC):
            o = s['offset']
            # SOFn payload: len(2) precision(1) height(2) width(2) …
            h = _exif_u16(data, o + 5)
            w = _exif_u16(data, o + 7)
            return w, h
    return None, None


def _exif_jpeg_strip(data, pred):
    """Rebuild the JPEG dropping every pre-scan segment for which
    `pred(marker, payload)` is true (payload = the segment's bytes after the
    2-byte length). Everything from SOS onward is preserved verbatim."""
    out = bytearray(b'\xff\xd8')
    sos_at = None
    for s in _exif_jpeg_segments(data):
        if s['marker'] == 0xD8:
            continue
        if s['marker'] == 0xDA:
            sos_at = s['offset']
            break
        seg = data[s['offset']:s['offset'] + s['length']]
        payload = data[s['offset'] + 4:s['offset'] + s['length']]
        if pred(s['marker'], payload):
            continue
        out += seg
    if sos_at is not None:
        out += data[sos_at:]
    return bytes(out)


def _exif_is_exif_app1(marker, payload):
    return marker == 0xE1 and payload[:6] == b'Exif\x00\x00'


def _exif_is_xmp_app1(marker, payload):
    return marker == 0xE1 and payload[:28] == b'http://ns.adobe.com/xap/1.0/'


def _exif_is_iptc_app13(marker, payload):
    return marker == 0xED and payload[:14] == b'Photoshop 3.0\x00'


def _exif_jpeg_insert(data, seg_bytes):
    """Insert `seg_bytes` right after SOI (and after a leading APP0/JFIF, so a
    JFIF marker stays first). Returns the new JPEG bytes."""
    pos = 2
    segs = _exif_jpeg_segments(data)
    for s in segs[1:]:
        if s['marker'] == 0xE0:         # keep APP0/JFIF ahead of our segment
            pos = s['offset'] + s['length']
        else:
            break
    return data[:pos] + seg_bytes + data[pos:]


def _exif_com_segment(text):
    """A JPEG COM (comment) segment carrying `text` (UTF-8, length-capped)."""
    payload = text.encode('utf-8', 'surrogateescape')[:65533]
    return b'\xff\xfe' + _exif_struct.pack('>H', len(payload) + 2) + payload


def _exif_jpeg_set_comment(data, text):
    """Replace every COM segment with a single one carrying `text` (empty text
    just strips them)."""
    stripped = _exif_jpeg_strip(data, lambda m, _p: m == 0xFE)
    if not text:
        return stripped
    return _exif_jpeg_insert(stripped, _exif_com_segment(text))


# ── EXIF / TIFF ─────────────────────────────────────────────────────────────
def _exif_decode_type(typ, cnt, raw, le):
    """Decode one TIFF entry's raw bytes to a Python value: str (ASCII), list[int]
    (SHORT/LONG), list[(num, den)] (RATIONAL/SRATIONAL) or bytes (BYTE/UNDEF)."""
    if typ == _T_ASCII:
        return raw.split(b'\x00', 1)[0].decode('latin-1', 'replace')
    if typ in (_T_SHORT, _T_LONG):
        fmt = ('<' if le else '>') + ('H' if typ == _T_SHORT else 'I')
        sz = _T_SIZE[typ]
        return [_exif_struct.unpack_from(fmt, raw, k * sz)[0]
                for k in range(min(cnt, len(raw) // sz))]
    if typ in (_T_RATIONAL, _T_SRATIONAL):
        fmt = ('<' if le else '>') + ('II' if typ == _T_RATIONAL else 'ii')
        return [_exif_struct.unpack_from(fmt, raw, k * 8)
                for k in range(min(cnt, len(raw) // 8))]
    return raw                                   # BYTE / UNDEFINED


def _exif_tiff_read(tiff):
    """Parse a TIFF block into {(ifd, tag): value}, following the Exif (0x8769)
    and GPS (0x8825) sub-IFDs. `ifd` is 'ifd0' | 'exif' | 'gps'. Best-effort, so a
    malformed block yields {}."""
    out = {}
    if len(tiff) < 8 or tiff[:2] not in (b'II', b'MM'):
        return out
    le = tiff[:2] == b'II'
    seen = set()

    def rd(off, ifd):
        if off <= 0 or off + 2 > len(tiff) or off in seen:
            return
        seen.add(off)
        count = _exif_u16(tiff, off, le)
        for i in range(count):
            eo = off + 2 + i * 12
            if eo + 12 > len(tiff):
                break
            tag = _exif_u16(tiff, eo, le)
            typ = _exif_u16(tiff, eo + 2, le)
            cnt = _exif_u32(tiff, eo + 4, le)
            nbytes = _T_SIZE.get(typ, 1) * cnt
            if nbytes <= 4:
                raw = tiff[eo + 8:eo + 8 + nbytes]
            else:
                vo = _exif_u32(tiff, eo + 8, le)
                raw = tiff[vo:vo + nbytes] if 0 < vo <= len(tiff) - nbytes else b''
            if tag == _EXIF_SUBIFD and len(raw) >= 4:
                rd(_exif_u32(raw, 0, le), 'exif')
                continue
            if tag == _EXIF_GPSIFD and len(raw) >= 4:
                rd(_exif_u32(raw, 0, le), 'gps')
                continue
            out[(ifd, tag)] = _exif_decode_type(typ, cnt, raw, le)
    rd(_exif_u32(tiff, 4, le), 'ifd0')
    return out


def _exif_fmt_rational(pair):
    """A (num, den) rational as a compact decimal string."""
    num, den = pair
    if not den:
        return '0'
    if num % den == 0:
        return str(num // den)
    return ('%.4f' % (num / den)).rstrip('0').rstrip('.')


def _exif_gps_decimal(raw, enc):
    """Combine a GPS coordinate (3 rationals + N/S/E/W ref) into signed decimal
    degrees, as a string; None when absent."""
    valt, reft, pos = ((0x0002, 0x0001, 'N') if enc == 'gpslat'
                       else (0x0004, 0x0003, 'E'))
    dms = raw.get(('gps', valt))
    if not dms or len(dms) < 3:
        return None
    def q(p):
        return p[0] / p[1] if p[1] else 0.0
    dec = q(dms[0]) + q(dms[1]) / 60 + q(dms[2]) / 3600
    ref = raw.get(('gps', reft))
    ref = ref if isinstance(ref, str) and ref else pos
    if ref[:1].upper() in ('S', 'W'):
        dec = -dec
    return '%.6f' % dec


def _exif_gps_alt(raw):
    """GPS altitude (rational + above/below ref) as signed metres; None if absent."""
    a = raw.get(('gps', 0x0006))
    if not a:
        return None
    v = a[0][0] / a[0][1] if a[0][1] else 0.0
    ref = raw.get(('gps', 0x0005))
    below = bool(ref and (ref[0] if isinstance(ref, (bytes, bytearray)) else 0))
    return '%.2f' % (-v if below else v)


def _exif_field_display(enc, raw, tag):
    """Render one editable EXIF field's value (by its encoding) from the parsed
    `raw` map, as the string the UI shows. '' / None when absent."""
    if enc in ('gpslat', 'gpslon'):
        return _exif_gps_decimal(raw, enc)
    if enc == 'gpsalt':
        return _exif_gps_alt(raw)
    ifd = 'exif' if enc == 'usercomment' else None
    # find value across whichever ifd holds this tag
    v = None
    for key in (('ifd0', tag), ('exif', tag), ('gps', tag)):
        if key in raw:
            v = raw[key]
            break
    if v is None:
        return None
    if enc == 'ascii':
        return v if isinstance(v, str) else ''
    if enc == 'usercomment':
        b = v if isinstance(v, (bytes, bytearray)) else b''
        body = bytes(b[8:]) if len(b) > 8 else bytes(b)
        return body.split(b'\x00', 1)[0].decode('latin-1', 'replace')
    if enc in ('short', 'long'):
        return str(v[0]) if v else ''
    if enc in ('rational', 'srational'):
        return _exif_fmt_rational(v[0]) if v else ''
    return ''


def _exif_report_value(v):
    """One parsed TIFF value as a short string for the read-only EXIF report."""
    if isinstance(v, str):
        return v
    if isinstance(v, (bytes, bytearray)):
        return bytes(v[:24]).decode('latin-1', 'replace').replace('\x00', '.')
    if v and isinstance(v[0], tuple):
        return ', '.join('%d/%d' % p for p in v)
    return ', '.join(str(x) for x in v)


def _exif_read_fields(tiff):
    """{field name: value} for every editable EXIF/GPS field present in `tiff`."""
    raw = _exif_tiff_read(tiff)
    fields = {}
    for f in _FIELDS:
        if f.container != 'exif':
            continue
        _ifd, tag, enc = f.spec
        val = _exif_field_display(enc, raw, tag)
        if val:
            fields[f.name] = val
    return fields


# ── EXIF writer: encode fields → a fresh multi-IFD TIFF ──────────────────────
def _exif_to_rational(x, signed=False):
    """A float as a (num, den) rational (den ≤ 1e6). Unsigned clamps at 0."""
    if not signed and x < 0:
        x = 0.0
    fr = _exif_fractions.Fraction(x).limit_denominator(1000000)
    return (fr.numerator, fr.denominator or 1)


def _exif_encode(enc, tag, text):
    """Encode one field value to a list of (tag, type, count, data) TIFF entries.
    GPS encodings emit their ref + value entries (ignoring `tag`). Raises on a
    numeric value that won't parse, so the caller can skip it."""
    if enc == 'ascii':
        b = text.encode('latin-1', 'replace') + b'\x00'
        return [(tag, _T_ASCII, len(b), b)]
    if enc == 'usercomment':
        b = b'ASCII\x00\x00\x00' + text.encode('latin-1', 'replace')
        return [(tag, _T_UNDEF, len(b), b)]
    if enc == 'short':
        return [(tag, _T_SHORT, 1, _exif_struct.pack('<H', int(float(text)) & 0xFFFF))]
    if enc == 'long':
        return [(tag, _T_LONG, 1, _exif_struct.pack('<I', int(float(text)) & 0xFFFFFFFF))]
    if enc == 'rational':
        num, den = _exif_to_rational(float(text))
        return [(tag, _T_RATIONAL, 1, _exif_struct.pack('<II', num, den))]
    if enc == 'srational':
        num, den = _exif_to_rational(float(text), signed=True)
        return [(tag, _T_SRATIONAL, 1, _exif_struct.pack('<ii', num, den))]
    if enc in ('gpslat', 'gpslon'):
        dec = float(text)
        if enc == 'gpslat':
            reft, valt, ref = 0x0001, 0x0002, (b'N' if dec >= 0 else b'S')
        else:
            reft, valt, ref = 0x0003, 0x0004, (b'E' if dec >= 0 else b'W')
        a = abs(dec)
        deg = int(a)
        minutes = int((a - deg) * 60)
        secs = (a - deg - minutes / 60) * 3600
        dms = _exif_struct.pack('<IIIIII', deg, 1, minutes, 1,
                                max(0, round(secs * 10000)), 10000)
        return [(reft, _T_ASCII, 2, ref + b'\x00'), (valt, _T_RATIONAL, 3, dms)]
    if enc == 'gpsalt':
        dec = float(text)
        num, den = _exif_to_rational(abs(dec))
        return [(0x0005, _T_BYTE, 1, bytes([0 if dec >= 0 else 1])),
                (0x0006, _T_RATIONAL, 1, _exif_struct.pack('<II', num, den))]
    return []


def _exif_emit_ifd(entries, ifd_at):
    """Serialize one IFD ({tag: (type, count, data)}) at absolute offset `ifd_at`:
    the 12-byte entries (ascending tag) then any >4-byte values."""
    items = sorted(entries.items())
    ext_at = ifd_at + 2 + 12 * len(items) + 4
    out = bytearray(_exif_struct.pack('<H', len(items)))
    ext = bytearray()
    for tag, (typ, cnt, data) in items:
        if len(data) <= 4:
            val = data + b'\x00' * (4 - len(data))
        else:
            val = _exif_struct.pack('<I', ext_at + len(ext))
            ext += data + (b'\x00' if len(data) & 1 else b'')
        out += _exif_struct.pack('<HHI', tag, typ, cnt) + val
    out += _exif_struct.pack('<I', 0)            # next IFD = none
    return bytes(out) + bytes(ext)


def _exif_emit_tiff(ifd0, exifd, gpsd):
    """Assemble a little-endian TIFF from the three IFD dicts, wiring the Exif /
    GPS sub-IFD pointers into IFD0 with correct absolute offsets."""
    if gpsd:
        gpsd.setdefault(0x0000, (_T_BYTE, 4, bytes([2, 3, 0, 0])))   # GPSVersionID

    def size(d):
        tbl = 2 + 12 * len(d) + 4
        ext = sum(len(data) + (len(data) & 1)
                  for _t, _c, data in d.values() if len(data) > 4)
        return tbl + ext

    if exifd:
        ifd0[_EXIF_SUBIFD] = (_T_LONG, 1, b'\x00\x00\x00\x00')
    if gpsd:
        ifd0[_EXIF_GPSIFD] = (_T_LONG, 1, b'\x00\x00\x00\x00')
    cur = 8 + size(ifd0)
    exif_at = gps_at = 0
    if exifd:
        exif_at = cur
        cur += size(exifd)
    if gpsd:
        gps_at = cur
    if exifd:
        ifd0[_EXIF_SUBIFD] = (_T_LONG, 1, _exif_struct.pack('<I', exif_at))
    if gpsd:
        ifd0[_EXIF_GPSIFD] = (_T_LONG, 1, _exif_struct.pack('<I', gps_at))
    out = bytearray(b'II' + _exif_struct.pack('<HI', 42, 8))
    out += _exif_emit_ifd(ifd0, 8)
    if exifd:
        out += _exif_emit_ifd(exifd, exif_at)
    if gpsd:
        out += _exif_emit_ifd(gpsd, gps_at)
    return bytes(out)


def _exif_build_tiff(values):
    """Build a TIFF carrying every non-empty EXIF/GPS field in `values`
    ({name: str}). A numeric value that won't parse is skipped. '' TIFF when
    nothing is set."""
    ifd0, exifd, gpsd = {}, {}, {}
    bucket = {'ifd0': ifd0, 'exif': exifd, 'gps': gpsd}
    for f in _FIELDS:
        if f.container != 'exif':
            continue
        ifd, tag, enc = f.spec
        text = values.get(f.name, '')
        if not text:
            continue
        try:
            entries = _exif_encode(enc, tag, text)
        except (ValueError, TypeError, ZeroDivisionError, OverflowError) as e:
            dbg_warn('exif field skipped: unparseable value', cat='exif',
                     field=f.name, enc=enc, err=e)
            continue
        for etag, etyp, ecnt, edata in entries:
            bucket[ifd][etag] = (etyp, ecnt, edata)
    if not (ifd0 or exifd or gpsd):
        return b''
    return _exif_emit_tiff(ifd0, exifd, gpsd)


def _exif_app1_segment(tiff):
    """Wrap a TIFF block as a JPEG APP1 'Exif\\0\\0' segment."""
    payload = b'Exif\x00\x00' + tiff
    return b'\xff\xe1' + _exif_struct.pack('>H', len(payload) + 2) + payload


def _exif_jpeg_set_exif(data, values):
    """Replace the APP1 Exif block with a fresh TIFF carrying `values`'s EXIF/GPS
    fields. Strips EXIF entirely when none are set."""
    stripped = _exif_jpeg_strip(data, _exif_is_exif_app1)
    tiff = _exif_build_tiff(values)
    if not tiff:
        return stripped
    return _exif_jpeg_insert(stripped, _exif_app1_segment(tiff))


# ── PNG ─────────────────────────────────────────────────────────────────────
def _exif_png_chunks(data):
    """Walk PNG chunks. Returns [(type_str, offset, length, data_bytes)]."""
    out = []
    if data[:8] != _PNG_SIG:
        return out
    pos = 8
    n = len(data)
    while pos + 8 <= n:
        length = _exif_u32(data, pos)
        ctype = data[pos + 4:pos + 8].decode('latin-1', 'replace')
        body = data[pos + 8:pos + 8 + length]
        out.append((ctype, pos, length, body))
        pos += 12 + length
        if ctype == 'IEND':
            break
    return out


def _exif_png_dims(data):
    for ctype, _o, _l, body in _exif_png_chunks(data):
        if ctype == 'IHDR' and len(body) >= 8:
            return _exif_u32(body, 0), _exif_u32(body, 4)
    return None, None


def _exif_png_texts(data):
    """Every textual chunk as (keyword, text). Handles tEXt / zTXt / iTXt."""
    out = []
    for ctype, _o, _l, body in _exif_png_chunks(data):
        if ctype == 'tEXt' and b'\x00' in body:
            kw, txt = body.split(b'\x00', 1)
            out.append((kw.decode('latin-1'), txt.decode('latin-1')))
        elif ctype == 'zTXt' and b'\x00' in body:
            kw, rest = body.split(b'\x00', 1)
            try:
                txt = _exif_zlib.decompress(rest[1:]).decode('latin-1')
            except Exception:
                dbg_exc('png zTXt decompress failed', cat='exif')
                txt = '[compressed]'
            out.append((kw.decode('latin-1'), txt))
        elif ctype == 'iTXt' and b'\x00' in body:
            kw, rest = body.split(b'\x00', 1)
            # keyword \0 compflag(1) compmethod(1) lang \0 transkw \0 text
            try:
                parts = rest[2:].split(b'\x00', 2)
                txt = parts[2].decode('utf-8', 'replace')
            except Exception:
                dbg_exc('png iTXt parse failed', cat='exif')
                txt = ''
            out.append((kw.decode('latin-1'), txt))
    return out


def _exif_png_chunk(ctype, body):
    """One serialized PNG chunk: length + type + data + CRC."""
    tb = ctype.encode('latin-1')
    return (_exif_struct.pack('>I', len(body)) + tb + body
            + _exif_struct.pack('>I', _exif_zlib.crc32(tb + body) & 0xffffffff))


def _exif_png_set_text(data, keyword, text):
    """Set/replace a tEXt chunk for `keyword` (removing any existing tEXt/zTXt/
    iTXt with that keyword). Empty text just removes it. Inserted before IEND."""
    if data[:8] != _PNG_SIG:
        return data
    kw = keyword.encode('latin-1')
    out = bytearray(_PNG_SIG)
    new_chunk = None
    if text:
        new_chunk = _exif_png_chunk(
            'tEXt', kw + b'\x00' + text.encode('latin-1', 'replace'))
    for ctype, off, length, body in _exif_png_chunks(data):
        if ctype in ('tEXt', 'zTXt', 'iTXt') and body.split(b'\x00', 1)[0] == kw:
            continue                    # drop the old one for this keyword
        if ctype == 'IEND':
            if new_chunk is not None:
                out += new_chunk
            out += data[off:off + 12 + length]
            break
        out += data[off:off + 12 + length]
    return bytes(out)


# ── GIF ─────────────────────────────────────────────────────────────────────
def _exif_gif_body_start(data):
    """Byte offset just past the header + Logical Screen Descriptor + Global
    Colour Table — where an extension block may be inserted."""
    if data[:6] not in (b'GIF87a', b'GIF89a') or len(data) < 13:
        return None
    pos = 13
    packed = data[10]
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
    return pos


def _exif_gif_comments(data):
    """Every GIF comment-extension (21 FE) block's text."""
    out = []
    n = len(data)
    pos = _exif_gif_body_start(data) or 0
    while pos + 1 < n:
        if data[pos] == 0x21 and data[pos + 1] == 0xFE:
            pos += 2
            buf = bytearray()
            while pos < n and data[pos]:
                size = data[pos]
                buf += data[pos + 1:pos + 1 + size]
                pos += 1 + size
            pos += 1
            out.append(buf.decode('latin-1'))
        elif data[pos] == 0x3B:         # trailer
            break
        else:
            pos += 1
    return out


def _exif_gif_blockify(text):
    """Encode `text` as GIF data sub-blocks (≤255 bytes each) + terminator."""
    raw = text.encode('latin-1', 'replace')
    out = bytearray()
    for i in range(0, len(raw), 255):
        chunk = raw[i:i + 255]
        out += bytes([len(chunk)]) + chunk
    out += b'\x00'
    return bytes(out)


def _exif_gif_set_comment(data, text):
    """Insert a single comment extension (replacing any existing ones) right
    after the screen descriptor. Upgrades a GIF87a header to GIF89a."""
    start = _exif_gif_body_start(data)
    if start is None:
        return data
    # Strip existing comment extensions first.
    body = bytearray(data)
    cleaned = bytearray(body[:start])
    pos = start
    n = len(body)
    while pos < n:
        if body[pos] == 0x21 and pos + 1 < n and body[pos + 1] == 0xFE:
            pos += 2
            while pos < n and body[pos]:
                pos += 1 + body[pos]
            pos += 1                    # skip terminator
        else:
            cleaned += body[pos:pos + 1]
            pos += 1
    header = b'GIF89a' + bytes(cleaned[6:]) if cleaned[:6] == b'GIF87a' \
        else bytes(cleaned)
    if not text:
        return header
    ext = b'\x21\xfe' + _exif_gif_blockify(text)
    return header[:start] + ext + header[start:]


# ── XMP (APP1 Adobe packet) ──────────────────────────────────────────────────
_XMP_TAG = b'http://ns.adobe.com/xap/1.0/\x00'


def _exif_split_multi(text):
    """Split a user string into list items on ';' or ','."""
    return [p.strip() for p in _exif_re.split(r'[;,]', text) if p.strip()]


def _exif_xml_escape(s):
    return (s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;'))


def _exif_xml_unescape(s):
    return (s.replace('&lt;', '<').replace('&gt;', '>').replace('&quot;', '"')
            .replace('&apos;', "'").replace('&amp;', '&'))


def _exif_read_xmp(xml):
    """{field: value} for the editable XMP fields found in an XMP packet (XML)."""
    fields = {}
    if not xml:
        return fields
    for f in _FIELDS:
        if f.container != 'xmp':
            continue
        prefix, local, kind = f.spec
        name = '%s:%s' % (prefix, local)
        if kind == 'text':
            m = _exif_re.search(r'\b%s\s*=\s*"([^"]*)"'
                                % _exif_re.escape(name), xml)
            if m:
                fields[f.name] = _exif_xml_unescape(m.group(1))
                continue
            m = _exif_re.search(r'<%s\b[^>]*>(.*?)</%s>' % (name, name),
                                xml, _exif_re.S)
            if m:
                fields[f.name] = _exif_xml_unescape(m.group(1).strip())
        else:
            m = _exif_re.search(r'<%s\b[^>]*>(.*?)</%s>' % (name, name),
                                xml, _exif_re.S)
            if not m:
                continue
            lis = _exif_re.findall(r'<rdf:li[^>]*>(.*?)</rdf:li>',
                                   m.group(1), _exif_re.S)
            lis = [_exif_xml_unescape(x.strip()) for x in lis]
            if lis:
                fields[f.name] = ('; '.join(lis) if kind in ('seq', 'bag')
                                  else lis[0])
    return fields


def _exif_build_xmp(values):
    """A complete XMP packet (str) carrying every non-empty editable XMP field in
    `values`; '' when none are set. Clean rebuild (does not merge foreign props)."""
    rows, ns = [], {}
    for f in _FIELDS:
        if f.container != 'xmp':
            continue
        prefix, local, kind = f.spec
        val = values.get(f.name, '')
        if not val:
            continue
        ns[prefix] = _XMP_NS[prefix]
        name = '%s:%s' % (prefix, local)
        if kind == 'text':
            rows.append('   <%s>%s</%s>' % (name, _exif_xml_escape(val), name))
        else:
            wrap = {'alt': 'rdf:Alt', 'seq': 'rdf:Seq', 'bag': 'rdf:Bag'}[kind]
            if kind == 'alt':
                lis = ['<rdf:li xml:lang="x-default">%s</rdf:li>'
                       % _exif_xml_escape(val)]
            else:
                lis = ['<rdf:li>%s</rdf:li>' % _exif_xml_escape(p)
                       for p in _exif_split_multi(val)]
            rows.append('   <%s><%s>%s</%s></%s>'
                        % (name, wrap, ''.join(lis), wrap, name))
    if not rows:
        return ''
    nsdecl = ' '.join('xmlns:%s="%s"' % (p, u) for p, u in sorted(ns.items()))
    return (
        '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">\n'
        ' <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
        '  <rdf:Description rdf:about="" %s>\n%s\n'
        '  </rdf:Description>\n </rdf:RDF>\n</x:xmpmeta>\n'
        '<?xpacket end="w"?>' % (nsdecl, '\n'.join(rows)))


def _exif_xmp_segment(xml):
    payload = _XMP_TAG + xml.encode('utf-8')
    return b'\xff\xe1' + _exif_struct.pack('>H', len(payload) + 2) + payload


def _exif_jpeg_set_xmp(data, values):
    """Replace the APP1 XMP packet with a fresh one carrying `values`'s XMP
    fields; strips XMP entirely when none are set."""
    stripped = _exif_jpeg_strip(data, _exif_is_xmp_app1)
    xml = _exif_build_xmp(values)
    if not xml:
        return stripped
    return _exif_jpeg_insert(stripped, _exif_xmp_segment(xml))


# ── IPTC (APP13 Photoshop image-resource block, 8BIM 0x0404) ─────────────────
def _exif_jpeg_app13(data):
    """The raw image-resource bytes from the APP13 'Photoshop 3.0' segment."""
    for s in _exif_jpeg_segments(data):
        if s['marker'] == 0xED:
            pl = data[s['offset'] + 4:s['offset'] + s['length']]
            if pl[:14] == b'Photoshop 3.0\x00':
                return pl[14:]
    return b''


def _exif_irb_find_iptc(irb):
    """The IPTC-NAA data (8BIM resource 0x0404) inside a Photoshop IRB, or b''."""
    i, n = 0, len(irb)
    while i + 12 <= n and irb[i:i + 4] == b'8BIM':
        rid = _exif_u16(irb, i + 4)
        i += 6
        nlen = irb[i]
        i += 1 + nlen
        if (1 + nlen) & 1:
            i += 1
        if i + 4 > n:
            break
        size = _exif_u32(irb, i)
        i += 4
        block = irb[i:i + size]
        i += size + (size & 1)
        if rid == 0x0404:
            return block
    return b''


def _exif_read_iptc(data):
    """{field: value} for editable IPTC fields in a JPEG (joins repeats with ';')."""
    block = _exif_irb_find_iptc(_exif_jpeg_app13(data))
    raw = {}
    i, n = 0, len(block)
    while i + 5 <= n and block[i] == 0x1C:
        rec, ds = block[i + 1], block[i + 2]
        ln = _exif_u16(block, i + 3)
        i += 5
        raw.setdefault((rec, ds), []).append(
            block[i:i + ln].decode('latin-1', 'replace'))
        i += ln
    fields = {}
    for f in _FIELDS:
        if f.container == 'iptc' and f.spec in raw:
            fields[f.name] = '; '.join(raw[f.spec])
    return fields


def _exif_build_iptc(values):
    """IPTC-NAA datasets for every non-empty editable IPTC field; '' when none.
    Keywords (2:25) are split into repeated datasets."""
    out = bytearray()
    for f in _FIELDS:
        if f.container != 'iptc':
            continue
        rec, ds = f.spec
        val = values.get(f.name, '')
        if not val:
            continue
        parts = _exif_split_multi(val) if ds == 25 else [val]
        for p in parts:
            b = p.encode('latin-1', 'replace')[:0x7FFF]
            out += bytes([0x1C, rec, ds]) + _exif_struct.pack('>H', len(b)) + b
    return bytes(out)


def _exif_app13_segment(iptc):
    """Wrap IPTC datasets as an 8BIM 0x0404 resource inside an APP13 segment."""
    body = iptc + (b'\x00' if len(iptc) & 1 else b'')
    res = (b'8BIM' + _exif_struct.pack('>H', 0x0404) + b'\x00\x00'
           + _exif_struct.pack('>I', len(iptc)) + body)
    payload = b'Photoshop 3.0\x00' + res
    return b'\xff\xed' + _exif_struct.pack('>H', len(payload) + 2) + payload


def _exif_jpeg_set_iptc(data, values):
    """Replace the APP13 IPTC block with a fresh one carrying `values`'s IPTC
    fields; strips it when none are set."""
    stripped = _exif_jpeg_strip(data, _exif_is_iptc_app13)
    iptc = _exif_build_iptc(values)
    if not iptc:
        return stripped
    return _exif_jpeg_insert(stripped, _exif_app13_segment(iptc))


# ── Public read / write ─────────────────────────────────────────────────────
def exif_scan(data, hex_limit=512):
    """Read everything we can from `data` and return a dict. `hex_limit` caps the
    bytes shown in the report's hex dump (None = the whole file):
        format, mime, ext, size, width, height,
        magic   — a short hex string of the leading bytes,
        fields  — {editable field name: current value} for the UI,
        writable — set of field names the native writer can save for this format,
        report  — the full multi-line text for the info pane."""
    data = bytes(data or b'')
    name, mime, ext = exif_format(data)
    dbg_info('exif scan', cat='exif', format=name, mime=mime, size=len(data))
    info = {'format': name, 'mime': mime, 'ext': ext, 'size': len(data),
            'width': None, 'height': None,
            'magic': ' '.join('%02x' % b for b in data[:16]),
            'fields': {k: '' for k in EXIF_FIELDS}, 'writable': set()}
    lines = ['File type : %s  (%s)' % (name, mime),
             'Size      : %d bytes' % len(data),
             'Magic     : %s' % (info['magic'] or '(empty)')]

    if name == 'JPEG':
        info['writable'] = set(EXIF_FIELDS)
        w, h = _exif_jpeg_dims(data)
        info['width'], info['height'] = w, h
        coms = _exif_jpeg_comments(data)
        if coms:
            info['fields']['Comment'] = coms[0]
        tiff = _exif_jpeg_app1_exif(data)
        xmp = _exif_jpeg_xmp(data)
        for src in (_exif_read_fields(tiff) if tiff else {},
                    _exif_read_xmp(xmp), _exif_read_iptc(data)):
            for fname, val in src.items():
                if not info['fields'].get(fname):
                    info['fields'][fname] = val
        lines.append('Dimensions: %s x %s' % (w, h))
        lines.append('')
        lines.append('── JPEG segments ──')
        for s in _exif_jpeg_segments(data):
            lines.append('  @%-7d %-26s %d bytes'
                         % (s['offset'], s['name'], s['length']))
        if coms:
            lines.append('')
            lines.append('── Comments (COM) ──')
            for c in coms:
                lines.append('  %r' % c)
        raw = _exif_tiff_read(tiff) if tiff else {}
        if raw:
            lines.append('')
            lines.append('── EXIF ──')
            for key in sorted(raw, key=lambda k: (k[0], k[1])):
                lines.append('  %-10s %-18s %s'
                             % (key[0], _EXIF_TAG_NAMES.get(key[1],
                                'Tag 0x%04X' % key[1]),
                                _exif_report_value(raw[key])))
        if xmp:
            lines.append('')
            lines.append('── XMP ──')
            lines.append(xmp.strip()[:2000])
        iptc = _exif_read_iptc(data)
        if iptc:
            lines.append('')
            lines.append('── IPTC ──')
            for k, v in iptc.items():
                lines.append('  %-18s %s' % (k, v))

    elif name == 'PNG':
        info['writable'] = set(EXIF_FIELDS)
        w, h = _exif_png_dims(data)
        info['width'], info['height'] = w, h
        texts = _exif_png_texts(data)
        tmap = {kw.lower(): txt for kw, txt in texts}
        for fname in EXIF_FIELDS:
            if fname.lower() in tmap:
                info['fields'][fname] = tmap[fname.lower()]
        lines.append('Dimensions: %s x %s' % (w, h))
        lines.append('')
        lines.append('── PNG chunks ──')
        for ctype, off, length, _b in _exif_png_chunks(data):
            lines.append('  @%-7d %-6s %d bytes' % (off, ctype, length))
        if texts:
            lines.append('')
            lines.append('── Text chunks ──')
            for kw, txt in texts:
                lines.append('  %-18s %r' % (kw, txt))

    elif name == 'GIF':
        info['writable'] = {'Comment'}
        if len(data) >= 10:
            info['width'] = _exif_u16(data, 6, le=True)
            info['height'] = _exif_u16(data, 8, le=True)
        coms = _exif_gif_comments(data)
        if coms:
            info['fields']['Comment'] = coms[0]
        lines.append('Dimensions: %s x %s' % (info['width'], info['height']))
        if coms:
            lines.append('')
            lines.append('── Comments ──')
            for c in coms:
                lines.append('  %r' % c)

    # Tell the operator why the fields are blank: a recognised image with no
    # Comment/EXIF text (common — upload platforms strip metadata) vs. a format
    # we can't write. Either way, they can still type values and Save to add them.
    if info['writable'] and not any(info['fields'].values()):
        lines.append('')
        lines.append('── Editable metadata ──')
        lines.append('  none found — this file carries no Comment / EXIF / XMP / '
                     'IPTC values.')
        lines.append('  (internet images are usually stripped; type values in the '
                     'fields above and Save file to add them.)')
    elif not info['writable']:
        lines.append('')
        lines.append('── Editable metadata ──')
        lines.append('  %s has no writable text metadata in the native engine.'
                     % name)

    lines.append('')
    if hex_limit is None or hex_limit >= len(data):
        lines.append('── Hex (all %d bytes) ──' % len(data))
    else:
        lines.append('── Hex (first %d of %d bytes) ──' % (hex_limit, len(data)))
    lines.append(exif_hexdump(data, hex_limit))
    info['report'] = '\n'.join(lines)
    present = sorted(k for k, v in info['fields'].items() if v)
    dbg_ok('exif scan done', cat='exif', format=name, size=len(data),
           width=info['width'], height=info['height'],
           field_count=len(present), fields=','.join(present) or '-',
           writable=len(info['writable']))
    return info


def exif_apply(data, edits):
    """Write `edits` ({field: value}) into `data` and return (new_bytes, notes).
    Dispatches by detected format; a field this format can't store is reported in
    `notes` and left out. `edits` need only carry the fields the user changed, but
    passing the full set is fine (empty strings remove that field)."""
    data = bytes(data or b'')
    name, _mime, _ext = exif_format(data)
    notes = []
    dbg_info('exif write', cat='exif', format=name, size=len(data),
             edits=len(edits), fields=','.join(sorted(edits)) or '-')
    if name == 'JPEG':
        # Merge the file's current values with the edits so a field the caller
        # didn't pass survives, then rebuild each container (COM / EXIF / XMP /
        # IPTC) clean from the merged set. An empty value removes that field.
        cur = {}
        tiff = _exif_jpeg_app1_exif(data)
        coms = _exif_jpeg_comments(data)
        if coms:
            cur['Comment'] = coms[0]
        if tiff:
            cur.update(_exif_read_fields(tiff))
        cur.update(_exif_read_xmp(_exif_jpeg_xmp(data)))
        cur.update(_exif_read_iptc(data))
        merged = dict(cur)
        merged.update(edits)
        data = _exif_jpeg_set_comment(data, merged.get('Comment', ''))
        data = _exif_jpeg_set_exif(data, merged)
        data = _exif_jpeg_set_xmp(data, merged)
        data = _exif_jpeg_set_iptc(data, merged)
    elif name == 'PNG':
        for fname, val in edits.items():
            data = _exif_png_set_text(data, fname, val)
    elif name == 'GIF':
        if 'Comment' in edits:
            data = _exif_gif_set_comment(data, edits['Comment'])
        extra = [k for k in edits if k != 'Comment' and edits[k]]
        if extra:
            dbg_warn('exif write: gif ignored non-comment fields', cat='exif',
                     ignored=len(extra))
            notes.append('GIF stores only a Comment; ignored: ' + ', '.join(extra))
    else:
        dbg_warn('exif write: format has no writable metadata', cat='exif',
                 format=name)
        notes.append('%s has no supported writable metadata — saved unchanged.'
                     % name)
    dbg_ok('exif write done', cat='exif', format=name, out_size=len(data),
           notes=len(notes))
    return data, notes


# ─────────────────────────────────────────────
# MetachangerDialog — the Options ▾ ▸ Tools popup over the engine
# ─────────────────────────────────────────────
import os as _exif_os


class MetachangerDialog(tk.Toplevel):
    """A native metadata workbench: Open an image, edit its Comment and common
    EXIF / text fields, see every byte of structure (magic, markers/chunks,
    parsed EXIF, hex) in the info pane, and Save As any extension — e.g. a
    `polyglot.php` that is a valid image carrying a PHP payload in its Comment.
    No external tools (exiftool / Pillow) required; the `exif_*` engine does
    all the work."""

    _HEX_DEFAULT = 512             # bytes of hex shown on open / after Reset
    _HEX_STEP = 50 * 16           # 'See more' reveals another 50 rows

    def __init__(self, parent, data=b'', filename=None):
        super().__init__(bg=C['bg'])
        self._data = bytes(data or b'')
        self._path = filename
        self._fields = {}              # name -> (kind, widget, var)
        self._hex_limit = self._HEX_DEFAULT    # bytes shown in the hex dump
        self.title(self._title())
        self.minsize(760, 560)
        self.geometry('1040x820')
        remember_popup_geometry(self, 'MetachangerDialog')
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except (tk.TclError, AttributeError):
            dbg_exc('metachanger: window position failed', cat='exif')
        self._build()
        self._refresh()
        self.bind('<Escape>', lambda _e: self.destroy())

    def _title(self):
        base = _exif_os.path.basename(self._path) if self._path else ''
        return 'Metachanger — %s' % base if base else 'Metachanger'

    # ── layout ──
    def _build(self):
        # Heading row: the section title and the Options ▾ toolkit.
        head = tk.Frame(self, bg=C['bg'])
        head.pack(fill='x', padx=8, pady=(8, 2))
        tk.Label(head, text='Metadata fields', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).pack(side='left')
        self._opt_btn = build_codec_menus(
            head, lambda: [self.info_txt, self._fields['Comment'][1]],
            side='right', extra_items=self._opt_extra)

        # The fields, grouped into tabs (EXIF · Image / EXIF · Camera / GPS /
        # XMP / IPTC) so the window stays short. Each tab lays its single-line
        # fields out in a 3-column grid, the label right on top of its entry.
        # ttk.Notebook is already themed to the Chicago-95 look.
        cols = 3
        nb = ttk.Notebook(self)
        nb.pack(fill='x', padx=8, pady=(2, 2))
        self._tabs = nb
        for group in _GROUPS:
            names = [f.name for f in _FIELDS
                     if f.group == group and not f.multiline]
            tab = tk.Frame(nb, bg=C['bg'])
            nb.add(tab, text='  %s  ' % group)
            for c in range(cols):
                tab.columnconfigure(c, weight=1, uniform='f')
            for i, name in enumerate(names):
                cell = tk.Frame(tab, bg=C['bg'])
                cell.grid(row=i // cols, column=i % cols, sticky='ew',
                          padx=3, pady=(2, 2))
                tk.Label(cell, text=name, bg=C['bg'], fg=C['black'],
                         anchor='w', font=C['font']).pack(fill='x')
                var = tk.StringVar()
                e = Entry95(cell, textvariable=var)
                e.pack(fill='x')
                self._fields[name] = ('entry', e, var)

        # Comment: the headline payload field (a full-width multi-line box, under
        # the tabs). It is the JPEG COM segment — the polyglot slot.
        crow = tk.Frame(self, bg=C['bg'])
        crow.pack(fill='x', padx=8, pady=(2, 2))
        tk.Label(crow, text='Comment', bg=C['bg'], fg=C['black'],
                 font=C['font'], anchor='w').pack(fill='x')
        cw = EditText95(crow, height=5, wrap='word')
        cw.pack(fill='x')
        self._fields['Comment'] = ('text', cw, None)

        # Bottom bar: Open File then Save file, together in the bottom-left.
        btm = tk.Frame(self, bg=C['bg'])
        btm.pack(side='bottom', fill='x', padx=8, pady=(4, 8))
        Btn(btm, text=' Open File ', command=self._open).pack(side='left')
        Btn(btm, text=' Save file ', command=self._save).pack(side='left',
                                                              padx=(4, 0))

        # The read-only info pane fills the space between the fields and the bar.
        info_fr = tk.Frame(self, bg=C['bg'])
        info_fr.pack(side='top', fill='both', expand=True, padx=8, pady=(2, 0))
        tk.Label(info_fr, text='File info', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).pack(anchor='w')
        box = tk.Frame(info_fr, bg=C['bg'])
        box.pack(fill='both', expand=True)
        self.info_txt = Text95(box, wrap='none')
        self._info_colors()
        dual_scrollbars(self.info_txt)

        self.search_bar = SearchHub(self, groups=[lambda: [self.info_txt]])
        bind_rightclick_menu(self, self._opt_btn.open_menu)

    # ── Options ▾ ▸ View: how much of the file the hex dump shows ──
    def _opt_extra(self):
        """The dialog's own Options rows: a View section controlling the hex
        dump's extent, then the shared Search rows."""
        return [(divider('View'), None),
                ('See more', self._hex_more),
                ('See all', self._hex_all),
                ('Reset', self._hex_reset)] + self.search_bar.rows()

    def _hex_more(self):
        """Reveal another 50 rows of the hex dump (keeping the scroll position)."""
        base = len(self._data) if self._hex_limit is None else self._hex_limit
        self._hex_limit = base + self._HEX_STEP
        self._refresh(keep_view=True)

    def _hex_all(self):
        """Show the whole file in the hex dump."""
        self._hex_limit = None
        self._refresh(keep_view=True)

    def _hex_reset(self):
        """Back to the original view — the first 512 bytes, scrolled to the top."""
        self._hex_limit = self._HEX_DEFAULT
        self._refresh()

    # ── info-pane colour scheme ──
    def _info_colors(self):
        """Configure the colour tags the File info report is painted with — a
        ZAP-style scheme: section headers, 'key :' labels, byte counts, and the
        hex dump's offset / bytes / ASCII columns each get their own colour."""
        for tag, kw in (('hdr', {'foreground': '#0451A5', 'font': C['font_b']}),
                        ('key', {'foreground': '#000080'}),
                        ('num', {'foreground': '#6F008A'}),
                        ('off', {'foreground': '#7A7A7A'}),
                        ('asc', {'foreground': '#008000'})):
            self.info_txt.tag_configure(tag, **kw)

    def _paint_info(self, text):
        """Apply the colour tags to the report currently in the info pane. Lines
        are ASCII, so a character index equals a Tk column index."""
        t = self.info_txt
        for tag in ('hdr', 'key', 'num', 'off', 'asc'):
            t.tag_remove(tag, '1.0', 'end')
        for i, ln in enumerate(text.split('\n'), start=1):
            if re.match(r'^── .+ ──$', ln):
                t.tag_add('hdr', '%d.0' % i, '%d.end' % i)
                continue
            if re.match(r'^[0-9a-f]{8}  ', ln):            # hex dump row
                t.tag_add('off', '%d.0' % i, '%d.8' % i)
                t.tag_add('num', '%d.10' % i, '%d.57' % i)
                t.tag_add('asc', '%d.59' % i, '%d.end' % i)
                continue
            m = re.match(r'^([A-Za-z][\w ]*?)\s*:\s', ln)   # "Key : value"
            if m:
                t.tag_add('key', '%d.0' % i, '%d.%d' % (i, len(m.group(1))))
            for mm in re.finditer(r'@\d+', ln):             # segment offsets
                t.tag_add('off', '%d.%d' % (i, mm.start()), '%d.%d' % (i, mm.end()))
            for mm in re.finditer(r'\b\d+ bytes\b', ln):    # sizes
                t.tag_add('num', '%d.%d' % (i, mm.start()), '%d.%d' % (i, mm.end()))

    # ── field access ──
    def _field_value(self, name):
        kind, w, var = self._fields[name]
        return var.get() if kind == 'entry' else w.get('1.0', 'end-1c')

    def _set_field(self, name, value):
        kind, w, var = self._fields[name]
        if kind == 'entry':
            var.set(value)
        else:
            w.set_content(value)

    def _set_enabled(self, name, on):
        kind, w, _var = self._fields[name]
        if kind == 'entry':
            w.config(state=('normal' if on else 'disabled'))
        else:
            w.config(state=('normal' if on else 'disabled'),
                     bg=(C['window'] if on else C['bg']))

    # ── actions ──
    def _refresh(self, keep_view=False):
        """Re-read self._data and repaint the info pane + every field. The
        format, size and dimensions are shown in the File info pane itself, so
        there is no separate status/format label to update. `keep_view` restores
        the hex pane's scroll position (so 'See more' doesn't jump to the top)."""
        top = self.info_txt.yview()[0] if keep_view else 0.0
        info = exif_scan(self._data, self._hex_limit)
        self.info_txt.set_content(info['report'])
        self._paint_info(info['report'])
        if keep_view:
            self.info_txt.yview_moveto(top)
        for name in EXIF_FIELDS:
            self._set_enabled(name, True)        # set_content needs 'normal'
            self._set_field(name, info['fields'].get(name, ''))
            self._set_enabled(name, name in info['writable'])
        self.title(self._title())

    def _open(self):
        path = filedialog.askopenfilename(
            parent=self, title='Open image',
            filetypes=[('Images', '*.jpg *.jpeg *.png *.gif *.bmp *.webp *.tif'),
                       ('All files', '*.*')])
        if not path:
            return
        try:
            with open(path, 'rb') as fh:
                self._data = fh.read()
        except OSError as e:
            dbg_exc('metachanger: open image failed', cat='exif', path=path)
            warn_unavailable(self, 'Open image', 'Could not read the file:\n%s' % e)
            return
        dbg_info('metachanger: image loaded', cat='exif', path=path,
                 size=len(self._data))
        self._path = path
        self._hex_limit = self._HEX_DEFAULT      # fresh file → default hex view
        self._refresh()

    def _save(self):
        """Apply the field edits to the loaded image and write it to a chosen
        path — any extension (e.g. polyglot.php). Empty fields remove that tag."""
        if not self._data:
            warn_unavailable(self, 'Save file', 'Open an image first.')
            return
        info = exif_scan(self._data)
        edits = {name: self._field_value(name)
                 for name in EXIF_FIELDS if name in info['writable']}
        out, notes = exif_apply(self._data, edits)
        default = _exif_os.path.splitext(
            _exif_os.path.basename(self._path or 'polyglot'))[0] or 'polyglot'
        path = filedialog.asksaveasfilename(
            parent=self, title='Save image as', initialfile=default,
            filetypes=[('PHP script', '*.php'), ('Image', '*' + info['ext']),
                       ('All files', '*.*')])
        if not path:
            return
        try:
            with open(path, 'wb') as fh:
                fh.write(out)
        except OSError as e:
            dbg_exc('metachanger: save file failed', cat='exif', path=path)
            warn_unavailable(self, 'Save file', 'Could not write the file:\n%s' % e)
            return
        dbg_ok('metachanger: image saved', cat='exif', path=path, size=len(out))
        # Keep editing from the written bytes so further saves stack.
        self._data = out
        self._path = path
        self._refresh()
        # No status label any more: the title shows the saved name and the info
        # pane refreshes; only surface the EXIF-rebuild caveat if there is one.
        if notes:
            messagebox.showinfo(
                'Saved %s' % _exif_os.path.basename(path),
                '%d bytes written.\n\n%s' % (len(out), '\n'.join(notes)),
                parent=self)
