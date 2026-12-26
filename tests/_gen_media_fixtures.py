#!/usr/bin/env python3
"""Regenerate the tiny sample media fixtures under tests/fixtures/media/.

These feed tests/test_media.py. The tests only check magic-byte detection,
duration parsing and byte round-tripping — they never decode the frames — so
the audio/video containers here are minimal but carry correct magic. Raster
images are real (Pillow); the WAV is a real 8-sample @ 8 kHz clip (0.001 s).

Run:  python3 tests/_gen_media_fixtures.py
"""
import io
import os
import struct
import wave

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'media')


def _png():
    from PIL import Image
    b = io.BytesIO()
    Image.new('RGB', (2, 2), (200, 60, 60)).save(b, 'PNG')
    return b.getvalue()


def _jpg():
    from PIL import Image
    b = io.BytesIO()
    Image.new('RGB', (4, 4), (40, 120, 200)).save(b, 'JPEG', quality=70)
    return b.getvalue()


def _gif():
    from PIL import Image
    b = io.BytesIO()
    Image.new('P', (2, 2), 0).save(b, 'GIF')          # GIF89a
    return b.getvalue()


def _webp():
    """Real WebP via Pillow; fall back to a minimal RIFF/WEBP container (still
    sniffs image/webp) if this Pillow build lacks WebP support."""
    try:
        from PIL import Image
        b = io.BytesIO()
        Image.new('RGB', (2, 2), (30, 160, 90)).save(b, 'WEBP')
        return b.getvalue()
    except Exception:
        # VP8L lossless stream for a 1x1 opaque pixel.
        vp8l = bytes([0x2F, 0x00, 0x00, 0x00, 0x00, 0x88, 0x88, 0x08]) + b'\x00' * 2
        if len(vp8l) % 2:
            vp8l += b'\x00'
        body = b'WEBP' + b'VP8L' + struct.pack('<I', len(vp8l)) + vp8l
        return b'RIFF' + struct.pack('<I', len(body)) + body


def _svg():
    return (b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b'<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8">'
            b'<rect width="8" height="8" fill="#39a"/></svg>\n')


def _wav():
    """8 sample-frames at 8 kHz → 0.001 s exactly (test_wav_fixture)."""
    b = io.BytesIO()
    with wave.open(b, 'wb') as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(b'\x00' * (8 * 1 * 2))
    return b.getvalue()


# MPEG-1 Layer III, 128 kbps, 44.1 kHz, joint stereo → 417-byte frames.
_MP3_FRAME = b'\xff\xfb\x90\x64' + b'\x00' * (417 - 4)


def _mp3(id3=True):
    tag = b'ID3\x03\x00\x00\x00\x00\x00\x00' if id3 else b''   # empty ID3v2 tag
    return tag + _MP3_FRAME * 8


def _ogg():
    """A minimal Ogg page carrying a Vorbis identification header (sniffs
    audio/ogg: starts 'OggS', no OpusHead/theora)."""
    vorbis_id = (b'\x01vorbis' + struct.pack('<I', 0) + b'\x02'
                 + struct.pack('<I', 44100)
                 + struct.pack('<iii', 0, 128000, 0)
                 + bytes([0x88]) + b'\x01')              # block sizes + framing
    seg = bytes([len(vorbis_id)])
    page = (b'OggS' + b'\x00' + b'\x02'                  # version 0, BOS
            + b'\x00' * 8                                 # granule position
            + struct.pack('<I', 0x1a2b3c4d)               # serial
            + struct.pack('<I', 0)                        # page sequence
            + struct.pack('<I', 0)                        # CRC (unchecked here)
            + b'\x01' + seg + vorbis_id)                  # 1 segment + payload
    return page


def _mp4():
    def box(tag, payload):
        return struct.pack('>I', 8 + len(payload)) + tag + payload
    ftyp = box(b'ftyp', b'isom' + struct.pack('>I', 0x200) + b'isomiso2mp41')
    mdat = box(b'mdat', b'\x00' * 8)
    return ftyp + mdat


def _webm():
    def el(eid, val):
        return eid + bytes([0x80 | len(val)]) + val
    body = (el(b'\x42\x86', b'\x01')          # EBMLVersion
            + el(b'\x42\xf7', b'\x01')         # EBMLReadVersion
            + el(b'\x42\xf2', b'\x04')         # EBMLMaxIDLength
            + el(b'\x42\xf3', b'\x08')         # EBMLMaxSizeLength
            + el(b'\x42\x82', b'webm')         # DocType
            + el(b'\x42\x87', b'\x02')         # DocTypeVersion
            + el(b'\x42\x85', b'\x02'))        # DocTypeReadVersion
    return b'\x1a\x45\xdf\xa3' + bytes([0x80 | len(body)]) + body


FILES = {
    'sample.png': _png, 'sample.jpg': _jpg, 'sample.gif': _gif,
    'sample.webp': _webp, 'sample.svg': _svg, 'sample.wav': _wav,
    'sample.mp3': lambda: _mp3(True), 'sample_noid3.mp3': lambda: _mp3(False),
    'sample.ogg': _ogg, 'sample.mp4': _mp4, 'sample.webm': _webm,
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, fn in FILES.items():
        data = fn()
        with open(os.path.join(OUT, name), 'wb') as f:
            f.write(data)
        print('wrote %-18s %5d bytes' % (name, len(data)))


if __name__ == '__main__':
    main()
