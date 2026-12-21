"""Identify Encoding finds EVERY coding the Encode/Decode popup offers."""
import base64
import random
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()
TEXT = 'Hello "World" <admin> $ne caf\u00e9 & more text to be found in the other rooms'
PLAIN = 'the rain in spain stays mainly on the other side of the mountain'
JWT = '.'.join(base64.urlsafe_b64encode(b).decode().rstrip('=') for b in
               (b'{"alg":"HS256"}', b'{"sub":"1"}', b'signature'))
FLASK = '.'.join(base64.urlsafe_b64encode(b).decode().rstrip('=') for b in
                 (b'{"user":"x"}', (1700000000).to_bytes(4, 'big'), b's' * 20))


def samples():
    out = {}
    for k, _l, d in R._CODEC_KINDS:
        if d != 'both':
            continue
        src = {'json': '{"a": 1}', 'rot13': PLAIN,
               'base64url': '>>>???>>>???'}.get(k, TEXT)
        out[k] = R.codec_encode(src, k)
    out['caesar'] = R.codec_caesar(PLAIN, 3)
    out['xor'] = R.codec_xor(PLAIN, b'\x2a')
    out.update(jwt=JWT, flask=FLASK, timestamp='1700000000')
    return out


class EveryCoding(unittest.TestCase):
    def test_samples_cover_every_coding(self):
        self.assertEqual(set(samples()),         # a one-way hash is encode-only
                         {k for k, _l, d in R._CODEC_KINDS if d != 'encode'})

    def test_every_coding_is_identified(self):
        for k, s in samples().items():
            with self.subTest(k):
                self.assertIn(k, R.codec_detect(s))

    def test_keys_are_guessed(self):
        s = samples()
        self.assertIn(('caesar', '3'), R.codec_candidates(s['caesar']))
        self.assertIn(('xor', '42'), R.codec_candidates(s['xor']))
        self.assertEqual(R.codec_candidates(s['rot13']),
                         [('rot13', None), ('caesar', '13')])

    def test_nothing_offered_fails_to_decode(self):
        for s in list(samples().values()) + ['[not json', 'a.b.c', '99999999999999999']:
            for k in R.codec_detect(s):
                if k not in ('hash', 'caesar', 'xor'):
                    with self.subTest((s[:20], k)):
                        self.assertFalse(R.codec_decode(s, k).startswith('[decode error'))

    def test_plain_english_is_not_a_coding(self):
        for s in (PLAIN, 'hello world', 'The quick brown fox jumps over it.'):
            self.assertEqual(R.codec_detect(s), [])

    def test_random_tokens_rarely_look_keyed(self):
        rnd = random.Random(1)
        al = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
        bad = sum(bool({'caesar', 'xor', 'deflate', 'zlib'} & set(
            R.codec_detect(''.join(rnd.choice(al) for _ in range(rnd.randint(16, 64))))))
            for _ in range(300))
        self.assertLessEqual(bad, 6)

    def test_millisecond_and_microsecond_timestamps(self):
        for s in ('1700000000', '1700000000123', '1700000000123456',
                  '1700000000123456789'):
            self.assertIn('timestamp', R.codec_detect(s))
            self.assertTrue(R.codec_decode(s, 'timestamp').startswith('2023-11-14'))

    def test_xor_text_is_never_also_called_caesar(self):
        for plain in (PLAIN, 'SELECT name, secret FROM users WHERE id = 1 ORDER BY created',
                      'Attack at dawn: meet the others near the river and bring the letters'):
            for k in range(1, 256):
                hits = R.codec_candidates(R.codec_xor(plain, bytes([k])).strip())
                with self.subTest((plain[:10], k)):
                    self.assertNotIn('caesar', dict(hits))
            for n in range(1, 26):
                hits = R.codec_candidates(R.codec_caesar(plain, n))
                with self.subTest((plain[:10], 'caesar', n)):
                    self.assertIn(('caesar', str(n)), hits)
                    self.assertNotIn('xor', dict(hits))
        self.assertEqual(R.codec_candidates(samples()['xor']), [('xor', '42')])

    def test_structured_codings_never_look_keyed(self):
        s = samples()
        for k in ('urlall', 'flask', 'timestamp', 'jwt', 'hex'):
            with self.subTest(k):
                self.assertFalse({'caesar', 'xor'} & set(R.codec_detect(s[k])))

    def test_hash_stays_last(self):
        self.assertEqual(R.codec_detect('5f4dcc3b5aa765d61d8327deb882cf99')[-1], 'hash')

    def test_a_large_token_is_quick(self):
        t = time.time()
        R.codec_detect('A1b2' * 100000)
        self.assertLess(time.time() - t, 2)


@unittest.skipIf(_root is None, 'no display')
class Popup(unittest.TestCase):
    def setUp(self):
        self.dlg = R._CodecDialog(_root, 'base64', True)
        self.addCleanup(settle)
        self.addCleanup(self.dlg.destroy)

    def _identify_and_decode(self, text, kind):
        self.dlg.inp.set_content(text.replace('\x00', '\u2400'))
        self.dlg._detect()
        keys = [c[2] for c in self.dlg._cands]
        self.assertIn(kind, keys)
        self.dlg._cand_step(keys.index(kind) - self.dlg._cand_i)
        self.dlg._recompute()
        return self.dlg.out.get('1.0', 'end-1c')

    def test_every_coding_through_the_popup(self):
        want = {'json': '"a": 1', 'rot13': PLAIN, 'caesar': PLAIN, 'xor': PLAIN,
                'base64url': '>>>???>>>???', 'jwt': 'HS256', 'flask': 'issued',
                'timestamp': '2023-11-14'}
        for k, s in samples().items():
            with self.subTest(k):
                self.assertIn(want.get(k, TEXT), self._identify_and_decode(s, k))

    def test_compressed_output_pastes_back(self):
        for label, kind in (('gzip', 'gzip'), ('zlib', 'zlib'),
                            ('Raw deflate', 'deflate')):
            self.dlg._kindlabel.set(label)
            self.dlg._dir.set('encode')
            self.dlg._on_kind()
            self.dlg.inp.set_content(TEXT)
            self.dlg._run_btn.invoke()
            self.assertEqual(self._identify_and_decode(
                self.dlg.out.get('1.0', 'end-1c'), kind), TEXT)

    def test_decoded_nul_does_not_cut_the_output(self):
        self.dlg.inp.set_content(base64.b64encode(b'ab\x00cd').decode())
        self.dlg._run_btn.invoke()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), 'ab\u2400cd')

    def test_multi_line_json_is_one_candidate(self):
        self.dlg.inp.set_content('{\n  "a": 1\n}')
        self.dlg._detect()
        self.assertEqual([c[2] for c in self.dlg._cands], ['json'])


if __name__ == '__main__':
    unittest.main()
