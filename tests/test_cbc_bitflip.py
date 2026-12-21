"""Targeted CBC bit-flip generator (fuzz_gen_cbc_bitflip).

Pure/import-safe anchors for the XOR-delta math, plus a real AES-CBC round trip
when `cryptography` is installed (skipped otherwise) to prove the crafted
ciphertext actually decrypts to the forced plaintext.
"""
import base64
import os
import unittest

from _bootstrap import mitmagick

gen = mitmagick.fuzz_gen_cbc_bitflip
sweep = mitmagick.fuzz_gen_cbc_sweep

try:
    from cryptography.hazmat.primitives.ciphers import (
        Cipher, algorithms, modes)
    _HAVE_CRYPTO = True
except Exception:
    _HAVE_CRYPTO = False


class Math(unittest.TestCase):
    """The flip is a pure XOR of (cur ^ want) into the masking block."""

    # A unique marker 'Q' sits at a known offset so find() targets exactly it.
    # The fake ciphertext is all-zero, so after the flip the touched byte equals
    # the XOR delta itself (0x00 ^ delta).
    def test_has_iv_offset_is_direct(self):
        # 'Q' at plaintext offset 16 (block 1). has_iv -> blob offset 16.
        known = ("." * 16) + "Q" + ("." * 15)
        seed = base64.b64encode(bytes(32)).decode()
        (out,), note = gen(seed, known, "Q", "Z", seed_fmt="base64",
                           block_size=16, has_iv=True)
        got = base64.b64decode(out + "===")
        self.assertEqual(got[16], ord("Q") ^ ord("Z"))   # delta landed at 16
        self.assertEqual(got[:16], bytes(16))             # IV untouched
        self.assertIn("#0", note)                         # block 0 garbled

    def test_iv_only_flip_is_clean(self):
        # 'Q' at offset 0 (block 0) -> modify the IV, which is never decrypted:
        # no block is garbled and the note is empty.
        known = "Q" + ("." * 31)
        seed = base64.b64encode(bytes(32)).decode()
        (out,), note = gen(seed, known, "Q", "Z", has_iv=True)
        got = base64.b64decode(out + "===")
        self.assertEqual(got[0], ord("Q") ^ ord("Z"))
        self.assertEqual(note, "")

    def test_no_iv_targets_previous_block(self):
        # has_iv=False: block 0 is C0, block 1 is flipped by touching C0.
        # 'Q' at plaintext offset 16 -> blob offset 0.
        known = ("." * 16) + "Q" + ("." * 15)
        seed = base64.b64encode(bytes(32)).decode()
        (out,), note = gen(seed, known, "Q", "Z", has_iv=False)
        got = base64.b64decode(out + "===")
        self.assertEqual(got[0], ord("Q") ^ ord("Z"))
        self.assertIn("#0", note)

    def test_hex_format_round_trips(self):
        known = "Q" + ("." * 15)
        seed = bytes(16).hex()
        (out,), _ = gen(seed, known, "Q", "Z", seed_fmt="hex")
        self.assertEqual(bytes.fromhex(out)[0], ord("Q") ^ ord("Z"))

    def test_base64url_padding_matches_seed(self):
        # Unpadded seed -> unpadded output (cookie-friendly).
        known = "Q" + ("." * 15)
        seed = base64.urlsafe_b64encode(bytes(16)).decode().rstrip("=")
        (out,), _ = gen(seed, known, "Q", "Z", seed_fmt="base64url")
        self.assertNotIn("=", out)


class Errors(unittest.TestCase):
    def test_length_mismatch(self):
        seed = base64.b64encode(bytes(16)).decode()
        with self.assertRaises(ValueError):
            gen(seed, "\x00" * 16, "ab", "a")

    def test_find_absent(self):
        seed = base64.b64encode(bytes(16)).decode()
        with self.assertRaises(ValueError):
            gen(seed, "hello", "zzz", "aaa")

    def test_not_block_multiple(self):
        seed = base64.b64encode(bytes(15)).decode()
        with self.assertRaises(ValueError):
            gen(seed, "\x00" * 15, "\x00", "A")

    def test_first_block_without_iv_rejected(self):
        # has_iv=False and the target is in block 0 -> no IV to flip.
        seed = base64.b64encode(bytes(32)).decode()
        with self.assertRaises(ValueError):
            gen(seed, "\x00" * 32, "\x00", "A", has_iv=False)

    def test_identical_find_replace(self):
        seed = base64.b64encode(bytes(16)).decode()
        with self.assertRaises(ValueError):
            gen(seed, "aaaa", "aa", "aa")


class Sweep(unittest.TestCase):
    def test_bit_count(self):
        seed = base64.b64encode(bytes(4)).decode()
        self.assertEqual(len(sweep(seed, mode="bit")), 4 * 8)

    def test_byte_count_excludes_original(self):
        seed = base64.b64encode(bytes(2)).decode()      # each byte 0x00
        self.assertEqual(len(sweep(seed, mode="byte")), 2 * 255)

    def test_window_bounds_offsets(self):
        seed = base64.b64encode(bytes(8)).decode()
        self.assertEqual(len(sweep(seed, mode="bit", start=2, stop=4)), 2 * 8)

    def test_every_candidate_differs_from_seed(self):
        seed = base64.b64encode(bytes(range(16))).decode()
        for cand in sweep(seed, mode="bit"):
            self.assertNotEqual(cand.rstrip("="), seed.rstrip("="))

    def test_bad_mode(self):
        seed = base64.b64encode(bytes(4)).decode()
        with self.assertRaises(ValueError):
            sweep(seed, mode="nibble")

    def test_empty_window(self):
        seed = base64.b64encode(bytes(4)).decode()
        with self.assertRaises(ValueError):
            sweep(seed, mode="bit", start=4, stop=4)

    def test_double_base64_round_trips(self):
        # base64x2 = base64 of base64 (the picoCTF "More Cookies" cookie shape).
        inner = bytes(range(32))
        seed = base64.b64encode(base64.b64encode(inner)).decode()
        dec = mitmagick._cbc_seed_decode(seed, "base64x2")
        self.assertEqual(bytes(dec), inner)
        self.assertEqual(mitmagick._cbc_seed_encode(dec, "base64x2", like=seed),
                         seed)

    def test_double_base64_sweep_flips_inner_layer(self):
        inner = bytes(16)
        seed = base64.b64encode(base64.b64encode(inner)).decode()
        cands = sweep(seed, seed_fmt="base64x2", mode="bit")
        self.assertEqual(len(cands), 16 * 8)
        # Each candidate must double-decode to a 16-byte block differing by one.
        d0 = mitmagick._cbc_seed_decode(cands[0], "base64x2")
        self.assertEqual(sum(a != b for a, b in zip(inner, d0)), 1)

    def test_cap_enforced(self):
        # 20000 bytes * 8 bits would be 160k > FUZZ_GEN_LIMIT (100k).
        seed = base64.b64encode(bytes(20000)).decode()
        self.assertEqual(len(sweep(seed, mode="bit")),
                         mitmagick.FUZZ_GEN_LIMIT)


@unittest.skipUnless(_HAVE_CRYPTO, "cryptography not installed")
class RealAES(unittest.TestCase):
    """Prove the crafted ciphertext decrypts to the forced plaintext."""

    def _enc(self, key, iv, pt):
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return c.update(pt) + c.finalize()

    def _dec(self, key, iv, ct):
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return d.update(ct) + d.finalize()

    def test_has_iv_flag_flip(self):
        key, iv = os.urandom(16), os.urandom(16)
        pt = b"aaaaaaaaaaaaaaaa" + b"role=user;x=0000"      # 2 blocks
        seed = base64.b64encode(iv + self._enc(key, iv, pt)).decode()
        (out,), _ = gen(seed, pt.decode("latin-1"), "role=user", "role=ADMN",
                        has_iv=True)
        blob = base64.b64decode(out + "===")
        got = self._dec(key, blob[:16], blob[16:])
        self.assertIn(b"role=ADMN", got)

    def test_no_iv_flag_flip(self):
        key, iv = os.urandom(16), os.urandom(16)
        pt = b"xxxxxxxxxxxxxxxx" + b"role=user;x=0000"
        seed = base64.b64encode(self._enc(key, iv, pt)).decode()   # no IV
        (out,), _ = gen(seed, pt.decode("latin-1"), "role=user", "role=ADMN",
                        has_iv=False)
        got = self._dec(key, iv, base64.b64decode(out + "==="))
        self.assertIn(b"role=ADMN", got)

    def test_blind_sweep_solves_more_cookies(self):
        # "More Cookies" shape: the server holds the key, prepends a random IV,
        # and checks one decrypted admin byte the attacker cannot see. The blind
        # sweep must contain at least one cookie that decrypts to admin != '0',
        # found with NO knowledge of the plaintext or the offset.
        key, iv = os.urandom(16), os.urandom(16)
        pt = b'{"admin":0}' + b"\x05" * 5          # 16 bytes; '0' at offset 9
        admin_off = 9
        seed = base64.b64encode(iv + self._enc(key, iv, pt)).decode()

        def server_grants_flag(cookie_b64):
            blob = base64.b64decode(cookie_b64 + "===")
            try:
                dec = self._dec(key, blob[:16], blob[16:])
            except Exception:
                return False
            return len(dec) > admin_off and dec[admin_off] != ord("0")

        # Sanity: the untouched cookie is NOT admin.
        self.assertFalse(server_grants_flag(seed))
        self.assertTrue(any(server_grants_flag(c)
                            for c in sweep(seed, mode="byte")))


if __name__ == "__main__":
    unittest.main()
