"""Feature #4: Fuzzer payload generators + per-payload processors.

Pure/import-safe. Anchors below are the exact ones frontend published.
"""
import unittest

from _bootstrap import mitmagick

proc = mitmagick.fuzz_process_payload
gen_num = mitmagick.fuzz_gen_number_range
gen_bf = mitmagick.fuzz_gen_bruteforce
gen_re = mitmagick.fuzz_gen_regex


class Processors(unittest.TestCase):
    def test_processor_menu_keys(self):
        keys = [k for k, _label in mitmagick.FUZZ_PROCESSORS]
        for expected in ("url", "url_all", "base64", "base64url", "hex",
                         "octal", "html", "unicode", "upper", "lower",
                         "md5", "sha1", "sha256", "sha512"):
            self.assertIn(expected, keys)

    def test_empty_chain_is_identity(self):
        self.assertEqual(proc("abc", []), "abc")
        self.assertEqual(proc("abc", None), "abc")

    def test_url_anchor(self):
        self.assertEqual(proc("a b", ["url"]), "a%20b")

    def test_chain_applies_left_to_right(self):
        # "a b" -> upper -> "A B" -> url-encode -> "A%20B"
        self.assertEqual(proc("a b", ["upper", "url"]), "A%20B")

    def test_unknown_key_skipped(self):
        self.assertEqual(proc("abc", ["definitely-not-a-processor"]), "abc")

    def test_label_lookup(self):
        self.assertIsInstance(mitmagick.fuzz_proc_label("url"), str)


class EncoderEncrypterChain(unittest.TestCase):
    """Processors ▾ → Encoder / Encrypter: the per-position transform chain.
    Encoders are the reversible codings, encrypters the one-way hashes; each
    transform wraps the running value in a prefix/suffix and runs ONE mode."""
    chain = staticmethod(mitmagick.fuzz_apply_chain)

    def test_mode_split_encoders_vs_encrypters(self):
        enc = [k for k, _l in mitmagick.FUZZ_ENCODERS]
        cry = [k for k, _l in mitmagick.FUZZ_ENCRYPTERS]
        self.assertEqual(cry, ["md5", "sha1", "sha256", "sha512"])
        self.assertNotIn("md5", enc)         # hashes are NOT encoders
        for k in ("url", "base64", "hex", "upper"):
            self.assertIn(k, enc)
        # the two halves partition FUZZ_PROCESSORS exactly
        self.assertEqual(sorted(enc + cry),
                         sorted(k for k, _l in mitmagick.FUZZ_PROCESSORS))

    def test_empty_chain_is_identity(self):
        self.assertEqual(self.chain("FUZZ", []), "FUZZ")
        self.assertEqual(self.chain("FUZZ", None), "FUZZ")

    def test_single_encoder_wraps_then_encodes(self):
        import base64
        c = [{"kind": "encoder", "mode": "base64",
              "prefix": "prefix:", "suffix": ":suffix"}]
        self.assertEqual(self.chain("FUZZ", c),
                         base64.b64encode(b"prefix:FUZZ:suffix").decode())

    def test_encrypter_hashes_wrapped_value(self):
        import hashlib
        c = [{"kind": "encrypter", "mode": "sha256",
              "prefix": "s", "suffix": ""}]
        self.assertEqual(self.chain("x", c),
                         hashlib.sha256(b"sx").hexdigest())

    def test_encode_then_hash_order_matters(self):
        import base64, hashlib
        b64 = base64.b64encode(b"hi").decode()
        c = [{"kind": "encoder", "mode": "base64", "prefix": "", "suffix": ""},
             {"kind": "encrypter", "mode": "sha256", "prefix": "", "suffix": ""}]
        self.assertEqual(self.chain("hi", c),
                         hashlib.sha256(b64.encode()).hexdigest())
        # reversed order gives a different result (hash is run first)
        self.assertNotEqual(self.chain("hi", list(reversed(c))),
                            self.chain("hi", c))


class NumberRange(unittest.TestCase):
    def test_inclusive(self):
        self.assertEqual(gen_num(1, 3), ["1", "2", "3"])

    def test_zero_pad_anchor(self):
        self.assertEqual(gen_num(1, 3, 1, 3), ["001", "002", "003"])

    def test_negative_step_counts_down(self):
        self.assertEqual(gen_num(3, 1, -1), ["3", "2", "1"])

    def test_hex_base_lowercase(self):
        self.assertEqual(gen_num(10, 12, 1, 0, 16), ["a", "b", "c"])

    def test_step_zero_raises(self):
        with self.assertRaises(ValueError):
            gen_num(1, 3, 0)


class Bruteforce(unittest.TestCase):
    def test_anchor(self):
        self.assertEqual(sorted(gen_bf("ab", 2, 2)),
                         ["aa", "ab", "ba", "bb"])

    def test_named_charset(self):
        names = {n for n, _c in mitmagick.FUZZ_CHARSETS}
        self.assertTrue({"digits", "lower", "upper", "alpha", "alnum", "hex"}
                        <= names)
        out = gen_bf("digits", 1, 1)
        self.assertEqual(sorted(out), list("0123456789"))

    def test_shorter_first(self):
        out = gen_bf("ab", 1, 2)
        self.assertLess(out.index("a"), out.index("aa"))

    def test_empty_set_raises(self):
        with self.assertRaises(ValueError):
            gen_bf("", 1, 2)


class RegexGen(unittest.TestCase):
    def test_alternation_anchor(self):
        self.assertEqual(sorted(gen_re("(cat|dog)s")), ["cats", "dogs"])

    def test_charclass_range(self):
        self.assertEqual(sorted(gen_re("[a-c]")), ["a", "b", "c"])

    def test_empty_pattern_raises(self):
        with self.assertRaises(ValueError):
            gen_re("")


if __name__ == "__main__":
    unittest.main()
