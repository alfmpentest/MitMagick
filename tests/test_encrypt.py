"""Options ▸ Encrypt (the reverse of Crack): every generator is checked against
hashcat's published example hashes (password 'hashcat'), and the popup hashes one
line per text, greys unused options and reports skipped texts."""
import gzip
import os
import tempfile
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()
PW = b'hashcat'


class Vectors(unittest.TestCase):
    """hashcat.net example_hashes."""

    def check(self, label, want, **opts):
        self.assertEqual(R.hash_generate(label, PW, opts), want)

    def test_every_crack_type_has_a_generator(self):
        self.assertEqual(list(R.HASH_MAKERS), list(R._HASHCAT_MODES))

    def test_every_type_generates(self):
        for label in R.HASH_MAKERS:
            out = R.hash_generate(label, 'password1')
            self.assertTrue(out and '\n' not in out, label)

    def test_unsalted(self):
        self.check('MD5', '8743b52063cd84097a65d1633f5c74f5')
        self.check('SHA-1', 'b89eaac7e61417341b710b727768294d0e6a277b')
        self.check('NTLM', 'b4b9b02e6f09a9bd760f388b67351e2b')
        self.check('MySQL4.1/5', 'fcf7c1b8749cf99d88e5f34271d636178fb5d130')
        self.assertEqual(R.hash_generate('LM', PW)[:16], '299bd128c1101fd6')
        self.assertEqual(R.hash_generate('LM', b'')[:32], 'aad3b435b51404ee' * 2)
        self.assertEqual(R._hg_md4(b'').hex(), '31d6cfe0d16ae931b73c59d7e0c089c0')

    def test_salted(self):
        self.check('md5crypt ($1$)', '$1$28772684$iEwNOgGugqO9.bIz5sk8k/',
                   salt='28772684')
        self.check('sha256crypt ($5$)', '$5$rounds=5000$GX7BopJZJxPc/KEK$le16UF8I'
                   '2Anb.rOrn22AUPWvzUETDGefUmAV8AZkGcD',
                   salt='GX7BopJZJxPc/KEK', rounds='5000')
        self.check('sha512crypt ($6$)', '$6$52450745$k5ka2p8bFuSmoVT1tzOyyuaREkkKBc'
                   'CNqoDKzYiJL9RaE8yMnPgh2XzzF0NDrUhgrcLwg78xs1w5pJiypEdFX/',
                   salt='52450745')
        self.check('phpass', '$P$984478476IagS59wHZvyQMArzfx58u.',
                   salt='84478476', rounds='11')
        self.check('MSSQL(2012/2014)', '0x02000102030434ea1b17802fd95ea6316bd61d2c94'
                   '622ca3812793e8fb1672487b5c904a45a31b2ab4a78890d563d2fcf5663e46fe'
                   '797d71550494be50cf4915d3f4d55ec375', salt='01020304')

    def test_bcrypt(self):
        try:
            import bcrypt                                     # noqa: F401
        except ImportError:
            self.skipTest('bcrypt not installed')
        out = R.hash_generate('bcrypt', PW, {'salt': 'LhayLxezLhK1LhWvKxCyLO',
                                             'rounds': '5'})
        self.assertEqual(out[7:], 'LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6')

    def test_netntlmv2(self):
        blob = ('5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e00000000'
                '52920b85f78d013c31cdb3b92f5d765c783030')
        out = R._hg_netntlmv2(PW, 'admin', 'N46iSNekpT',
                              bytes.fromhex('08ca45b7d7ea58ee'), bytes.fromhex(blob))
        self.assertEqual(out, 'admin::N46iSNekpT:08ca45b7d7ea58ee:'
                         '88dcbe4446168966a153a0064958dac6:' + blob)

    def test_wpa(self):
        out = R._hg_wpa_pmkid(b'hashcat!', b'hashcat-essid',
                              bytes.fromhex('fc690c158264'),
                              bytes.fromhex('f4747f87f9f4'))
        self.assertEqual(out, 'WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*'
                         'f4747f87f9f4*686173686361742d6573736964***')

    def test_kerberos(self):
        """hashcat's own TGS-REP / AS-REP examples decrypt, re-seal to the same
        bytes and share the header of the stand-in ticket."""
        for usage, tag, chk, enc in (
            (2, 0x63, '63386d22d359fe42230300d56852c9eb', TGS),
            (8, 0x79, '3e156ada591263b8aab0965f5aebd837', ASREP)):
            chk, enc = bytes.fromhex(chk), bytes.fromhex(enc)
            k1 = R._hg_hmac_md5(R._hg_md4(R._hg_u16(PW)),
                                usage.to_bytes(4, 'little'))
            plain = R._hg_rc4(R._hg_hmac_md5(k1, chk), enc)
            self.assertEqual(plain[8], tag)
            self.assertEqual(R._hg_krb_rc4(PW, usage, plain), (chk, enc))
            self.assertEqual(R._hg_krb_plain(tag)[8:10], bytes((tag, 0x82)))

    def test_jwt_signature(self):
        import hmac
        head, _, sig = R.hash_generate('JWT (HS256)', PW).rpartition('.')
        want = hmac.new(PW, head.encode(), 'sha256').digest()
        self.assertEqual(R.base64.urlsafe_b64decode(sig + '='), want)

    def test_blank_salt_is_random(self):
        self.assertNotEqual(R.hash_generate('md5crypt ($1$)', PW),
                            R.hash_generate('md5crypt ($1$)', PW))

    def test_bad_options(self):
        for label, opts in (('md5crypt ($1$)', {'salt': 'a$b'}),
                            ('phpass', {'salt': 'short'}),
                            ('bcrypt', {'rounds': '31'}),
                            ('NetNTLMv2', {'salt': 'xyz'}),
                            ('NetNTLMv2', {'user': 'a:b'})):
            with self.assertRaises(ValueError) as cm:
                R.hash_generate(label, PW, opts)
            self.assertNotIsInstance(cm.exception, R.HashSkip)
        with self.assertRaises(R.HashSkip):
            R.hash_generate('WPA-PBKDF2 (22000)', b'short')


TGS = ('891ad31d09ab89c6b3b8c5e5de6c06a7f49fd559d7a9a3c32576c8fedf705376cea582ab5938'
       'f7fc8bc741acf05c5990741b36ef4311fe3562a41b70a4ec6ecba849905f2385bb3799d92499'
       '909658c7287c49160276bca0006c350b0db4fd387adc27c01e9e9ad0c20ed53a7e6356dee245'
       '2e35eca2a6a1d1432796fc5c19d068978df74d3d0baf35c77de12456bf1144b6a750d11f5580'
       '5f5a16ece2975246e2d026dce997fba34ac8757312e9e4e6272de35e20d52fb668c5ed')
ASREP = ('007497cb51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279'
         'c6c573679bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dccab95'
         'e8c8ebfdc75f438a0797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4d5158ccc4b2'
         '24b52894fadfba3957dfe4b6b8f5f9f9fe422811a314768673e0c924340b8ccb84775ce9defa'
         'a3baa0910b676ad0036d13032b0dd94e3b13903cc738a7b6d00b0b3c210d1f972a6c7cae9bd3'
         'c959acf7565be528fc179118f28c679f6deeee1456f0781eb8154e18e49cb27b64bf74cd7112'
         'a0ebae2102ac')


@unittest.skipIf(_root is None, 'no display')
class Popup(unittest.TestCase):
    def make(self, sel=''):
        dlg = R._EncryptDialog(_root, sel)
        self.addCleanup(settle)
        self.addCleanup(lambda: dlg.winfo_exists() and dlg._on_close())
        return dlg

    def run_dlg(self, dlg):
        dlg._start()
        end = time.time() + 20
        while dlg._running and time.time() < end:
            dlg.update()
            time.sleep(0.01)
        self.assertFalse(dlg._running)
        return dlg.out.get('1.0', 'end-1c').split('\n')

    def test_status_bar_and_box_on_the_texts_line_at_right_border(self):
        # Owner's ask: the status bar + status square moved off the bottom button
        # bar onto the Text(s): header line, the square pinned to the right border.
        dlg = self.make('x')
        dlg.update_idletasks()
        row = dlg._result_box.master               # the Text(s): header row
        # the row holds the Text(s): label
        self.assertTrue(any(isinstance(w, R.tk.Label)
                            and 'Text(s)' in str(w.cget('text'))
                            for w in row.winfo_children()))
        # status square flush to the row's right border
        gap = ((row.winfo_rootx() + row.winfo_width())
               - (dlg._result_box.winfo_rootx() + dlg._result_box.winfo_width()))
        self.assertLess(gap, 6)
        # neither widget is left sitting in the bottom button bar
        self.assertIsNot(row, dlg.run_btn.master)

    def test_loading_bar_matches_the_main_window_loading_bar_footprint(self):
        # Owner's ask: the loading bar is the same size as the main window's
        # loading bar — a Chicago95Progress(150, 16), which renders at its fitted
        # canvas plus a 2px border all round, NOT a bare 150×16 (that clipped it).
        dlg = self.make('x')
        dlg.update_idletasks()
        sbf = dlg._status.master                   # the fixed-size container
        bd = R.Chicago95Progress.BD
        want = (R.Chicago95Progress.fit(150)[1] + 2 * bd, 16 + 2 * bd)
        self.assertEqual((int(sbf.cget('width')), int(sbf.cget('height'))), want)
        self.assertIs(sbf.master, dlg._result_box.master)   # on the Text(s) row

    def test_gap_below_the_loading_bar(self):
        # Owner's ask: a gap between the loading bar and the Text(s) box, the same
        # size the Crack popup puts under its loading bar (~4px).
        dlg = self.make('x')
        dlg.update_idletasks()
        bar = dlg._status.master
        box = dlg.texts.master
        gap = box.winfo_rooty() - (bar.winfo_rooty() + bar.winfo_height())
        self.assertGreaterEqual(gap, 4)

    def test_hashes_each_line_and_formats(self):
        dlg = self.make('hashcat\n\na b ')
        md5 = [R.hashlib.md5(t).hexdigest() for t in (b'hashcat', b'a b ')]
        self.assertEqual(self.run_dlg(dlg), md5)
        self.assertEqual(dlg._result_box.state, 'success')
        dlg._fmt.set('pair')
        dlg._show_results()
        self.assertEqual(dlg.out.get('1.0', 'end-1c'),
                         '%s:hashcat\n%s:a b ' % tuple(md5))

    def test_unused_options_are_greyed(self):
        dlg = self.make()
        for label, (_f, salt, rounds, user, domain) in R.HASH_MAKERS.items():
            dlg._type_var.set(label)
            dlg._set_type(label)
            self.assertEqual(dlg.mode.get(), R._HASHCAT_MODES[label])
            for w, on in ((dlg.salt, salt), (dlg.rounds, rounds),
                          (dlg.user, user), (dlg.domain, domain)):
                self.assertEqual(str(w.cget('state')),
                                 'normal' if on else 'disabled', label)

    def test_skipped_text_is_reported(self):
        dlg = self.make('short\nlongenough')
        dlg._type_var.set('WPA-PBKDF2 (22000)')
        dlg._set_type('WPA-PBKDF2 (22000)')
        self.assertEqual(len(self.run_dlg(dlg)), 1)
        self.assertIn('1 skipped', dlg._status.get())
        self.assertEqual(dlg._result_box.state, 'fail')

    def test_load_wordlist_into_texts_gz_and_cap(self):
        # The Source/Wordlist row is gone; 'Load wordlist…' (by -m) loads a file's
        # words straight into the Text(s) box, capped at the first _MAX.
        fd, path = tempfile.mkstemp(suffix='.gz')
        os.close(fd)
        self.addCleanup(os.remove, path)
        with gzip.open(path, 'wb') as f:
            f.write(b'one\r\ntwo\nthree\n')
        dlg = self.make()
        self.assertFalse(hasattr(dlg, '_source'))      # no Source radios
        self.assertFalse(hasattr(dlg, 'wordlist'))     # no Wordlist entry
        dlg._MAX = 2
        with mock.patch.object(R.filedialog, 'askopenfilename', return_value=path), \
                mock.patch.object(R.messagebox, 'showinfo') as info:
            dlg._load_wordlist()
        self.assertEqual(dlg.texts.get('1.0', 'end-1c'), 'one\ntwo')   # capped
        info.assert_called_once()                                      # 'first 2'
        self.assertEqual(self.run_dlg(dlg), [R.hashlib.md5(w).hexdigest()
                                             for w in (b'one', b'two')])

    def test_copy_button_is_named_copy_output(self):
        dlg = self.make()
        texts = {str(w.cget('text')) for w in dlg.run_btn.master.winfo_children()
                 if isinstance(w, R.Btn)}
        self.assertIn(' Copy output ', texts)

    def test_empty_input_is_refused(self):
        dlg = self.make()
        with mock.patch.object(R.messagebox, 'showerror') as err:
            dlg._start()
        err.assert_called_once()
        self.assertFalse(dlg._running)

    def test_menu_row_opens_it_on_the_selection(self):
        rows = dict(R.tools_rows([], _root))
        with mock.patch.dict(R.__dict__, {'_EncryptDialog': mock.Mock()}), \
                mock.patch.dict(R.__dict__, {'_menu_selection': lambda w: 'abc'}):
            rows['Encrypter']()
            R.__dict__['_EncryptDialog'].assert_called_once_with(_root, 'abc')


if __name__ == '__main__':
    unittest.main()
