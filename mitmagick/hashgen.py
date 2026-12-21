# ── mitmagick/hashgen.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Hash generation — Options ▸ Encrypt, the reverse of Crack: plaintext → a hash in
# the exact format hashcat reads for that -m mode. Every type Crack lists has its
# generator here. Pure (no Tk, no external tool). MD4 / RC4 / md5crypt / sha-crypt /
# phpass are written out because OpenSSL 3 and Python 3.13 no longer provide them;
# bcrypt needs the `bcrypt` package (only that type fails without it).
# ─────────────────────────────────────────────
import hmac as _hg_hmac
import secrets as _hg_secrets
import struct as _hg_struct


class HashSkip(ValueError):
    """This ONE plaintext can't be hashed as the type (the others still can)."""


_HG_B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
_HG_BCRYPT64 = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'


# ── primitives ───────────────────────────────────────────────────────
def _hg_md4(data):
    """MD4 digest (RFC 1320)."""
    m = 0xFFFFFFFF
    msg = data + b'\x80' + b'\0' * ((55 - len(data)) % 64)
    msg += _hg_struct.pack('<Q', len(data) * 8)
    st = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    rounds = (
        (lambda x, y, z: (x & y) | (~x & z), 0, (3, 7, 11, 19),
         range(16)),
        (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999, (3, 5, 9, 13),
         (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (3, 9, 11, 15),
         (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)))
    for off in range(0, len(msg), 64):
        x = _hg_struct.unpack('<16I', msg[off:off + 64])
        a, b, c, d = st
        for fn, k, shifts, order in rounds:
            for i, idx in enumerate(order):
                t = (a + (fn(b, c, d) & m) + x[idx] + k) & m
                s = shifts[i % 4]
                a, b, c, d = d, ((t << s) | (t >> (32 - s))) & m, b, c
        st = [(p + q) & m for p, q in zip(st, (a, b, c, d))]
    return _hg_struct.pack('<4I', *st)


def _hg_rc4(key, data):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def _hg_des(key7, block):
    """One DES-ECB block under a 7-byte key (the LM key expansion)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    try:                                     # moved here in newer releases
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    n = int.from_bytes(key7, 'big')
    key = bytes(((n >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def _hg_hmac_md5(key, data):
    return _hg_hmac.new(key, data, 'md5').digest()


def _hg_u16(pw):
    """`pw` as UTF-16LE, the way Windows hashes passwords."""
    try:
        return pw.decode('utf-8').encode('utf-16-le')
    except UnicodeDecodeError:               # a legacy-encoded wordlist line
        return pw.decode('latin-1').encode('utf-16-le')


def _hg_to64(value, n):
    out = ''
    for _ in range(n):
        out += _HG_B64[value & 63]
        value >>= 6
    return out


def _hg_rand(n, alphabet=_HG_B64):
    return ''.join(_hg_secrets.choice(alphabet) for _ in range(n))


# ── crypt-style hashes ───────────────────────────────────────────────
def _hg_md5crypt(pw, salt):
    s = salt.encode()
    alt = hashlib.md5(pw + s + pw).digest()
    buf = pw + b'$1$' + s + (alt * (len(pw) // 16 + 1))[:len(pw)]
    i = len(pw)
    while i:
        buf += b'\0' if i & 1 else pw[:1]
        i >>= 1
    d = hashlib.md5(buf).digest()
    for i in range(1000):
        b = pw if i & 1 else d
        if i % 3:
            b += s
        if i % 7:
            b += pw
        b += d if i & 1 else pw
        d = hashlib.md5(b).digest()
    out = ''.join(_hg_to64(d[a] << 16 | d[b] << 8 | d[c], 4) for a, b, c in (
        (0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)))
    return '$1$%s$%s%s' % (salt, out, _hg_to64(d[11], 2))


def _hg_shacrypt(pw, salt, rounds, bits):
    """sha256crypt / sha512crypt (Drepper's spec); `rounds` None = 5000, unstated."""
    H = hashlib.sha256 if bits == 256 else hashlib.sha512
    size, s = bits // 8, salt.encode()
    alt = H(pw + s + pw).digest()
    buf = pw + s + (alt * (len(pw) // size + 1))[:len(pw)]
    i = len(pw)
    while i:
        buf += alt if i & 1 else pw
        i >>= 1
    d = H(buf).digest()
    p = (H(pw * len(pw)).digest() * (len(pw) // size + 1))[:len(pw)]
    sp = (H(s * (16 + d[0])).digest() * (len(s) // size + 1))[:len(s)]
    for i in range(5000 if rounds is None else rounds):
        b = p if i & 1 else d
        if i % 3:
            b += sp
        if i % 7:
            b += p
        b += d if i & 1 else p
        d = H(b).digest()
    if bits == 256:
        a, b, c, out = 0, 10, 20, ''
        for _ in range(10):
            out += _hg_to64(d[a] << 16 | d[b] << 8 | d[c], 4)
            a, b, c = c + 1, a + 1, b + 1
        out += _hg_to64(d[31] << 8 | d[30], 3)
    else:
        a, b, c, out = 0, 21, 42, ''
        for _ in range(21):
            out += _hg_to64(d[a] << 16 | d[b] << 8 | d[c], 4)
            a, b, c = b + 1, c + 1, a + 1
        out += _hg_to64(d[63], 2)
    return '$%s$%s%s$%s' % ('5' if bits == 256 else '6',
                            '' if rounds is None else 'rounds=%d$' % rounds,
                            salt, out)


def _hg_phpass(pw, salt, cost):
    d = hashlib.md5(salt.encode() + pw).digest()
    for _ in range(1 << cost):
        d = hashlib.md5(d + pw).digest()
    out = ''.join(_hg_to64(int.from_bytes(d[i:i + 3], 'little'), 4)
                  for i in range(0, 15, 3))
    return '$P$%s%s%s%s' % (_HG_B64[cost], salt, out, _hg_to64(d[15], 2))


def _hg_bcrypt(pw, salt, cost):
    try:
        import bcrypt
    except ImportError:
        dbg_warn('bcrypt package missing', cat='hashgen', hash_type='bcrypt')
        raise ValueError('bcrypt needs the Python package: pip install bcrypt')
    if b'\0' in pw:
        raise HashSkip('bcrypt cannot hash a NUL byte')
    setting = ('$2b$%02d$%s' % (cost, salt)).encode()
    return bcrypt.hashpw(pw[:72], setting).decode()    # bcrypt reads 72 bytes


# ── Windows / network hashes ─────────────────────────────────────────
def _hg_lm(pw):
    try:
        up = pw.decode('utf-8').upper().encode('cp437')
    except UnicodeError:
        raise HashSkip('LM needs characters of the DOS code page')
    if len(up) > 14:
        raise HashSkip('LM passwords are at most 14 characters')
    up = up.ljust(14, b'\0')
    return (_hg_des(up[:7], b'KGS!@#$%') + _hg_des(up[7:], b'KGS!@#$%')).hex()


def _hg_netntlmv2(pw, user, domain, challenge, blob):
    key = _hg_hmac_md5(_hg_md4(_hg_u16(pw)),
                       (user.upper() + domain).encode('utf-16-le'))
    proof = _hg_hmac_md5(key, challenge + blob)
    return '%s::%s:%s:%s:%s' % (user, domain, challenge.hex(), proof.hex(),
                                blob.hex())


def _hg_ntlmv2_blob(domain):
    av = domain.encode('utf-16-le')
    stamp = int((time.time() + 11644473600) * 10 ** 7)      # Windows FILETIME
    return (b'\x01\x01' + b'\0' * 6 + _hg_struct.pack('<Q', stamp)
            + _hg_secrets.token_bytes(8) + b'\0' * 4
            + _hg_struct.pack('<HH', 2, len(av)) + av + b'\0' * 8)


def _hg_krb_rc4(pw, usage, plain):
    """Kerberos etype 23 seal of `plain`: (checksum, edata)."""
    k1 = _hg_hmac_md5(_hg_md4(_hg_u16(pw)), _hg_struct.pack('<I', usage))
    chk = _hg_hmac_md5(k1, plain)
    return chk, _hg_rc4(_hg_hmac_md5(k1, chk), plain)


def _hg_krb_plain(tag):
    """A stand-in ticket body: confounder + the DER header hashcat checks for +
    random filler (no real ticket is involved)."""
    body = _hg_secrets.token_bytes(256)
    seq = b'\x30\x82' + _hg_struct.pack('>H', len(body)) + body
    return (_hg_secrets.token_bytes(8) + bytes((tag, 0x82))
            + _hg_struct.pack('>H', len(seq)) + seq)


def _hg_wpa_pmkid(pw, ssid, ap, sta):
    if not 8 <= len(pw) <= 63:
        raise HashSkip('WPA passwords are 8 to 63 characters')
    pmk = hashlib.pbkdf2_hmac('sha1', pw, ssid, 4096, 32)
    pmkid = _hg_hmac.new(pmk, b'PMK Name' + ap + sta, 'sha1').digest()[:16]
    return 'WPA*01*%s*%s*%s*%s***' % (pmkid.hex(), ap.hex(), sta.hex(), ssid.hex())


def _hg_jwt_hs256(pw, payload):
    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b'=')
    head = b64(b'{"alg":"HS256","typ":"JWT"}') + b'.' + b64(payload.encode())
    return (head + b'.' + b64(_hg_hmac.new(pw, head, 'sha256').digest())).decode()


# ── options ──────────────────────────────────────────────────────────
def _hg_salt(o, n, exact=False):
    """The typed salt checked for a crypt-style hash, or a random one."""
    s = o.get('salt', '')
    if not s:
        return _hg_rand(n)
    if any(c not in _HG_B64 for c in s):
        raise ValueError('Salt may only use letters, digits, "." and "/".')
    if len(s) > n or (exact and len(s) != n):
        raise ValueError('Salt must be %s%d characters.'
                         % ('' if exact else 'at most ', n))
    return s


def _hg_bcrypt_salt(o):
    s = o.get('salt', '')
    if not s:                # the 22nd character only carries 2 bits
        return _hg_rand(21, _HG_BCRYPT64) + _hg_rand(1, '.Oeu')
    if (len(s) != 22 or any(c not in _HG_BCRYPT64 for c in s)
            or s[21] not in '.Oeu'):
        raise ValueError('bcrypt salt must be 22 characters (letters, digits, '
                         '"." and "/"), the last one of . O e u.')
    return s


def _hg_hex(o, n, what):
    s = o.get('salt', '')
    if not s:
        return _hg_secrets.token_bytes(n)
    if not re.fullmatch('[0-9a-fA-F]{%d}' % (2 * n), s):
        raise ValueError('%s must be %d hexadecimal digits.' % (what, 2 * n))
    return bytes.fromhex(s)


def _hg_num(o, lo, hi, default, what):
    s = o.get('rounds', '')
    if not s:
        return default
    if not re.fullmatch('[0-9]{1,9}', s) or not lo <= int(s) <= hi:
        raise ValueError('%s must be a number from %d to %d.' % (what, lo, hi))
    return int(s)


def _hg_name(o, key, default):
    s = o.get(key, '') or default
    if any(c in ':*$' or not c.isprintable() for c in s):
        raise ValueError('%s may not contain : * or $.' % key.capitalize())
    return s


def _hg_ssid(o):
    s = (o.get('salt', '') or 'MitMagick').encode()
    if len(s) > 32:
        raise ValueError('SSID must be at most 32 bytes.')
    return s


def _hg_mk_tgs(pw, o):
    user, realm = _hg_name(o, 'user', 'user'), _hg_name(o, 'domain', 'DOMAIN.LOCAL')
    chk, enc = _hg_krb_rc4(pw, 2, _hg_krb_plain(0x63))
    return '$krb5tgs$23$*%s$%s$cifs/host.%s*$%s$%s' % (
        user, realm, realm.lower(), chk.hex(), enc.hex())


def _hg_mk_asrep(pw, o):
    user, realm = _hg_name(o, 'user', 'user'), _hg_name(o, 'domain', 'DOMAIN.LOCAL')
    chk, enc = _hg_krb_rc4(pw, 8, _hg_krb_plain(0x79))
    return '$krb5asrep$23$%s@%s:%s$%s' % (user, realm, chk.hex(), enc.hex())


def _hg_mk_netntlmv2(pw, o):
    domain = _hg_name(o, 'domain', 'DOMAIN')
    return _hg_netntlmv2(pw, _hg_name(o, 'user', 'user'), domain,
                         _hg_hex(o, 8, 'Challenge'), _hg_ntlmv2_blob(domain))


def _hg_mk_mssql(pw, o):
    salt = _hg_hex(o, 4, 'Salt')
    return '0x0200' + salt.hex() + hashlib.sha512(_hg_u16(pw) + salt).hexdigest()


def _hg_raw(name):
    return lambda pw, o: hashlib.new(name, pw).hexdigest()


# label (same as Crack's presets) -> (make(pw, opts), salt-field label or '',
# rounds-field label or '', uses user, uses domain)
HASH_MAKERS = {
    'MD5': (_hg_raw('md5'), '', '', False, False),
    'SHA-1': (_hg_raw('sha1'), '', '', False, False),
    'SHA-256': (_hg_raw('sha256'), '', '', False, False),
    'SHA-512': (_hg_raw('sha512'), '', '', False, False),
    'SHA-224': (_hg_raw('sha224'), '', '', False, False),
    'SHA-384': (_hg_raw('sha384'), '', '', False, False),
    'NTLM': (lambda pw, o: _hg_md4(_hg_u16(pw)).hex(), '', '', False, False),
    'LM': (lambda pw, o: _hg_lm(pw), '', '', False, False),
    'NetNTLMv2': (_hg_mk_netntlmv2, 'Challenge:', '', True, True),
    'bcrypt': (lambda pw, o: _hg_bcrypt(
        pw, _hg_bcrypt_salt(o), _hg_num(o, 4, 18, 10, 'Cost')),
        'Salt:', 'Cost:', False, False),
    'md5crypt ($1$)': (lambda pw, o: _hg_md5crypt(pw, _hg_salt(o, 8)),
                       'Salt:', '', False, False),
    'sha256crypt ($5$)': (lambda pw, o: _hg_shacrypt(
        pw, _hg_salt(o, 16), _hg_num(o, 1000, 999999, None, 'Rounds'), 256),
        'Salt:', 'Rounds:', False, False),
    'sha512crypt ($6$)': (lambda pw, o: _hg_shacrypt(
        pw, _hg_salt(o, 16), _hg_num(o, 1000, 999999, None, 'Rounds'), 512),
        'Salt:', 'Rounds:', False, False),
    'phpass': (lambda pw, o: _hg_phpass(
        pw, _hg_salt(o, 8, exact=True), _hg_num(o, 7, 20, 11, 'Cost')),
        'Salt:', 'Cost:', False, False),
    'MySQL4.1/5': (lambda pw, o: hashlib.sha1(
        hashlib.sha1(pw).digest()).hexdigest(), '', '', False, False),
    'MSSQL(2012/2014)': (_hg_mk_mssql, 'Salt:', '', False, False),
    'WPA-PBKDF2 (22000)': (lambda pw, o: _hg_wpa_pmkid(
        pw, _hg_ssid(o), _hg_secrets.token_bytes(6), _hg_secrets.token_bytes(6)),
        'SSID:', '', False, False),
    'Kerberos TGS-REP (13100)': (_hg_mk_tgs, '', '', True, True),
    'Kerberos AS-REP (18200)': (_hg_mk_asrep, '', '', True, True),
    'JWT (HS256)': (lambda pw, o: _hg_jwt_hs256(
        pw, o.get('salt', '') or '{"sub":"user"}'), 'Payload:', '', False, False),
}


def hash_generate(label, plaintext, opts=None):
    """The hash of `plaintext` (str or bytes) as type `label`. `opts` holds the
    salt / rounds / user / domain strings; a blank one is random or the default.
    ValueError on a bad option, HashSkip when this plaintext can't be hashed."""
    pw = plaintext.encode('utf-8') if isinstance(plaintext, str) else plaintext
    return HASH_MAKERS[label][0](pw, opts or {})
