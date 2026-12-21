# ── mitmagick/tools.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Token signing — forge JWT / RFC 9421 / DPoP / SXG / HMAC-webhook signatures for
# authorised testing (alg confusion, key confusion, alg:none, weak secrets…). Real
# cryptographic signing via `cryptography` (RSA / ECDSA / EdDSA) + hmac/hashlib.
# ─────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives import hashes as _ch_hashes
    from cryptography.hazmat.primitives import serialization as _ch_ser
    from cryptography.hazmat.primitives.asymmetric import (
        rsa as _ch_rsa, ec as _ch_ec, ed25519 as _ch_ed, padding as _ch_pad)
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature as _ch_decode_dss)
    _HAVE_CRYPTO = True
except Exception:
    dbg_warn('cryptography library unavailable; asymmetric signing disabled',
             cat='sign')
    _HAVE_CRYPTO = False

import hmac as _hmaclib

# alg label -> (crypto kind, hash name).  Shared by JWT and DPoP (both are JWS).
_JWS_ALG_SPEC = {
    'HS256': ('hmac', 'sha256'), 'HS384': ('hmac', 'sha384'),
    'HS512': ('hmac', 'sha512'),
    'RS256': ('rsa-pkcs1', 'sha256'), 'RS384': ('rsa-pkcs1', 'sha384'),
    'RS512': ('rsa-pkcs1', 'sha512'),
    'PS256': ('rsa-pss', 'sha256'), 'PS384': ('rsa-pss', 'sha384'),
    'PS512': ('rsa-pss', 'sha512'),
    'ES256': ('ecdsa-p256', 'sha256'), 'ES384': ('ecdsa-p384', 'sha384'),
    'ES512': ('ecdsa-p521', 'sha512'), 'ES256K': ('ecdsa-secp256k1', 'sha256'),
    'EdDSA': ('ed25519', None), 'none': ('none', None),
}
_RFC9421_ALG_SPEC = {
    'hmac-sha256': ('hmac', 'sha256'),
    'rsa-pss-sha512': ('rsa-pss', 'sha512'),
    'rsa-v1_5-sha256': ('rsa-pkcs1', 'sha256'),
    'ecdsa-p256-sha256': ('ecdsa-p256', 'sha256'),
    'ecdsa-p384-sha384': ('ecdsa-p384', 'sha384'),
    'ed25519': ('ed25519', None),
}
_SXG_ALG_SPEC = {
    'ecdsa-p256-sha256': ('ecdsa-p256', 'sha256'),
    'ecdsa-p384-sha384': ('ecdsa-p384', 'sha384'),
}
_HMAC_WEBHOOK_SPEC = {
    'HMAC-SHA1': 'sha1', 'HMAC-SHA256': 'sha256',
    'HMAC-SHA512': 'sha512', 'HMAC-MD5': 'md5',
}

# EC kind -> (curve class | None, JWK crv name, raw coord/half-sig byte length).
_EC_CURVE = {
    'ecdsa-p256': (_ch_ec.SECP256R1 if _HAVE_CRYPTO else None, 'P-256', 32),
    'ecdsa-p384': (_ch_ec.SECP384R1 if _HAVE_CRYPTO else None, 'P-384', 48),
    'ecdsa-p521': (_ch_ec.SECP521R1 if _HAVE_CRYPTO else None, 'P-521', 66),
    'ecdsa-secp256k1': (_ch_ec.SECP256K1 if _HAVE_CRYPTO else None,
                        'secp256k1', 32),
}

# Menu structure: category -> ordered algorithm labels (every usable technique).
_SIGN_CATEGORIES = [
    ('JWT', ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512',
             'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512',
             'ES256K', 'EdDSA', 'none']),
    ('RFC 9421', ['hmac-sha256', 'rsa-pss-sha512', 'rsa-v1_5-sha256',
                  'ecdsa-p256-sha256', 'ecdsa-p384-sha384', 'ed25519']),
    ('DPoP', ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
              'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA']),
    ('SXG', ['ecdsa-p256-sha256', 'ecdsa-p384-sha384']),
    ('HMAC Webhooks', ['HMAC-SHA1', 'HMAC-SHA256', 'HMAC-SHA512', 'HMAC-MD5']),
    # Flask / itsdangerous signed cookie — the "algorithm" leaf is the HMAC digest
    # (Flask's default is sha1); the salt / key-derivation are set in the Flask row.
    ('Flask cookie', ['sha1', 'sha256', 'sha512', 'sha384', 'md5']),
]

# itsdangerous key-derivation modes (Flask's session signer defaults to 'hmac').
_FLASK_KEY_DERIV = ('hmac', 'django-concat', 'concat', 'none')
_FLASK_DEFAULT_SALT = 'cookie-session'


def _sign_spec(category, alg):
    """(crypto kind, hash name) for a (category, algorithm) leaf."""
    if category == 'HMAC Webhooks':
        return ('hmac', _HMAC_WEBHOOK_SPEC[alg])
    if category == 'RFC 9421':
        return _RFC9421_ALG_SPEC[alg]
    if category == 'SXG':
        return _SXG_ALG_SPEC[alg]
    if category == 'Flask cookie':
        return ('flask', alg)          # alg == the HMAC digest name
    return _JWS_ALG_SPEC[alg]          # JWT, DPoP


def _b64u(b):
    """base64url without padding (the JOSE encoding)."""
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')


def _int_b64u(n, size):
    return _b64u(n.to_bytes(size, 'big'))


def _hashobj(name):
    return {'sha1': _ch_hashes.SHA1, 'sha256': _ch_hashes.SHA256,
            'sha384': _ch_hashes.SHA384, 'sha512': _ch_hashes.SHA512}[name]()


def sign_generate_key(kind):
    """Generate a fresh private-key object appropriate for `kind`."""
    if kind in ('rsa-pkcs1', 'rsa-pss'):
        return _ch_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == 'ed25519':
        return _ch_ed.Ed25519PrivateKey.generate()
    if kind in _EC_CURVE:
        return _ch_ec.generate_private_key(_EC_CURVE[kind][0]())
    raise ValueError('no keypair for kind %r' % kind)


def sign_private_pem(key):
    return key.private_bytes(_ch_ser.Encoding.PEM, _ch_ser.PrivateFormat.PKCS8,
                             _ch_ser.NoEncryption()).decode()


def sign_public_pem(key):
    return key.public_key().public_bytes(
        _ch_ser.Encoding.PEM,
        _ch_ser.PublicFormat.SubjectPublicKeyInfo).decode()


def sign_load_private(pem):
    return _ch_ser.load_pem_private_key(pem.encode(), password=None)


def sign_public_jwk(key, kind):
    """Public JWK for the generated key (for DPoP headers / verifier config)."""
    pub = key.public_key()
    if kind in ('rsa-pkcs1', 'rsa-pss'):
        nums = pub.public_numbers()
        return {'kty': 'RSA',
                'n': _int_b64u(nums.n, (nums.n.bit_length() + 7) // 8),
                'e': _int_b64u(nums.e, (nums.e.bit_length() + 7) // 8)}
    if kind == 'ed25519':
        raw = pub.public_bytes(_ch_ser.Encoding.Raw, _ch_ser.PublicFormat.Raw)
        return {'kty': 'OKP', 'crv': 'Ed25519', 'x': _b64u(raw)}
    if kind in _EC_CURVE:
        crv, size = _EC_CURVE[kind][1], _EC_CURVE[kind][2]
        nums = pub.public_numbers()
        return {'kty': 'EC', 'crv': crv,
                'x': _int_b64u(nums.x, size), 'y': _int_b64u(nums.y, size)}
    return {}


def sign_raw(kind, hashname, msg, key, ec_raw_size=None):
    """Sign `msg` (bytes). `key` is a secret (bytes) for 'hmac', else a private-key
    object. ECDSA returns raw r||s when `ec_raw_size` is given (JWS/RFC 9421), else
    ASN.1 DER (SXG)."""
    if kind == 'none':
        return b''
    if kind == 'hmac':
        return _hmaclib.new(key, msg, hashname).digest()
    if kind == 'ed25519':            # EdDSA has no separate hash parameter
        return key.sign(msg)
    h = _hashobj(hashname)
    if kind == 'rsa-pkcs1':
        return key.sign(msg, _ch_pad.PKCS1v15(), h)
    if kind == 'rsa-pss':
        return key.sign(msg, _ch_pad.PSS(mgf=_ch_pad.MGF1(h),
                                         salt_length=h.digest_size), h)
    if kind in _EC_CURVE:
        der = key.sign(msg, _ch_ec.ECDSA(h))
        if ec_raw_size:
            r, s = _ch_decode_dss(der)
            return (r.to_bytes(ec_raw_size, 'big') +
                    s.to_bytes(ec_raw_size, 'big'))
        return der
    raise ValueError('unknown signing kind %r' % kind)


def jwt_encode(alg, header, payload, secret_or_key):
    """Encode a JWS-compact JWT. `secret_or_key` = secret bytes (HS*), a private
    key object (asym), or None (none)."""
    kind, hashname = _JWS_ALG_SPEC[alg]
    h = dict(header)
    h['alg'] = alg
    seg = (_b64u(json.dumps(h, separators=(',', ':')).encode()) + '.' +
           _b64u(json.dumps(payload, separators=(',', ':')).encode()))
    if alg == 'none':
        return seg + '.'
    ec_size = _EC_CURVE[kind][2] if kind in _EC_CURVE else None
    sig = sign_raw(kind, hashname, seg.encode(), secret_or_key, ec_raw_size=ec_size)
    return seg + '.' + _b64u(sig)


def rfc9421_signature(alg, sig_base, secret_or_key):
    """Sign an RFC 9421 signature base; returns the base64 signature value."""
    kind, hashname = _RFC9421_ALG_SPEC[alg]
    ec_size = _EC_CURVE[kind][2] if kind in _EC_CURVE else None
    sig = sign_raw(kind, hashname, sig_base.encode(), secret_or_key,
                   ec_raw_size=ec_size)
    return base64.b64encode(sig).decode()


# Signed HTTP Exchanges signing context (draft-yasskin-http-origin-signed-responses).
_SXG_PREFIX = b'\x20' * 64 + b'HTTP Exchange 1 b3' + b'\x00'


def sxg_signature(alg, message, key):
    """ECDSA (DER) signature over the SXG context prefix + `message`, base64."""
    kind, hashname = _SXG_ALG_SPEC[alg]
    sig = sign_raw(kind, hashname, _SXG_PREFIX + message, key)
    return base64.b64encode(sig).decode()


def hmac_webhook_raw(alg, message, secret_bytes):
    return _hmaclib.new(secret_bytes, message, _HMAC_WEBHOOK_SPEC[alg]).digest()


# ── Flask / itsdangerous signed cookies ─────────────────────────────────────
# A Flask session cookie is `URLSafeTimedSerializer`:
#   <base64url(payload)>.<base64url(timestamp)>.<base64url(HMAC signature)>
# payload is the compact JSON of the session dict, zlib-compressed (then prefixed
# with '.') when that is smaller. The signing key is DERIVED from SECRET_KEY and a
# salt (default 'cookie-session'); the signature is HMAC(derived_key, payload.ts).
# Forging one needs the server SECRET_KEY — these build/peek it for authorised
# testing. No padding on any base64url segment (itsdangerous strips '=').

def _flask_b64(b):
    """base64url without padding (itsdangerous' base64_encode)."""
    return base64.urlsafe_b64encode(b).rstrip(b'=')


def _flask_b64d(s):
    """Decode a base64url segment, re-adding stripped padding."""
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def _flask_digest(digest):
    import hashlib
    try:
        return getattr(hashlib, digest)
    except AttributeError:
        dbg_warn('flask: unknown digest requested', cat='sign', digest=digest)
        raise ValueError('unknown digest %r' % digest)


def flask_derive_key(secret, salt, digest='sha1', key_derivation='hmac'):
    """The itsdangerous signing key derived from SECRET_KEY `secret` and `salt`."""
    secret = secret.encode() if isinstance(secret, str) else secret
    salt = salt.encode() if isinstance(salt, str) else salt
    dm = _flask_digest(digest)
    if key_derivation == 'concat':
        return dm(salt + secret).digest()
    if key_derivation == 'django-concat':
        return dm(salt + b'signer' + secret).digest()
    if key_derivation == 'hmac':
        m = _hmaclib.new(secret, digestmod=dm)
        m.update(salt)
        return m.digest()
    if key_derivation == 'none':
        return secret
    raise ValueError('unknown key derivation %r' % key_derivation)


def flask_dump_payload(obj):
    """itsdangerous URL-safe payload for `obj`: compact JSON, zlib-compressed when
    that saves more than one byte (then a leading '.'), base64url. Bytes."""
    import zlib
    raw = json.dumps(obj, separators=(',', ':')).encode()
    compressed = False
    comp = zlib.compress(raw)
    if len(comp) < len(raw) - 1:
        raw, compressed = comp, True
    b = _flask_b64(raw)
    return (b'.' + b) if compressed else b


def _flask_ts_bytes(ts):
    """base64url of itsdangerous' int_to_bytes(ts) (big-endian, minimal length)."""
    n = int(ts)
    return _flask_b64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))


def flask_cookie_encode(obj, secret, *, salt=_FLASK_DEFAULT_SALT, digest='sha1',
                        key_derivation='hmac', ts=None):
    """A signed Flask/itsdangerous cookie value for session dict `obj` and
    SECRET_KEY `secret` (str or bytes). `ts` defaults to the current time."""
    import time
    if ts in (None, ''):
        ts = int(time.time())
    value = flask_dump_payload(obj) + b'.' + _flask_ts_bytes(int(ts))
    key = flask_derive_key(secret, salt, digest, key_derivation)
    sig = _hmaclib.new(key, value, _flask_digest(digest)).digest()
    return (value + b'.' + _flask_b64(sig)).decode('ascii')


def flask_cookie_peek(token):
    """(payload obj, unix timestamp) decoded from a Flask cookie
    `payload.timestamp.signature`, or (None, None) when it doesn't parse. A
    leading `name=` (e.g. `session=…`) and a trailing `;…` are tolerated. The
    signature is ignored — forging needs the SECRET_KEY."""
    import zlib
    s = (token or '').strip()
    if s.lower().startswith('session='):
        s = s.split('=', 1)[1]
    s = s.split(';', 1)[0].strip().strip('"')
    compressed = s.startswith('.')
    body = s[1:] if compressed else s
    parts = body.split('.')
    if len(parts) != 3 or not all(parts):
        return None, None
    try:
        payload = _flask_b64d(parts[0])
        if compressed:
            payload = zlib.decompress(payload)
        obj = json.loads(payload)
    except Exception:
        dbg_warn('flask cookie peek: payload did not decode', cat='sign',
                 compressed=compressed)
        return None, None
    try:
        ts = int.from_bytes(_flask_b64d(parts[1]), 'big')
    except Exception:
        dbg_exc('flask cookie peek: timestamp decode', cat='sign')
        ts = None
    return obj, ts


# ─────────────────────────────────────────────
# Pure signing core — Tk-free. The Sign popup (_SignDialog) and the Fuzzer's
# signing mode (FuzzerDialog) both build artifacts through these, so the two can
# never drift. Everything here takes plain strings / bytes; safe off the Tk thread.
# ─────────────────────────────────────────────

def sign_active_groups(category, kind):
    """Which input groups apply to a (category, crypto-kind) — drives greying in
    both the Sign popup and the Fuzzer signing panel."""
    return {
        'header':   category in ('JWT', 'DPoP'),
        'payload':  category in ('JWT', 'DPoP', 'Flask cookie'),
        'msg':      category in ('HMAC Webhooks', 'SXG'),
        'rfc':      category == 'RFC 9421',
        'flask':    category == 'Flask cookie',
        'outenc':   category == 'HMAC Webhooks',
        'secret':   kind in ('hmac', 'flask'),
        'pem':      kind not in ('hmac', 'none', 'flask'),
        'wordlist': kind != 'none',
    }


def encode_secret(raw, enc):
    """Secret string -> bytes per the 'as' selector (text/base64/hex)."""
    if enc == 'base64':
        return base64.b64decode(raw + '=' * ((4 - len(raw) % 4) % 4))
    if enc == 'hex':
        return bytes.fromhex(re.sub(r'\s', '', raw))
    return raw.encode()


def sign_resolve_cred(kind, *, secret='', secretenc='text', pem=''):
    """The credential sign_build_artifact wants: secret bytes (hmac), a loaded
    private-key object (asymmetric), or None (none)."""
    if kind in ('hmac', 'flask'):
        return encode_secret(secret, secretenc)
    if kind == 'none':
        return None
    return sign_load_private(pem)


def sign_header_payload(header_text, payload_text, alg, category):
    """Parse the header/payload JSON boxes, defaulting a minimal header (and empty
    payload) when a box is blank, so an empty form still signs."""
    ht = (header_text or '').strip()
    pt = (payload_text or '').strip()
    header = json.loads(ht) if ht else {
        'alg': alg, 'typ': 'dpop+jwt' if category == 'DPoP' else 'JWT'}
    payload = json.loads(pt) if pt else {}
    return header, payload


def rfc9421_base(components, keyid='', created='', siglabel='', alg=''):
    """RFC 9421 signature base + the Signature-Input value (label=params) for a
    newline-separated component list."""
    lines = [ln for ln in (components or '').splitlines() if ln.strip()]
    names = [ln.split(':', 1)[0].strip() for ln in lines]
    lbl = (siglabel or '').strip() or 'sig1'
    params = '(' + ' '.join(names) + ')'
    if (created or '').strip():
        params += ';created=' + created.strip()
    if (keyid or '').strip():
        params += ';keyid="%s"' % keyid.strip()
    params += ';alg="%s"' % alg
    base = '\n'.join(lines + ['"@signature-params": ' + params])
    return base, '%s=%s' % (lbl, params)


def sign_build_artifact(category, alg, *, header='', payload='', msg='',
                        components='', keyid='', created='', siglabel='',
                        outenc='hex', salt=_FLASK_DEFAULT_SALT,
                        key_derivation='hmac', ts='', cred=None,
                        sig_override=None):
    """The bare signed artifact string for any Sign method — the thing you inject
    into a request. `sig_override` (a string, possibly empty) bypasses signing and
    uses that literal as the JWT/DPoP signature segment, or as the whole value for
    HMAC/RFC 9421/SXG — for signature stripping / forgery / alg:none tests."""
    try:
        _scheme = _sign_spec(category, alg)[0]
    except Exception:
        _scheme = '?'
    dbg_info('sign build artifact', cat='sign', category=category, alg=alg,
             scheme=_scheme, override=sig_override is not None,
             key_len=(len(cred) if isinstance(cred, (bytes, bytearray))
                      else ('obj' if cred is not None else 0)))
    if category in ('JWT', 'DPoP'):
        hdr, pay = sign_header_payload(header, payload, alg, category)
        if sig_override is not None:
            h = dict(hdr); h['alg'] = alg
            seg = (_b64u(json.dumps(h, separators=(',', ':')).encode()) + '.' +
                   _b64u(json.dumps(pay, separators=(',', ':')).encode()))
            return seg + '.' + sig_override
        return jwt_encode(alg, hdr, pay, cred)
    if category == 'HMAC Webhooks':
        if sig_override is not None:
            return sig_override
        raw = hmac_webhook_raw(alg, (msg or '').encode(), cred)
        return raw.hex() if outenc == 'hex' else base64.b64encode(raw).decode()
    if category == 'RFC 9421':
        if sig_override is not None:
            return sig_override
        base, _si = rfc9421_base(components, keyid, created, siglabel, alg)
        return rfc9421_signature(alg, base, cred)
    if category == 'SXG':
        if sig_override is not None:
            return sig_override
        return sxg_signature(alg, (msg or '').encode(), cred)
    if category == 'Flask cookie':
        if sig_override is not None:
            return sig_override
        pt = (payload or '').strip()
        obj = json.loads(pt) if pt else {}
        # Salt and Timestamp are blank by default. A blank Salt is used LITERALLY
        # (an empty salt — itsdangerous allows it); type 'cookie-session' for a
        # stock Flask session. A blank Timestamp means the current time. Only an
        # omitted salt arg (None) falls back to the default.
        return flask_cookie_encode(
            obj, cred or b'',
            salt=(_FLASK_DEFAULT_SALT if salt is None else salt), digest=alg,
            key_derivation=(key_derivation or 'hmac'), ts=(ts or None))
    return ''


def build_sign_inputs(parent, inputs, groups, *, on_category, on_alg,
                      with_signature=False, with_wordlist=False,
                      with_generate=False, wordlist_cmd=None, generate_cmd=None):
    """Construct the shared Sign input widgets under `parent`, populating `inputs`
    (name -> widget/var) and `groups` (group -> [widgets]) in place, and wiring the
    Method/Algorithm dropdowns to the `on_category`/`on_alg` callables. Returns the
    handles the host keeps: {cat_var, alg_var, alg_mb, wordlist_box}. Shared by the
    Sign popup and the Fuzzer signing panel so their layout can never drift."""
    cat0 = _SIGN_CATEGORIES[0][0]
    alg0 = _SIGN_CATEGORIES[0][1][0]

    def _text_block(group, label, height):
        tk.Label(parent, text=label, bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x')
        tw = tk.Frame(parent, bg=C['bg'])
        tw.pack(fill='x', pady=(0, 4))
        t = dual_scrollbars(EditText95(tw, height=height, wrap='none'))
        groups.setdefault(group, []).append(t)
        return t

    top = tk.Frame(parent, bg=C['bg'])
    top.pack(fill='x', pady=(0, 4))
    ddw = max(len(s) for s in
              ([c for c, _ in _SIGN_CATEGORIES] +
               [a for _, algs in _SIGN_CATEGORIES for a in algs])) + 3
    tk.Label(top, text='Method:', bg=C['bg'], font=C['font_b']).pack(side='left')
    cat_var = tk.StringVar(value=cat0)
    styled_dropdown(top, cat_var, [c for c, _ in _SIGN_CATEGORIES],
                    command=lambda _v: on_category(), width=ddw).pack(
                        side='left', padx=(2, 10))
    alg_var = tk.StringVar(value=alg0)
    alg_mb = styled_dropdown(top, alg_var, dict(_SIGN_CATEGORIES)[cat0],
                             command=lambda v: on_alg(v), width=ddw)
    alg_mb.pack(side='right')
    tk.Label(top, text='Algorithm:', bg=C['bg'],
             font=C['font_b']).pack(side='right', padx=(0, 4))

    # All four boxes share one height so they read as a uniform stack.
    inputs['header'] = _text_block('header', 'Header:', 4)
    attach_tooltip(inputs['header'], 'JWS protected-header JSON (JWT/DPoP). '
                   'When blank, a minimal header for the method is used.')
    inputs['payload'] = _text_block('payload', 'Payload:', 4)
    attach_tooltip(inputs['payload'], 'Claims JSON for the token, or the Flask '
                   'session dict. When blank, an empty object is signed.')
    inputs['msg'] = _text_block('msg', 'Message:', 4)
    attach_tooltip(inputs['msg'],
                   'The raw message or request body to sign (HMAC webhook / SXG).')
    inputs['components'] = _text_block('rfc', 'Components:', 4)
    attach_tooltip(inputs['components'], 'RFC 9421 signature components, one per '
                   'line (e.g. "@method": GET).')

    prow = tk.Frame(parent, bg=C['bg'])
    prow.pack(fill='x', pady=2)
    tk.Label(prow, text='keyid:', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['keyid'] = Entry95(prow, width=12)
    inputs['keyid'].pack(side='left', padx=(2, 8))
    attach_tooltip(inputs['keyid'],
                   'RFC 9421 keyid parameter; when blank it is omitted.')
    tk.Label(prow, text='created:', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['created'] = Entry95(prow, width=12)
    inputs['created'].pack(side='left', padx=(2, 8))
    attach_tooltip(inputs['created'], 'RFC 9421 created timestamp in unix '
                   'seconds; when blank it is omitted.')
    tk.Label(prow, text='label:', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['siglabel'] = Entry95(prow, width=8)
    inputs['siglabel'].pack(side='left', padx=2)
    attach_tooltip(inputs['siglabel'],
                   'RFC 9421 signature label; defaults to sig1 when blank.')
    groups['rfc'] += [inputs['keyid'], inputs['created'], inputs['siglabel']]

    orow = tk.Frame(parent, bg=C['bg'])
    orow.pack(fill='x', pady=2)
    tk.Label(orow, text='Output as:', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['outenc'] = tk.StringVar(value='hex')
    groups['outenc'] = exclusive_checks(
        orow, inputs['outenc'], [('hex', 'hex'), ('base64', 'base64')],
        padx=(0, 4))
    attach_tooltip(groups['outenc'][0],
                   'Encoding of the output HMAC signature: hex or base64.')
    attach_tooltip(groups['outenc'][1],
                   'Encoding of the output HMAC signature: hex or base64.')

    # Flask-cookie options (salt / key-derivation / timestamp); the digest is the
    # Algorithm dropdown above. Greyed for every other method.
    frow = tk.Frame(parent, bg=C['bg'])
    frow.pack(fill='x', pady=2)
    tk.Label(frow, text='Salt:', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['salt'] = Entry95(frow, width=15)
    inputs['salt'].pack(side='left', padx=(2, 8))
    attach_tooltip(inputs['salt'], 'When blank, an empty salt is used. '
                   "Type 'cookie-session' for a standard Flask session cookie.")
    tk.Label(frow, text='Key deriv:', bg=C['bg'],
             font=C['font']).pack(side='left')
    inputs['keyderiv'] = tk.StringVar(value='hmac')
    kdm = styled_dropdown(frow, inputs['keyderiv'], list(_FLASK_KEY_DERIV),
                          width=max(len(s) for s in _FLASK_KEY_DERIV) + 3)
    kdm.pack(side='left', padx=(2, 8))
    attach_tooltip(kdm, "Flask/itsdangerous key-derivation mode; "
                   "Flask's default is hmac.")
    tk.Label(frow, text='Timestamp:', bg=C['bg'],
             font=C['font']).pack(side='left')
    inputs['ts'] = Entry95(frow, width=11)
    inputs['ts'].pack(side='left', padx=2)
    attach_tooltip(inputs['ts'],
                   'When blank, the timestamp used will be the current time.')
    groups['flask'] = [inputs['salt'], kdm, inputs['ts']]

    srow = tk.Frame(parent, bg=C['bg'])
    srow.pack(fill='x', pady=(4, 0))
    tk.Label(srow, text='Secret:', bg=C['bg'], font=C['font_b']).pack(side='left')
    # Width 36 so the 'as' dropdown's right edge lines up with the 'label:' entry
    # above it (keyid/created/label row).
    inputs['secret'] = Entry95(srow, width=36)
    inputs['secret'].pack(side='left', padx=4)
    attach_tooltip(inputs['secret'],
                   'The HMAC secret or Flask SECRET_KEY to sign with.')
    tk.Label(srow, text='as', bg=C['bg'], font=C['font']).pack(side='left')
    inputs['secretenc'] = tk.StringVar(value='text')
    som = styled_dropdown(srow, inputs['secretenc'], ['text', 'base64', 'hex'],
                          width=max(len(s) for s in
                                    ('text', 'base64', 'hex')) + 3)
    som.pack(side='left', padx=2)
    attach_tooltip(som, 'How the Secret is read: plain text, base64 or hex.')
    groups['secret'] = [inputs['secret'], som]
    wordlist_box = None
    if with_wordlist:
        wl_btn = Btn(srow, text=' Load Wordlist… ', command=wordlist_cmd)
        wl_btn.pack(side='right')
        wordlist_box = StatusBox(srow, size=18)
        groups['wordlist'] = [wl_btn]

    tk.Label(parent, text='Private key:', bg=C['bg'], font=C['font_b'],
             anchor='w').pack(fill='x')
    pemw = tk.Frame(parent, bg=C['bg'])
    pemw.pack(fill='x', pady=(0, 2))
    inputs['pem'] = dual_scrollbars(EditText95(pemw, height=5, wrap='none'))
    attach_tooltip(inputs['pem'], 'PEM private key for asymmetric signing; '
                   'paste one or use Generate keypair.')
    groups.setdefault('pem', []).append(inputs['pem'])
    if with_generate:
        kb = tk.Frame(parent, bg=C['bg'])
        kb.pack(fill='x', pady=(0, 4))
        gen_btn = Btn(kb, text=' Generate keypair ', command=generate_cmd)
        gen_btn.pack(side='left')
        groups['pem'].append(gen_btn)

    if with_signature:
        inputs['signature'] = _text_block(
            'signature', 'Signature (blank = auto-sign):', 2)
        attach_tooltip(inputs['signature'], 'A literal signature to inject '
                       'instead of signing; blank auto-signs.')

    return {'cat_var': cat_var, 'alg_var': alg_var, 'alg_mb': alg_mb,
            'wordlist_box': wordlist_box}


class _SignDialog(tk.Toplevel):
    """Unified token / signature forge (authorised testing). Pick a **Method** and
    **Algorithm** at the top; every input widget for every method is present, and
    the ones the current method doesn't use are greyed-out + blocked (same style as
    the Encode/Decode popup). Non-modal."""

    def __init__(self, parent, selection=''):
        super().__init__(bg=C['bg'])
        self.sel = (selection or '').strip()
        self._key = None        # generated private-key object (asym), cached
        self._inputs = {}
        self._groups = {}       # group name -> [widgets to enable/disable]
        self.category = _SIGN_CATEGORIES[0][0]
        self.alg = _SIGN_CATEGORIES[0][1][0]
        self.kind, self.hashname = _sign_spec(self.category, self.alg)
        self.title('Signer')
        try:
            self.lift()
        except Exception:
            dbg_exc('signer dialog: lift', cat='sign')
        self._build()
        self._seed_for_category()
        self._sync()
        self.update_idletasks()
        # Default + minimum size big enough to show every widget (minsize keeps a
        # stale saved geometry from cropping them).
        req = (max(self.winfo_reqwidth(), 520), self.winfo_reqheight())
        self.minsize(*req)
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except Exception:
            dbg_exc('signer dialog: geometry', cat='sign')
        lock_popup_size(self)
        self.bind('<Escape>', lambda _e: self.destroy())

    # ── build (all widgets once; _sync greys out the inapplicable ones) ──
    def _build(self):
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=8, pady=(8, 2))
        # The Sign popup is for single operations; batch/wordlist signing lives in
        # the Fuzzer's Signing mode (so with_wordlist=False here).
        h = build_sign_inputs(
            body, self._inputs, self._groups,
            on_category=self._on_category, on_alg=self._on_alg,
            with_wordlist=False, with_generate=True, generate_cmd=self._gen)
        self._cat_var = h['cat_var']
        self._alg_var = h['alg_var']
        self._alg_mb = h['alg_mb']

        tk.Label(self, text='Output:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8)
        outw = tk.Frame(self, bg=C['bg'])
        outw.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.out = dual_scrollbars(Text95(outw, width=72, height=8, wrap='none'))
        # Sign / Copy output pinned to the very bottom; Copy's right border lines
        # up with the Load Wordlist… button above (both flush to the right margin).
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(0, 8))
        Btn(bar, text='  Sign  ', command=self._do_sign,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        Btn(bar, text=' Copy output ',
            command=self._copy).pack(side='right', padx=(4, 0))

    # ── selector callbacks ──────────────────────────────────────────────
    def _on_category(self):
        self.category = self._cat_var.get()
        self.alg = dict(_SIGN_CATEGORIES)[self.category][0]
        self._alg_var.set(self.alg)
        fill_dropdown(self._alg_mb, dict(_SIGN_CATEGORIES)[self.category])
        self.kind, self.hashname = _sign_spec(self.category, self.alg)
        self._sync()
        self._seed_for_category()

    def _on_alg(self, v):
        self.alg = v
        self._alg_var.set(v)
        self.kind, self.hashname = _sign_spec(self.category, self.alg)
        self._sync()

    def _active_groups(self):
        return sign_active_groups(self.category, self.kind)

    def _sync(self):
        act = self._active_groups()
        for name, widgets in self._groups.items():
            on = act.get(name, True)
            for w in widgets:
                try:
                    w.config(state='normal' if on else 'disabled')
                except tk.TclError:
                    dbg_exc('signer dialog: group sync config', cat='sign',
                            group=name)

    def _set_text(self, key, content):
        w = self._inputs[key]
        try:
            w.config(state='normal')
            w.delete('1.0', 'end')
            w.insert('1.0', content or '')
            text_home(w)
        except tk.TclError:
            dbg_exc('signer dialog: set text', cat='sign', key=key)

    def _seed_for_category(self):
        """Leave every box EMPTY by default; only pre-fill from an actual pasted
        selection (no placeholder/template text). A minimal JWT header is defaulted
        at sign time (see _header_payload) when its box is left blank."""
        c = self.category
        for k in ('header', 'payload', 'msg', 'components'):
            self._set_text(k, '')
        if not self.sel:
            return
        if c in ('JWT', 'DPoP'):
            claims = self._guess_payload()
            if claims:
                self._set_text('payload', json.dumps(claims, indent=2))
        elif c in ('HMAC Webhooks', 'SXG'):
            self._set_text('msg', self.sel)
        elif c == 'RFC 9421':
            self._set_text('components', self.sel)
        elif c == 'Flask cookie':
            obj, ts = flask_cookie_peek(self.sel)
            if obj is not None:
                self._set_text('payload', json.dumps(obj, indent=2))
            try:
                if ts and self._inputs.get('ts') is not None:
                    self._inputs['ts'].delete(0, 'end')
                    self._inputs['ts'].insert(0, str(ts))
            except tk.TclError:
                dbg_exc('signer dialog: seeding timestamp field', cat='sign')

    def _guess_payload(self):
        """The claims of a pasted JWT / JSON selection, or {} (no default)."""
        s = self.sel
        if s.count('.') >= 2:                 # looks like a JWT — reuse its claims
            try:
                mid = s.split('.')[1]
                mid += '=' * ((4 - len(mid) % 4) % 4)
                d = json.loads(base64.urlsafe_b64decode(mid))
                if isinstance(d, dict):
                    return d
            except Exception:
                dbg('signer dialog: selection not a decodable jwt', cat='sign')
        try:
            d = json.loads(s)
            if isinstance(d, dict):
                return d
        except Exception:
            dbg('signer dialog: selection not json', cat='sign')
        return {}

    def _header_payload(self):
        """Parse the header/payload boxes for signing (delegates to the pure core)."""
        return sign_header_payload(
            self._inputs['header'].get('1.0', 'end-1c'),
            self._inputs['payload'].get('1.0', 'end-1c'),
            self.alg, self.category)

    # ── actions ─────────────────────────────────────────────────────────
    def _gen(self):
        if not _HAVE_CRYPTO:
            messagebox.showerror('cryptography required',
                                 'Install the cryptography package to sign with '
                                 'asymmetric algorithms.')
            return
        try:
            self._key = sign_generate_key(self.kind)
        except Exception as e:
            dbg_exc('signer dialog: key generation failed', cat='sign',
                    kind=self.kind)
            messagebox.showerror('Key generation failed', str(e))
            return
        dbg_ok('signer dialog: generated keypair', cat='sign', kind=self.kind,
               category=self.category)
        self._set_text('pem', sign_private_pem(self._key))
        jwk = sign_public_jwk(self._key, self.kind)
        if self.category == 'DPoP':
            try:
                hdr = json.loads(self._inputs['header'].get('1.0', 'end-1c'))
            except Exception:
                dbg('signer dialog: dpop header not json, using default',
                    cat='sign')
                hdr = {'typ': 'dpop+jwt', 'alg': self.alg}
            hdr['jwk'] = jwk
            self._set_text('header', json.dumps(hdr, indent=2))
        self.out.set_content(
            '# Public key — configure the verifier with this:\n' +
            sign_public_pem(self._key) +
            '\n# Public JWK:\n' + json.dumps(jwk, indent=2))

    def _encode_secret(self, raw):
        """Bytes for one secret string per the 'as' selector (delegates to core)."""
        return encode_secret(raw, self._inputs['secretenc'].get())

    def _secret_bytes(self):
        return self._encode_secret(self._inputs['secret'].get())

    def _asym_key(self):
        pem = self._inputs['pem'].get('1.0', 'end-1c').strip()
        if pem:
            return sign_load_private(pem)
        if self._key is not None:
            return self._key
        raise ValueError('Generate or paste a private key first.')

    def _rfc9421_base(self):
        return rfc9421_base(
            self._inputs['components'].get('1.0', 'end-1c'),
            self._inputs['keyid'].get(), self._inputs['created'].get(),
            self._inputs['siglabel'].get(), self.alg)

    def _do_sign(self):
        try:
            result = self._sign()
            self.out.set_content(result)
            dbg_ok('signer dialog: signed', cat='sign', category=self.category,
                   alg=self.alg, scheme=self.kind,
                   out_len=len(result) if result else 0)
        except Exception as e:
            dbg_exc('signer dialog: signing failed', cat='sign',
                    category=self.category, alg=self.alg, scheme=self.kind)
            messagebox.showerror('Signing failed', str(e))

    def _sign(self):
        c = self.category
        if c in ('JWT', 'DPoP'):
            header, payload = self._header_payload()
            if self.kind == 'hmac':
                key = self._secret_bytes()
            elif self.kind == 'none':
                key = None
            else:
                key = self._asym_key()
            return jwt_encode(self.alg, header, payload, key)
        if c == 'HMAC Webhooks':
            msg = self._inputs['msg'].get('1.0', 'end-1c').encode()
            raw = hmac_webhook_raw(self.alg, msg, self._secret_bytes())
            enc = self._inputs['outenc'].get()
            val = raw.hex() if enc == 'hex' else base64.b64encode(raw).decode()
            tag = self.alg.split('-')[1].lower()
            return ('%s\n\n# common header forms:\n'
                    'X-Signature: %s\n'
                    'X-Hub-Signature-256: %s=%s' % (val, val, tag, raw.hex()))
        if c == 'RFC 9421':
            base, siginput = self._rfc9421_base()
            key = (self._secret_bytes() if self.kind == 'hmac'
                   else self._asym_key())
            sig = rfc9421_signature(self.alg, base, key)
            lbl = self._inputs['siglabel'].get().strip() or 'sig1'
            return ('# signature base\n%s\n\n'
                    'Signature-Input: %s\n'
                    'Signature: %s=:%s:' % (base, siginput, lbl, sig))
        if c == 'SXG':
            msg = self._inputs['msg'].get('1.0', 'end-1c').encode()
            sig = sxg_signature(self.alg, msg, self._asym_key())
            return ('# ECDSA signature over  <SXG context prefix> || message\n'
                    '# (base64; full SXG CBOR packaging is out of scope)\n%s' % sig)
        if c == 'Flask cookie':
            salt = self._inputs['salt'].get()
            kd = self._inputs['keyderiv'].get()
            cookie = sign_build_artifact(
                c, self.alg,
                payload=self._inputs['payload'].get('1.0', 'end-1c'),
                salt=salt, key_derivation=kd, ts=self._inputs['ts'].get(),
                cred=self._secret_bytes())
            return ('%s\n\n# Set-Cookie form:\nSet-Cookie: session=%s\n\n'
                    '# HMAC-%s over <payload>.<timestamp>  ·  salt=%r  ·  '
                    'key-derivation=%s' % (cookie, cookie, self.alg, salt, kd))
        return ''

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.out.get('1.0', 'end-1c'))




def _menu_selection(widgets):
    """First non-empty text selection among `widgets` (list or callable)."""
    ws = widgets() if callable(widgets) else widgets
    for w in ws:
        try:
            s = w.get('sel.first', 'sel.last')
            if s:
                return s
        except tk.TclError:
            dbg('menu selection: widget has no selection', cat='tools')
            continue
    return ''




# ─────────────────────────────────────────────
# Password / hash cracking — a "Crack" cascade (same style as Sign) that drives
# hashcat / John / hashid locally and CrackStation online, over captured hashes.
# For authorised testing only.
# ─────────────────────────────────────────────
# label -> hashcat -m mode number (common types; the dialog field is editable so
# ANY -m mode works).
_HASHCAT_MODES = {
    'MD5': '0', 'SHA-1': '100', 'SHA-256': '1400', 'SHA-512': '1700',
    'SHA-224': '1300', 'SHA-384': '10800', 'NTLM': '1000', 'LM': '3000',
    'NetNTLMv2': '5600', 'bcrypt': '3200', 'md5crypt ($1$)': '500',
    'sha256crypt ($5$)': '7400', 'sha512crypt ($6$)': '1800',
    'phpass': '400', 'MySQL4.1/5': '300', 'MSSQL(2012/2014)': '1731',
    'WPA-PBKDF2 (22000)': '22000', 'Kerberos TGS-REP (13100)': '13100',
    'Kerberos AS-REP (18200)': '18200', 'JWT (HS256)': '16500',
}


def _default_wordlist():
    """First common wordlist present (rockyou, plain or .gz)."""
    for p in ('/usr/share/wordlists/rockyou.txt',
              '/usr/share/wordlists/rockyou.txt.gz',
              '/usr/share/wordlists/fasttrack.txt'):
        if os.path.exists(p):
            return p
    return ''


def _resolve_wordlist(path):
    """hashcat/john can't read a gzipped list — decompress a `.gz` wordlist to a
    cached temp file (once) and return that; otherwise return `path` unchanged."""
    if path.endswith('.gz') and os.path.exists(path):
        import gzip
        out = os.path.join(tempfile.gettempdir(), os.path.basename(path)[:-3])
        if not os.path.exists(out) or os.path.getsize(out) == 0:
            dbg_info('crack: decompressing gzipped wordlist', cat='crack',
                     src=os.path.basename(path))
            with gzip.open(path, 'rb') as f, open(out, 'wb') as g:
                shutil.copyfileobj(f, g)
        return out
    return path


class _CrackDialog(tk.Toplevel):
    """Hash-cracking popup (authorised testing). Crack with Hashcat (any hash type
    via the editable -m, dictionary or brute-force mask, output streamed), plus a
    one-shot **Identify Hash** for a single hash (runs hashid; the detected type is
    shown top-right, green when found / red when not). Non-modal."""

    _GAP = 6          # the identify row's checkbox→▲ and ▼→button gaps (equal)

    def __init__(self, parent, selection=''):
        super().__init__(bg=C['bg'])
        self.sel = (selection or '').strip()
        self._q = queue.Queue()
        self._proc = None
        self._running = False
        self._tmpfiles = []
        self.title('Cracker')
        try:
            self.lift()
        except Exception:
            dbg_exc('cracker dialog: lift', cat='crack')
        self._build()
        self.update_idletasks()
        req = (max(self.winfo_reqwidth(), 560), self.winfo_reqheight())
        self.minsize(*req)
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except Exception:
            dbg_exc('cracker dialog: geometry', cat='crack')
        lock_popup_size(self)
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self.bind('<Escape>', lambda _e: self._on_close())

    def _build(self):
        # ── top: Identify Hash reads each line of the Hash(es) box below (one hash per
        #    instance): the selected hash shows in the first read-only box, its type
        #    in the second; ▲/▼ step through the hashes, and the status box is green
        #    when every hash has one type, orange ? when one hash has several. ──
        # The flattened (hash, type) candidates the ▲/▼ walk: every type of every
        # hash is one step, so hash 1's types come first, then hash 2's, and so on.
        self._hash_cands = []
        self._hash_i = 0
        self._identify_ambiguous = False      # set by Identify Hash; gates the warn
        top = tk.Frame(self, bg=C['bg'])
        top.pack(fill='x', padx=8, pady=(8, 4))
        # Order: current-hash box | type box | ✓ status | ▲ ▼ | Identify Hash.
        # The checkbox→▲ gap matches the ▼→button gap (both _GAP).
        Btn(top, text=' Identify Hash ',
            command=self._identify_hash).pack(side='right')
        self._hash_dn = Btn(top, text='▼', width=2, padx=2,
                            command=lambda: self._hash_step(1))
        self._hash_dn.pack(side='right', padx=(0, self._GAP))
        self._hash_up = Btn(top, text='▲', width=2, padx=2,
                            command=lambda: self._hash_step(-1))
        self._hash_up.pack(side='right', padx=(0, 2))
        self._type_box = StatusBox(top, size=18)
        self._type_box.pack(side='right', padx=(0, self._GAP))
        self._type_result = Entry95(top, width=22)
        self._type_result.config(state='readonly', readonlybackground=C['window'])
        self._type_result.pack(side='right', padx=(0, 6))
        self._cur_hash = Entry95(top)
        self._cur_hash.config(state='readonly', readonlybackground=C['window'])
        self._cur_hash.pack(side='left', fill='x', expand=True, padx=(0, 6))
        attach_tooltip(self._cur_hash,
                       'The hash whose type is shown; Identify Hash reads the '
                       'Hash(es) box below, ▲/▼ step through each type of each hash.')
        self._set_hash_arrows()

        # ── Hash(es) (left half) and Wordlist (right half) side by side, each a
        #    half-width textbox with a Load button under it. The run status square +
        #    loading bar (same widget/size as the main window's) sit on the Wordlist
        #    header at the right border. The 4px gap under the headers matches the
        #    gap above them (Identify Hash → headers, the top row's 4px bottom pad).
        cols = tk.Frame(self, bg=C['bg'])
        cols.pack(fill='x', padx=8)
        cols.columnconfigure(0, weight=1, uniform='hw')
        cols.columnconfigure(1, weight=1, uniform='hw')
        tk.Label(cols, text='Hash(es):', bg=C['bg'], font=C['font_b'],
                 anchor='w').grid(row=0, column=0, sticky='w', pady=(0, 4))
        whdr = tk.Frame(cols, bg=C['bg'])
        # 4px left pad so the Wordlist label / bar line up with the box's left edge
        # (the box frame below carries the same padx).
        whdr.grid(row=0, column=1, sticky='we', padx=(4, 0), pady=(0, 4))
        tk.Label(whdr, text='Wordlist:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left')
        self._result_box = StatusBox(whdr, size=18)
        self._result_box.pack(side='right')
        self.progress = Chicago95Progress(whdr, width=150, height=16)
        self.progress.pack(side='right', padx=(8, 6))
        hw = tk.Frame(cols, bg=C['bg'])
        hw.grid(row=1, column=0, sticky='nwe', padx=(0, 4))
        self.hashes = dual_scrollbars(EditText95(hw, width=36, height=5,
                                                wrap='none'))
        attach_tooltip(self.hashes, 'The hashes to crack, one per line '
                       '(or Load hash(es)…).')
        if self.sel:
            self.hashes.set_content(self.sel)
        ww = tk.Frame(cols, bg=C['bg'])
        ww.grid(row=1, column=1, sticky='nwe', padx=(4, 0))
        self.wordlist_txt = dual_scrollbars(EditText95(ww, width=36, height=5,
                                                      wrap='none'))
        attach_tooltip(self.wordlist_txt, 'Dictionary words for the Dictionary '
                       'attack, one per line (or Load wordlist…).')
        Btn(cols, text=' Load hash(es)… ', command=self._load_hashes).grid(
            row=2, column=0, sticky='w', pady=(4, 4))
        Btn(cols, text=' Load wordlist… ', command=self._load_wordlist).grid(
            row=2, column=1, sticky='w', padx=(4, 0), pady=(4, 4))

        # ── hashcat options, grid-aligned: labels in col 0 (left-justified), the
        #    entries share col 1 (weight=1) so Wordlist, Mask and Result are the
        #    same width, and col 2 holds the right-edge widgets (-m, Browse, the
        #    Result status box + Copy) so their right borders line up. ──
        opt = tk.Frame(self, bg=C['bg'])
        opt.pack(fill='x', padx=8, pady=2)
        opt.columnconfigure(1, weight=1)
        tk.Label(opt, text='Hash type:', bg=C['bg'], font=C['font']).grid(
            row=0, column=0, sticky='w', padx=(0, 6), pady=2)
        self._type_var = tk.StringVar(value=next(iter(_HASHCAT_MODES)))
        ddw = max(len(s) for s in _HASHCAT_MODES) + 3
        styled_dropdown(opt, self._type_var, list(_HASHCAT_MODES),
                        command=self._set_mode, width=ddw).grid(
                            row=0, column=1, sticky='w', pady=2)
        mrow = tk.Frame(opt, bg=C['bg'])
        mrow.grid(row=0, column=2, sticky='e', padx=(6, 0))
        tk.Label(mrow, text='-m', bg=C['bg'], font=C['font']).pack(side='left')
        self.mode = Entry95(mrow, width=8)
        self.mode.pack(side='left', padx=4)
        self.mode.insert(0, next(iter(_HASHCAT_MODES.values())))
        attach_tooltip(self.mode, 'hashcat hash-mode number; any -m mode works, '
                       'not just the presets. Blank defaults to 0 (MD5).')

        tk.Label(opt, text='Attack:', bg=C['bg'], font=C['font']).grid(
            row=1, column=0, sticky='w', padx=(0, 6), pady=2)
        arow = tk.Frame(opt, bg=C['bg'])
        arow.grid(row=1, column=1, columnspan=2, sticky='w')
        self._attack = tk.StringVar(value='dict')
        exclusive_checks(arow, self._attack,
                         [('dict', 'Dictionary'), ('mask', 'Brute-force mask')],
                         padx=(0, 8))
        attach_tooltip(arow.winfo_children()[0],
                       'Dictionary attack: try each word from the wordlist.')
        attach_tooltip(arow.winfo_children()[1], 'Brute-force mask attack: try '
                       'every candidate matching the mask below.')

        tk.Label(opt, text='Mask:', bg=C['bg'], font=C['font']).grid(
            row=3, column=0, sticky='w', padx=(0, 6), pady=2)
        self.mask = Entry95(opt, width=26)
        self.mask.grid(row=3, column=1, sticky='we', pady=2)
        attach_tooltip(self.mask, 'hashcat brute-force mask (e.g. ?l?l?l?d); '
                       'defaults to ?a?a?a?a when blank.')

        # Result: a textbox holding ALL results — the cracked hash:plaintext lines,
        # or the one-line outcome / error — the same size as the Hash(es) box. The
        # green✓ (cracked) / red✗ (not found / error) square lives up on the
        # Hash(es) header row beside the loading bar; Copy output is bottom-right.
        # Result header row: the label on the left, and on the right two radios
        # choosing how cracked lines are shown — the raw "hash:password" or just
        # the "password". The toggle only reformats a successful crack; an error
        # / "not cracked" message is shown verbatim.
        rlrow = tk.Frame(self, bg=C['bg'])
        rlrow.pack(fill='x', padx=8, pady=(4, 0))
        tk.Label(rlrow, text='Result:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left')
        self._fmt = tk.StringVar(value='pair')
        fmtf = tk.Frame(rlrow, bg=C['bg'])
        fmtf.pack(side='right')
        exclusive_checks(fmtf, self._fmt,
                         [('pair', 'hash:password'), ('plain', 'password')],
                         command=self._on_fmt_change, padx=(8, 0))
        rw = tk.Frame(self, bg=C['bg'])
        rw.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.out = dual_scrollbars(Text95(rw, width=72, height=5))
        self._cracked = []                     # cracked 'hash:plaintext' lines

        barf = tk.Frame(self, bg=C['bg'])
        barf.pack(fill='x', padx=8, pady=(0, 8))
        self.run_btn = Btn(barf, text='  Crack  ', command=self._start_crack,
                           bg=C['go_bg'], fg=C['action_fg'])
        self.run_btn.pack(side='left')
        self.stop_btn = Btn(barf, text=' Stop ', command=self._stop,
                            state='disabled')
        self.stop_btn.pack(side='left', padx=4)
        Btn(barf, text=' Copy output ', command=self._copy).pack(side='right')

    def _set_mode(self, type_label):
        self.mode.delete(0, 'end')
        self.mode.insert(0, _HASHCAT_MODES.get(type_label, '0'))

    # ── identify (hashid on each line of the Hash(es) box) ──
    @staticmethod
    def _set_readonly(entry, text):
        entry.config(state='normal')
        entry.delete(0, 'end')
        entry.insert(0, text)
        entry.config(state='readonly')

    def _set_hash_arrows(self):
        """Enable ▲/▼ only while there is a previous/next (hash, type) to step to;
        a single (or no) result greys and locks both."""
        n, i = len(self._hash_cands), self._hash_i
        self._hash_up.config(state='normal' if (n > 1 and i > 0) else 'disabled')
        self._hash_dn.config(state='normal' if (n > 1 and i < n - 1) else 'disabled')

    def _show_hash_candidate(self):
        """Show the current hash + the one type at this step; the status box is
        orange ? when any single hash has several possible types, else green ✓."""
        h, htype = self._hash_cands[self._hash_i]
        n = len(self._hash_cands)
        self._set_readonly(self._cur_hash, h)
        shown = htype + ('  (%d/%d)' % (self._hash_i + 1, n) if n > 1 else '')
        self._set_readonly(self._type_result, shown)
        (self._type_box.question if self._identify_ambiguous
         else self._type_box.success)()
        self._set_hash_arrows()

    def _hash_step(self, d):
        if not self._hash_cands:
            return
        self._hash_i = max(0, min(len(self._hash_cands) - 1, self._hash_i + d))
        self._show_hash_candidate()

    def _hash_fail(self, text):
        self._hash_cands = []
        self._hash_i = 0
        self._identify_ambiguous = False
        self._set_readonly(self._cur_hash, '')
        self._set_readonly(self._type_result, text)
        self._type_box.fail()
        self._set_hash_arrows()
        log_event('✖ Crack · Identify Hash: %s' % text)

    @staticmethod
    def _hashid_types(h):
        """The hash types hashid reports for `h` (empty on none/unknown)."""
        dbg('crack: launching hashid', cat='crack', tool='hashid',
            hash_len=len(h))
        out = subprocess.run(['hashid', '-m', h], capture_output=True,
                             text=True, timeout=15,
                             stdin=subprocess.DEVNULL).stdout
        types = [ln[3:].strip() for ln in out.splitlines() if ln.startswith('[+]')]
        return [t for t in types if t and t.lower() != 'unknown hash']

    def _identify_hash(self):
        """Identify every line of the Hash(es) box; each type of each hash is one
        ▲/▼ step. The ? status (and the pre-crack warning) fire when any single
        hash has more than one possible type."""
        hashes = [h.strip() for h in self.hashes.get('1.0', 'end-1c').splitlines()
                  if h.strip()]
        if not hashes:
            self._hash_fail('enter a hash')
            return
        dbg_info('crack: identify hash', cat='crack', count=len(hashes))
        cands, ambiguous = [], False
        for h in hashes:
            try:
                types = self._hashid_types(h)
            except FileNotFoundError:
                dbg_warn('crack: hashid not installed', cat='crack')
                self._hash_fail('hashid not installed')
                return
            except Exception as e:
                dbg_exc('crack: hashid failed', cat='crack')
                self._hash_fail(str(e)[:40])
                return
            ambiguous = ambiguous or len(types) > 1
            cands.extend((h, t) for t in types)
        if not cands:
            dbg_warn('crack: no hash type identified', cat='crack',
                     count=len(hashes))
            self._hash_fail('No type identified')
            return
        self._hash_cands = cands
        self._hash_i = 0
        self._identify_ambiguous = ambiguous
        dbg_ok('crack: hash types identified', cat='crack',
               candidates=len(cands), ambiguous=ambiguous)
        self._show_hash_candidate()

    # Cap on lines a Load button reads into a box, so a giant file (rockyou) can't
    # freeze the Text widget; the Dictionary attack then tries what's in the box.
    _LOAD_MAX = 100000

    def _load_into(self, target, title, what):
        """Load a file's lines (plain or .gz) into the `target` text box, one per
        line, capped at _LOAD_MAX."""
        p = filedialog.askopenfilename(parent=self, title=title)
        if not p:
            return
        import gzip
        try:
            opener = gzip.open if p.endswith('.gz') else open
            lines = []
            with opener(p, 'rt', encoding='utf-8', errors='replace') as f:
                for line in f:
                    lines.append(line.rstrip('\r\n'))
                    if len(lines) >= self._LOAD_MAX:
                        break
                more = len(lines) >= self._LOAD_MAX and any(True for _ in f)
        except Exception as e:
            dbg_exc('crack: loading file into box', cat='crack', what=what)
            messagebox.showerror('Load ' + what, str(e) or type(e).__name__,
                                 parent=self)
            return
        dbg('crack: loaded file into box', cat='crack', what=what,
            lines=len(lines))
        while lines and not lines[-1]:
            lines.pop()
        target.set_content('\n'.join(lines))
        if more:
            messagebox.showinfo('Load ' + what,
                                'Loaded the first %d %s.' % (self._LOAD_MAX, what),
                                parent=self)

    def _load_hashes(self):
        self._load_into(self.hashes, 'Load hash(es) from a file', 'hashes')

    def _load_wordlist(self):
        self._load_into(self.wordlist_txt, 'Load a wordlist', 'words')

    # ── crack run (hashcat) ──────────────────────────────────────────────
    def _write_lines(self, lines, kind):
        fd, path = tempfile.mkstemp(prefix='mitmagick_%s_' % kind, suffix='.txt')
        with os.fdopen(fd, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        self._tmpfiles.append(path)
        return path

    def _collect(self):
        """Gather field values on the UI thread; returns (spec, error)."""
        hashes = [h.strip() for h in self.hashes.get('1.0', 'end-1c').splitlines()
                  if h.strip()]
        if not hashes:
            return None, 'Enter at least one hash.'
        spec = {'hashfile': self._write_lines(hashes, 'hashes'),
                'mode': self.mode.get().strip() or '0',
                'attack': self._attack.get(),
                'wordlist': '',
                'mask': self.mask.get().strip() or '?a?a?a?a'}
        if spec['attack'] == 'dict':
            words = [w for w in self.wordlist_txt.get('1.0', 'end-1c').split('\n')
                     if w]
            if not words:
                return None, ('Enter a wordlist (or Load wordlist…) for the '
                              'Dictionary attack.')
            spec['wordlist'] = self._write_lines(words, 'wordlist')
        return spec, None

    @staticmethod
    def _cmds_for(spec):
        """Build the hashcat command list (worker thread — resolves a .gz wordlist):
        the crack run, then a `--show` that prints the cracked hash:plaintext lines
        (the only thing we display)."""
        hf, m = spec['hashfile'], spec['mode']
        if spec['attack'] == 'mask':
            crack = ['hashcat', '-m', m, '-a', '3', '--force', hf, spec['mask']]
        else:
            crack = ['hashcat', '-m', m, '-a', '0', '--force', hf,
                     _resolve_wordlist(spec['wordlist'])]
        return [crack, ['hashcat', '-m', m, hf, '--show']]

    def _set_result(self, payload, ok):
        """Show the result in the Result box + drive the ✓/✗ completion box.
        On success `payload` is the list of cracked `hash:plaintext` lines (shown
        per the hash:password / password radio); otherwise it is a one-line
        outcome / error string (ok=False) or a transient status (ok=None)."""
        if ok:
            self._cracked = list(payload)
            self._render_cracked()
            self._result_box.success()
        else:
            self._cracked = []
            self.out.set_content(payload)
            if ok is None:
                self._result_box.clear()
            else:
                self._result_box.fail()
                log_event('✖ Crack: %s' % payload)

    def _render_cracked(self):
        """Fill the Result box from the cracked lines in the chosen format —
        the raw 'hash:plaintext' or just the plaintext (everything after the
        last ':', so salted 'hash:salt:plaintext' still shows the password)."""
        pwd_only = self._fmt.get() == 'plain'
        self.out.set_content('\n'.join(
            line.rpartition(':')[2] if pwd_only else line
            for line in self._cracked))

    def _on_fmt_change(self):
        if self._cracked:                      # don't wipe an error message
            self._render_cracked()

    def _start_crack(self):
        if self._running:
            return
        # Only warns when the user actually ran Identify Hash and it was ambiguous;
        # without identifying, cracking just proceeds with the chosen -m mode.
        if self._identify_ambiguous and not messagebox.askyesno(
                'Several possible types',
                'Identify Hash found more than one possible type for a hash.\n'
                'The chosen hash-mode (-m) may be wrong. Crack anyway?',
                parent=self):
            return
        spec, err = self._collect()
        if err:
            dbg_warn('crack: cannot start', cat='crack', reason=err)
            messagebox.showerror('Cracker', err)
            return
        dbg_info('crack: starting run', cat='crack', attack=spec['attack'],
                 hash_type=spec['mode'],
                 mask=(spec['mask'] if spec['attack'] == 'mask' else None))
        self._set_result('cracking…', None)
        self._set_running(True)
        threading.Thread(target=self._worker, args=(spec,), daemon=True).start()
        self.after(100, self._drain)

    # hashcat's status block / progress footer — never the real reason a run
    # aborted, so it's filtered out of the error fallback. Its last line is
    # always 'Stopped: <date>', which must never reach the Result box alone.
    _HC_NOISE = ('started:', 'stopped:', 'session', 'time.', 'speed.',
                 'recovered', 'progress', 'rejected', 'restore', 'candidate',
                 'guess.', 'hardware.', 'host memory', 'watchdog', 'minimum',
                 'maximum', 'optimizers', 'kernel', 'bitmap', 'counting',
                 'sorting', 'removing', 'comparing', 'hashes:', 'initializing',
                 'counted', 'generating', 'generated', 'autotuning', 'autodetect')

    @staticmethod
    def _extract_error(lines):
        """Pull a concise error message out of hashcat's output. hashcat prints
        parse errors ('Token length exception', 'No hashes loaded') but an abort
        — no OpenCL/CUDA device, out of memory, user quit — leaves only its
        status block, whose last line is always the useless 'Stopped: <date>'
        footer. So we (1) prefer a real error / device line, (2) else surface the
        'Status...: Aborted/Quit' verdict, (3) and never fall back to the footer.
        The benign `--force` warning is skipped; the specific error wins."""
        cand = [l.strip() for l in lines
                if l.strip() and 'force to bypass' not in l.lower()]
        strong = ('exception', 'no hashes loaded', 'separator unmatched',
                  'token length', 'not supported', 'overflow', 'salt',
                  'no devices', 'not enough', 'out of memory', 'no such file')
        weak = ('error', 'failed', 'cannot', 'invalid')
        for keys in (strong, weak):
            for l in cand:
                if any(k in l.lower() for k in keys):
                    return l[:200]
        # An abort with no error keyword: report hashcat's own Status verdict
        # (Aborted / Quit / Bypass) rather than the trailing 'Stopped:' footer.
        for l in cand:
            if l.lower().startswith('status') and ':' in l:
                verdict = l.split(':', 1)[1].strip(' .')
                if verdict and verdict.lower() not in ('exhausted', 'cracked'):
                    return ('hashcat %s' % verdict)[:200]
        # Drop hashcat's status-block / progress footer noise before falling back.
        meaningful = [l for l in cand
                      if not any(l.lower().startswith(n)
                                 for n in _CrackDialog._HC_NOISE)]
        if meaningful:
            return meaningful[-1][:200]
        return 'hashcat aborted' if cand else 'hashcat error'

    def _worker(self, spec):
        # Run the crack (output discarded, but a de-mashed tail is kept as a
        # fallback error source), then read the verdict via `--show` — which gives
        # CLEAN results (`hash:plaintext`) on success and a CLEAN error (e.g. 'Token
        # length exception', non-zero rc) on a bad hash/mode. Detached from the TTY
        # (new session + DEVNULL) so a backgrounded app can't be suspended.
        try:
            crack, show = self._cmds_for(spec)
            dbg_info('crack: launching hashcat', cat='crack', tool='hashcat',
                     attack=spec['attack'], hash_type=spec['mode'])
            try:
                p = subprocess.Popen(crack, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, text=True,
                                     bufsize=1, start_new_session=True)
            except FileNotFoundError:
                dbg_warn('crack: hashcat not installed', cat='crack')
                self._q.put(('result', ('hashcat not installed', False)))
                return
            self._proc = p
            tail = []
            for line in iter(p.stdout.readline, ''):
                for seg in line.replace('\r', '\n').split('\n'):
                    if seg.strip():
                        tail.append(seg.strip())
                        if len(tail) > 80:
                            del tail[0]
            crack_rc = p.wait()
            dbg('crack: hashcat run finished', cat='crack', rc=crack_rc)
            if not self._running:                    # user hit Stop
                dbg_warn('crack: stopped by user', cat='crack')
                self._q.put(('result', ('stopped', False)))
                return
            try:
                sh = subprocess.run(show, capture_output=True, text=True,
                                    stdin=subprocess.DEVNULL,
                                    start_new_session=True, timeout=30)
            except Exception as e:
                dbg_exc('crack: hashcat --show failed', cat='crack')
                self._q.put(('result', ('error: %s' % e, False)))
                return
            cracked = [ln.strip() for ln in sh.stdout.splitlines()
                       if ':' in ln and ln.strip() and 'exception' not in ln.lower()]
            if sh.returncode == 0 and cracked:        # cracked → green ✓
                dbg_ok('crack: hashes cracked', cat='crack',
                       count=len(cracked))
                self._q.put(('result', (cracked, True)))
            elif sh.returncode != 0:                  # bad hash/mode → red ✗ (clean)
                dbg_warn('crack: hashcat --show error', cat='crack',
                         rc=sh.returncode)
                self._q.put(('result', (self._extract_error(
                    (sh.stdout + '\n' + sh.stderr).splitlines()), False)))
            elif crack_rc not in (0, 1):              # crack errored, --show clean
                dbg_warn('crack: hashcat run errored', cat='crack', rc=crack_rc)
                self._q.put(('result', (self._extract_error(tail), False)))
            else:                                     # ran fine, nothing cracked
                dbg_info('crack: nothing cracked', cat='crack')
                self._q.put(('result', ('not cracked', False)))
        except Exception as e:
            dbg_exc('crack: worker failed', cat='crack')
            self._q.put(('result', ('error: %s' % e, False)))
        finally:
            self._q.put(('done', 0))

    def _drain(self):
        try:
            while True:
                kind, val = self._q.get_nowait()
                if kind == 'result':
                    self._set_result(*val)
                elif kind == 'done':
                    self._set_running(False)
        except queue.Empty:
            pass
        if self._running:
            self.after(100, self._drain)

    def _set_running(self, on):
        self._running = on
        try:
            self.run_btn.config(state='disabled' if on else 'normal')
            self.stop_btn.config(state='normal' if on else 'disabled')
            self.progress.start() if on else self.progress.reset()
        except (tk.TclError, AttributeError):
            dbg_exc('cracker dialog: set running UI state', cat='crack', on=on)
        if not on:
            self._proc = None

    def _stop(self):
        self._running = False
        p = self._proc
        if p is not None:
            dbg_info('crack: terminating hashcat process', cat='crack')
            try:
                p.terminate()
            except Exception:
                dbg_exc('crack: terminating process', cat='crack')

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.out.get('1.0', 'end-1c'))

    def _on_close(self):
        self._stop()
        for p in self._tmpfiles:
            try:
                os.remove(p)
            except Exception:
                dbg_exc('crack: removing temp file', cat='crack')
        self.destroy()


class _EncryptDialog(tk.Toplevel):
    """Hash-generating popup — the reverse of Crack (same layout): hash each line of
    the Text(s) box, or every word of a wordlist, as any of Crack's hash types. The
    output is in the format hashcat reads, so it can go straight into Crack.
    Options the chosen type doesn't use are greyed out. Non-modal."""

    _MAX = 10000          # hashes per run (a wordlist can hold millions of words)

    def __init__(self, parent, selection=''):
        super().__init__(bg=C['bg'])
        self.sel = (selection or '').strip('\r\n')
        self._q = queue.Queue()
        self._running = False
        self._stop_evt = threading.Event()
        self._drain_id = None
        self.title('Encrypter')
        try:
            self.lift()
        except Exception:
            dbg_exc('encrypter dialog: lift', cat='tools')
        self._build()
        self.update_idletasks()
        req = (max(self.winfo_reqwidth(), 560), self.winfo_reqheight())
        self.minsize(*req)
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except Exception:
            dbg_exc('encrypter dialog: geometry', cat='tools')
        lock_popup_size(self)
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self.bind('<Escape>', lambda _e: self._on_close())

    @staticmethod
    def _entry(parent, **kw):
        return Entry95(parent, disabledbackground=C['bg'], **kw)

    def _build(self):
        # Text(s): header row — the label on the left, and on the right border the
        # run status square ("checkbox") with the loading / status bar filling the
        # gap between them (moved here from the bottom button bar).
        trow = tk.Frame(self, bg=C['bg'])
        # 4px below the loading bar (bar → Text(s) box), the same gap the Crack
        # popup puts under its loading bar.
        trow.pack(fill='x', padx=8, pady=(8, 4))
        tk.Label(trow, text='Text(s):', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left')
        self._result_box = StatusBox(trow, size=18)
        self._result_box.pack(side='right')
        # The loading / status bar matches the main window's loading bar
        # (Chicago95Progress(150, 16)) EXACTLY: a Chicago95Progress renders at its
        # canvas size PLUS a 2px sunken border on every side, so sizing the frame
        # to a bare 150×16 clipped the status entry (which needs 20px tall) and
        # left it shorter than the real bar. Pin it to the main bar's footprint.
        _barw = Chicago95Progress.fit(150)[1] + 2 * Chicago95Progress.BD
        _barh = 16 + 2 * Chicago95Progress.BD
        _sbf = tk.Frame(trow, bg=C['bg'], width=_barw, height=_barh)
        _sbf.pack(side='right', padx=(8, 6))
        _sbf.pack_propagate(False)
        self._status = Entry95(_sbf, state='readonly',
                               readonlybackground=C['window'])
        self._status.pack(fill='both', expand=True)
        tw = tk.Frame(self, bg=C['bg'])
        tw.pack(fill='x', padx=8, pady=(0, 4))
        self.texts = dual_scrollbars(EditText95(tw, width=72, height=5,
                                                wrap='none'))
        attach_tooltip(self.texts, 'The texts to hash, one per line. Spaces count; '
                       'empty lines are skipped.')
        if self.sel:
            self.texts.set_content(self.sel)

        # Same grid as Crack: labels in col 0, the entries share col 1, and col 2
        # holds the right-edge widgets.
        opt = tk.Frame(self, bg=C['bg'])
        opt.pack(fill='x', padx=8, pady=2)
        opt.columnconfigure(1, weight=1)

        def lbl(text, row):
            lab = tk.Label(opt, text=text, bg=C['bg'], font=C['font'], anchor='w')
            lab.grid(row=row, column=0, sticky='w', padx=(0, 6), pady=2)
            return lab
        lbl('Hash type:', 0)
        self._type_var = tk.StringVar(value=next(iter(_HASHCAT_MODES)))
        ddw = max(len(s) for s in _HASHCAT_MODES) + 3
        styled_dropdown(opt, self._type_var, list(_HASHCAT_MODES),
                        command=self._set_type, width=ddw).grid(
                            row=0, column=1, sticky='w', pady=2)
        mrow = tk.Frame(opt, bg=C['bg'])
        mrow.grid(row=0, column=2, sticky='e', padx=(6, 0))
        tk.Label(mrow, text='-m', bg=C['bg'], font=C['font']).pack(side='left')
        self.mode = Entry95(mrow, width=8, state='readonly',
                            readonlybackground=C['window'])
        self.mode.pack(side='left', padx=(4, 0))
        attach_tooltip(self.mode, 'The hashcat mode that cracks this type.')
        # Load wordlist… loads a file's words straight into the Text(s) box above
        # (like the Fuzzer's wordlist loading), so there's no separate Source /
        # Wordlist picker — you always hash the Text(s) box.
        self._load_btn = Btn(mrow, text=' Load wordlist… ',
                             command=self._load_wordlist)
        self._load_btn.pack(side='left', padx=(8, 0))
        attach_tooltip(self._load_btn, 'Load a wordlist file (plain or .gz) into '
                       'the Text(s) box above — the first %d words.' % self._MAX)

        # The salt row's label follows the type (Salt / Challenge / SSID / Payload).
        self._salt_lbl = lbl('Salt:', 3)
        self._salt_lbl.config(width=len('Challenge:'))
        self.salt = self._entry(opt)
        self.salt.grid(row=3, column=1, sticky='we', pady=2)
        attach_tooltip(self.salt, 'Salt, NetNTLMv2 server challenge (hex), WPA SSID '
                       'or JWT payload. Blank = a random salt/challenge per hash, '
                       'or a default SSID/payload.')
        rrow = tk.Frame(opt, bg=C['bg'])
        rrow.grid(row=3, column=2, sticky='e', padx=(6, 0))
        self._rounds_lbl = tk.Label(rrow, text='Rounds:', bg=C['bg'], font=C['font'],
                                    width=len('Rounds:'), anchor='e')
        self._rounds_lbl.pack(side='left')
        self.rounds = self._entry(rrow, width=8)
        self.rounds.pack(side='left', padx=(4, 0))
        attach_tooltip(self.rounds, 'Rounds (sha256crypt / sha512crypt) or cost '
                       '(bcrypt / phpass). Blank = the usual default.')

        lbl('User:', 4)
        urow = tk.Frame(opt, bg=C['bg'])
        urow.grid(row=4, column=1, columnspan=2, sticky='we', pady=2)
        self.user = self._entry(urow)
        self.user.pack(side='left', fill='x', expand=True)
        tk.Label(urow, text='Domain:', bg=C['bg'],
                 font=C['font']).pack(side='left', padx=(6, 4))
        self.domain = self._entry(urow)
        self.domain.pack(side='left', fill='x', expand=True)
        attach_tooltip(self.user, 'User name in a NetNTLMv2 / Kerberos hash.')
        attach_tooltip(self.domain, 'Domain (or Kerberos realm) in the hash.')

        lbl('Output:', 5)
        orow = tk.Frame(opt, bg=C['bg'])
        orow.grid(row=5, column=1, columnspan=2, sticky='w')
        self._fmt = tk.StringVar(value='hash')
        exclusive_checks(orow, self._fmt, [('hash', 'Hash only'),
                                           ('pair', 'hash:plaintext')],
                         command=self._show_results, padx=(0, 8))

        tk.Label(self, text='Result:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8, pady=(4, 0))
        rw = tk.Frame(self, bg=C['bg'])
        rw.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.out = dual_scrollbars(Text95(rw, width=72, height=6))
        self._results = []                    # (hash, plaintext) of the last run

        barf = tk.Frame(self, bg=C['bg'])
        barf.pack(fill='x', padx=8, pady=(0, 8))
        self.run_btn = Btn(barf, text='  Encrypt  ', command=self._start,
                           bg=C['go_bg'], fg=C['action_fg'])
        self.run_btn.pack(side='left')
        self.stop_btn = Btn(barf, text=' Stop ', command=self._stop,
                            state='disabled')
        self.stop_btn.pack(side='left', padx=4)
        Btn(barf, text=' Copy output ', command=self._copy).pack(side='right')
        self._set_type(self._type_var.get())

    # ── option state ──
    def _set_type(self, label):
        _CrackDialog._set_readonly(self.mode, _HASHCAT_MODES[label])
        self._sync()

    def _sync(self):
        """Grey out what the chosen type doesn't use."""
        _fn, salt, rounds, user, domain = HASH_MAKERS[self._type_var.get()]
        self._salt_lbl.config(text=salt or 'Salt:')
        self._rounds_lbl.config(text=rounds or 'Rounds:')
        for w, on in ((self.salt, salt), (self.rounds, rounds), (self.user, user),
                      (self.domain, domain)):
            w.config(state='normal' if on else 'disabled')

    def _load_wordlist(self):
        """Load a wordlist file (plain or .gz) into the Text(s) box, one word per
        line — the Fuzzer's wordlist loading. Capped at the first self._MAX words
        so a huge list (rockyou) can't freeze the Text widget."""
        p = filedialog.askopenfilename(parent=self,
                                       title='Load wordlist into Text(s)')
        if not p:
            return
        import gzip
        try:
            opener = gzip.open if p.endswith('.gz') else open
            words = []
            with opener(p, 'rt', encoding='utf-8', errors='replace') as f:
                for line in f:
                    words.append(line.rstrip('\r\n'))
                    if len(words) >= self._MAX:
                        break
                more = len(words) >= self._MAX and any(True for _ in f)
        except Exception as e:
            dbg_exc('encrypter: loading wordlist', cat='tools')
            messagebox.showerror('Load wordlist', str(e) or type(e).__name__,
                                 parent=self)
            return
        dbg('encrypter: loaded wordlist into texts box', cat='tools',
            words=len(words))
        while words and not words[-1]:            # drop trailing blank lines
            words.pop()
        self.texts.set_content('\n'.join(words))
        if more:
            messagebox.showinfo('Load wordlist',
                                'Loaded the first %d words.' % self._MAX,
                                parent=self)

    # ── run ──
    def _collect(self):
        """Gather field values on the UI thread; returns (spec, error)."""
        label = self._type_var.get()
        _fn, salt, rounds, user, domain = HASH_MAKERS[label]
        # A greyed field keeps its text but doesn't count.
        opts = {k: w.get().strip() for k, w, on in (
            ('salt', self.salt, salt), ('rounds', self.rounds, rounds),
            ('user', self.user, user), ('domain', self.domain, domain)) if on}
        if salt == 'SSID:':
            opts['salt'] = self.salt.get()        # spaces are part of an SSID
        spec = {'label': label, 'opts': opts, 'wordlist': '', 'texts': []}
        spec['texts'] = [t.encode('utf-8') for t in self.texts.get(
            '1.0', 'end-1c').split('\n') if t]
        if not spec['texts']:
            return None, 'Enter at least one text.'
        return spec, None

    @staticmethod
    def _words(spec):
        """The plaintexts (bytes) of a run; a wordlist is read line by line."""
        path = spec['wordlist']
        if not path:
            yield from spec['texts']
            return
        import gzip
        with (gzip.open if path.endswith('.gz') else open)(path, 'rb') as f:
            for line in f:
                word = line.rstrip(b'\r\n')
                if word:
                    yield word

    def _start(self):
        if self._running:
            return
        spec, err = self._collect()
        if err:
            dbg_warn('encrypter: cannot start', cat='tools', reason=err)
            messagebox.showerror('Encrypter', err, parent=self)
            return
        dbg_info('encrypter: starting run', cat='tools', hash_type=spec['label'],
                 count=len(spec['texts']))
        self._results = []
        self._show_results()
        self._set_status('encrypting…', None)
        self._stop_evt = threading.Event()
        self._set_running(True)
        threading.Thread(target=self._worker, args=(spec, self._stop_evt),
                         daemon=True).start()
        self._drain_id = self.after(50, self._drain)

    def _worker(self, spec, stop):
        done, skipped, why, capped, seen = [], 0, '', False, 0
        error = ''
        try:
            last = time.time()
            for word in self._words(spec):
                if stop.is_set():
                    break
                if seen >= self._MAX:
                    capped = True
                    break
                seen += 1
                try:
                    done.append((hash_generate(spec['label'], word, spec['opts']),
                                 word.decode('utf-8', 'replace')))
                except HashSkip as e:
                    skipped, why = skipped + 1, str(e)
                if time.time() - last > 0.25:
                    last = time.time()
                    self._q.put(('progress', 'encrypting… %d' % len(done)))
        except Exception as e:
            dbg_exc('encrypter: worker failed', cat='tools',
                    hash_type=spec['label'])
            error = str(e) or type(e).__name__
        if error:
            text, ok = error, False
        else:
            text = '%d hash%s' % (len(done), '' if len(done) == 1 else 'es')
            if skipped:
                text += ', %d skipped: %s' % (skipped, why)
            if capped:
                text += ' (only the first %d words)' % self._MAX
            if stop.is_set():
                text = 'stopped: ' + text
            ok = bool(done) and not skipped and not stop.is_set()
            if not done and not skipped and not stop.is_set():
                text = 'the wordlist is empty'
        dbg_info('encrypter: run finished', cat='tools', hash_type=spec['label'],
                 hashed=len(done), skipped=skipped, capped=capped,
                 stopped=stop.is_set(), error=bool(error))
        self._q.put(('result', (done, text, ok)))

    def _drain(self):
        self._drain_id = None
        try:
            while True:
                kind, val = self._q.get_nowait()
                if kind == 'progress':
                    self._set_status(val, None)
                else:
                    self._results, text, ok = val
                    self._set_running(False)
                    self._show_results()
                    self._set_status(text, ok)
        except queue.Empty:
            pass
        if self._running:
            self._drain_id = self.after(50, self._drain)

    def _show_results(self):
        pair = self._fmt.get() == 'pair'
        self.out.set_content('\n'.join('%s:%s' % r if pair else r[0]
                                       for r in self._results))

    def _set_status(self, text, ok):
        """The one-line outcome + its ✓/✗ box (ok=None clears the box)."""
        _CrackDialog._set_readonly(self._status, text)
        if ok is None:
            self._result_box.clear()
        else:
            (self._result_box.success if ok else self._result_box.fail)()
            if not ok:
                log_event('✖ Encrypt: %s' % text)

    def _set_running(self, on):
        self._running = on
        self.run_btn.config(state='disabled' if on else 'normal')
        self.stop_btn.config(state='normal' if on else 'disabled')

    def _stop(self):
        self._stop_evt.set()

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.out.get('1.0', 'end-1c'))

    def _on_close(self):
        self._stop()
        if self._drain_id is not None:
            self.after_cancel(self._drain_id)
            self._drain_id = None
        self.destroy()


# ─────────────────────────────────────────────
# CSRFer — a self-contained Cross-Site Request Forgery proof-of-concept builder.
# Define a target URL, query params, body and method; it emits an auto-submitting
# HTML <form> you drop onto an exploit server / attacker page. A cross-site form
# can only issue GET or POST and (on the wire) only the three form content types
# — x-www-form-urlencoded / multipart/form-data / text/plain — so those are the
# PoCs that actually fire from a victim's browser. The pure builder below is unit-
# tested (tests/test_csrfer.py); the dialog is just its front end.
# ─────────────────────────────────────────────

# The three content types a browser honours for a <form>. Any other value is
# emitted verbatim in the enctype attribute, but the browser falls back to
# urlencoded on the wire — the dialog warns about that.
CSRF_FORM_ENCTYPES = (
    'application/x-www-form-urlencoded',
    'multipart/form-data',
    'text/plain',
)

# PoC-delivery modes — how the generated page issues the forged request. The first
# is the default. The display string is also the value passed to csrf_poc_html(mode=).
CSRF_POC_MODES = (
    'Input form',
    'document.location',
    'window.open',
    'Anchor link',
)


def _csrf_attr_escape(s):
    """HTML-attribute-escape a value for a double-quoted attribute, keeping multi-
    line values (e.g. a GraphQL query) intact as character references so the whole
    value survives on one logical attribute line — Burp's own PoC does the same."""
    return (str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace('\r', '&#13;').replace('\n', '&#10;'))


def csrf_poc_html(method, action_url, query_pairs=(), body_pairs=(),
                  enctype='application/x-www-form-urlencoded',
                  auto_submit=True, decode_values=False, encode_values=False,
                  inject_url='', inject_cookie='', inject_type='img',
                  mode='form', no_referrer=False):
    """Build a self-contained CSRF proof-of-concept HTML page.

    method        — 'GET' or 'POST' (a cross-site <form> can only issue these).
    action_url    — the target URL (the server that receives the forged request);
                    an existing query string in it is merged with `query_pairs`.
    query_pairs   — [(name, value), …] for the URL query string.
    body_pairs    — [(name, value), …] for the request body. POST: sent as the
                    form's hidden inputs. GET: merged in AS query inputs too, so a
                    POST request resent as GET carries its body params (the
                    method-based anti-CSRF bypass — token validation that only
                    checks POST is skipped by switching the form to GET).
    enctype       — the form's content type (any string; only CSRF_FORM_ENCTYPES
                    are honoured by browsers). Emitted only for POST.
    auto_submit   — True: add a <script> that submits on load (with
                    history.pushState, Burp-style). False: render a visible
                    'Submit request' button instead.
    decode_values — True: URL-decode (unquote_plus) each name/value first, for a
                    body/query pasted already-encoded (e.g. from the Repeater).
    encode_values — True: URL-Encode Payloads. The WHOLE body is percent-encoded as
                    one blob (its '&' and '=' included), so a value that itself holds
                    '&' survives as %26 instead of being read as a field separator;
                    it becomes a single field carrying the encoded body. The query is
                    encoded per name/value (its '&'/'=' stay literal as the URL's own
                    separators). Applied after any decode. Off by default (a <form>
                    re-encodes its own inputs on submit, so raw values are the norm).
    inject_url    — the cookie-injection endpoint mount (empty = none). Emitted as
                    the src of a carrier element placed BEFORE the form, whose
                    onerror/onload submits the form (planting the forged cookie first,
                    then firing the request). The operator gives only the reflection
                    endpoint after the root — e.g. '/?search=test'. A value with no
                    scheme is a PARTIAL URL, concatenated onto the target's root origin
                    ('/x' → 'https://TARGET/x'); a full absolute URL is used as-is.
    inject_cookie — the cookie to plant as 'name=value' (empty = none). When given,
                    the CRLF-reflection line is mounted onto inject_url automatically:
                    '…%0d%0aSet-Cookie:%20<name=value>%3b%20SameSite=None', so
                    '/?search=test' + 'csrf=fake' becomes
                    'https://TARGET/?search=test%0d%0aSet-Cookie:%20csrf=fake%3b%20
                    SameSite=None'. Leave it empty to use inject_url verbatim (write
                    the whole %0d%0a payload by hand).
    inject_type   — the carrier element for inject_url: 'img' (onerror, default),
                    'iframe' (onload), 'script' (onerror) or 'link' (onerror).
    mode          — how the PoC issues the request:
                    'form' (default) — an auto-submitting hidden-input <form>
                      (honours method, enctype, auto_submit and the inject_* carrier);
                    'document.location' — a <script> that sets document.location to
                      the target with ALL params in the query string, a top-level GET
                      navigation that carries a Lax session cookie (the SameSite-Lax
                      bypass; e.g. the victim visits and the GET fires). Add any method
                      override (e.g. _method=POST) as a param yourself;
                    'window.open' — same, via window.open(url) in a <script>;
                    'anchor link' — a visible <a href> the victim clicks (no script).
                    The navigation modes put query AND body pairs in the query string
                    and emit no <form>; the inject_* carrier applies to 'form' only.
    no_referrer   — True: add <meta name="referrer" content="no-referrer"> so the
                    forged request sends no Referer header (defeats a Referer-based
                    CSRF check / lets a top-level navigation hide its origin).
    """
    from urllib.parse import (urlsplit, urlunsplit, parse_qsl, urlencode,
                              unquote_plus, quote)
    method = (method or 'GET').strip().upper()
    if method not in ('GET', 'POST'):
        method = 'GET'

    def decode(pairs):
        if not decode_values:
            return list(pairs)
        return [(unquote_plus(n), unquote_plus(v)) for n, v in pairs]
    query_pairs = decode(list(query_pairs))
    body_pairs = decode(list(body_pairs))

    # URL-Encode Payloads (encode_values): the WHOLE body is percent-encoded as one
    # blob — including the '&' and '=' structure — so a value that itself contains '&'
    # (which the body box would otherwise read as a field separator) survives as
    # %26. It becomes a single field carrying the encoded body. The query keeps its
    # structure and is encoded per name/value instead, because '&'/'=' there are the
    # URL's own separators and must stay literal for the request to parse.
    if encode_values:
        query_pairs = [(quote(n, safe=''), quote(v, safe=''))
                       for n, v in query_pairs]
        # Rebuild the body's wire string: a name-only field (empty value) keeps no
        # '=', so 'a=1&b' round-trips rather than gaining a stray 'b='.
        wire = '&'.join(n + ('=' + v if v != '' else '') for n, v in body_pairs)
        body_pairs = [(quote(wire, safe=''), '')] if wire else []

    # Merge any query string already on the action URL into query_pairs (its own
    # pairs first, keeping blank values), then strip it off the action.
    parts = urlsplit((action_url or '').strip())
    if parts.query:
        existing = parse_qsl(parts.query, keep_blank_values=True)
        query_pairs = existing + query_pairs
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, '', parts.fragment))

    # A GET form rebuilds the query string from its OWN inputs and discards
    # whatever follows '?' in the action — so the params become hidden inputs and
    # the action carries no query. Both the query AND the body pairs become inputs,
    # so a POST request resent as GET keeps its body params (the method-based
    # anti-CSRF bypass). A POST form keeps its action's query string and sends the
    # body pairs as inputs.
    if method == 'GET':
        action = base
        inputs = query_pairs + body_pairs
    else:
        qs = urlencode(query_pairs) if query_pairs else ''
        action = base + ('?' + qs if qs else '')
        inputs = body_pairs

    a = _csrf_attr_escape
    lines = ['<html>']
    if no_referrer:
        # Suppress the Referer on the forged request (Referer-based CSRF defences).
        lines.append('  <meta name="referrer" content="no-referrer">')
    lines += ['  <!-- CSRF PoC generated by MitMagick -->', '  <body>']

    # Navigation / link modes: no <form>. All params ride in the query string (the
    # method-override, e.g. _method=POST, is a param the operator adds). A top-level
    # GET navigation carries a SameSite=Lax session cookie — the Lax-bypass class.
    m = (mode or 'form').strip().lower()
    if m not in ('form', 'input form', ''):
        nav_pairs = query_pairs + body_pairs
        qs = '&'.join('%s=%s' % (n, v) for n, v in nav_pairs)
        nav_url = base + ('?' + qs if qs else '')

        def _js(s):
            return s.replace('\\', '\\\\').replace('"', '\\"')
        if 'window' in m:
            lines += ['    <script>', '      window.open("%s");' % _js(nav_url),
                      '    </script>']
        elif 'anchor' in m or m == 'link':
            lines.append('    <a href="%s">Click to continue</a>' % a(nav_url))
        else:  # document.location (default navigation mode)
            lines += ['    <script>',
                      '      document.location = "%s";' % _js(nav_url),
                      '    </script>']
        lines += ['  </body>', '</html>', '']
        return '\n'.join(lines)

    # Cookie-injection carrier, placed BEFORE the form: it loads inject_url (planting
    # the forged cookie) and, when the load fails/finishes, submits the form. A
    # PARTIAL inject_url (no scheme) is concatenated onto the target's root origin.
    inj = (inject_url or '').strip()
    if inj:
        if '://' not in inj:
            origin = '%s://%s' % (parts.scheme or 'https',
                                  parts.netloc or 'YOUR-LAB-ID.web-security-academy.net')
            inj = origin + ('' if inj.startswith('/') else '/') + inj
        # Mount the CRLF Set-Cookie reflection line when a cookie to plant is given.
        cookie = (inject_cookie or '').strip()
        if cookie:
            inj += '%0d%0aSet-Cookie:%20' + cookie + '%3b%20SameSite=None'
        submit = 'document.forms[0].submit()'
        itype = (inject_type or 'img').strip().lower()
        if itype == 'iframe':
            lines.append('    <iframe src="%s" onload="%s" '
                         'style="display:none"></iframe>' % (a(inj), submit))
        elif itype == 'script':
            lines.append('    <script src="%s" onerror="%s"></script>'
                         % (a(inj), submit))
        elif itype == 'link':
            lines.append('    <link rel="stylesheet" href="%s" onerror="%s">'
                         % (a(inj), submit))
        else:  # 'img'
            lines.append('    <img src="%s" onerror="%s">' % (a(inj), submit))

    form_open = '    <form action="%s" method="%s"' % (a(action), method)
    if method == 'POST' and enctype:
        form_open += ' enctype="%s"' % a(enctype)
    form_open += '>'
    lines.append(form_open)
    for n, v in inputs:
        lines.append('      <input type="hidden" name="%s" value="%s" />'
                     % (a(n), a(v)))
    if not auto_submit:
        lines.append('      <input type="submit" value="Submit request" />')
    lines.append('    </form>')
    if auto_submit:
        lines += ['    <script>',
                  "      history.pushState('', '', '/');",
                  '      document.forms[0].submit();',
                  '    </script>']
    lines += ['  </body>', '</html>', '']
    return '\n'.join(lines)


def csrf_seed_from_node(node):
    """Derive CSRFer's seed fields from a captured transaction `node` (the
    Send to CSRFer actions). Returns a dict:
      method — 'GET' or 'POST' (kept from the request; inferred from whether a
               body is present when the request method is neither).
      url    — the target URL with its query string stripped off (the query
               moves into the Query params box, so it is not duplicated).
      query  — the URL query string exactly as it rode on the wire (name=value
               pairs joined by &), stripped off `url`.
      body   — the request body exactly as it rode on the wire: a urlencoded form
               body stays the one-line a=1&b=2 string, any other body (JSON, XML,
               …) is passed through verbatim for the operator to adapt.
      ctype  — the form content type, one of CSRF_FORM_ENCTYPES.
      decode — True when the query/body is percent-encoded on the wire, so the PoC
               must URL-decode each value before putting it in a hidden input (the
               browser re-encodes it on submit; a raw %40 would double-encode to
               %2540 and reach the server wrong).
    `node` may be None (returns empty defaults)."""
    from urllib.parse import urlsplit, urlunsplit
    if node is None:
        return {'method': 'POST', 'url': '', 'query': '', 'body': '',
                'ctype': CSRF_FORM_ENCTYPES[0], 'decode': False}

    def map_qs(m):
        """A get_params / post_params dict → one urlencoded-style line (a=1&b=2),
        the way a real request carries the pairs."""
        out = []
        for k, v in (m or {}).items():
            if isinstance(v, (list, tuple)):
                out += ['%s=%s' % (k, x) for x in (v or [''])]
            else:
                out.append('%s=%s' % (k, v))
        return '&'.join(out)

    src = (getattr(node, 'req_url', '') or getattr(node, 'url', '') or '').strip()
    parts = urlsplit(src)
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, '', ''))
    query = parts.query or map_qs(getattr(node, 'get_params', None))

    headers = getattr(node, 'req_headers', None) or {}
    cl = (next((v for k, v in headers.items()
                if str(k).lower() == 'content-type'), '') or '').lower()

    # The body is shown EXACTLY as the request carried it (one line, & -joined for
    # a form body). looks_form only decides the content type, not the formatting.
    body = (getattr(node, 'req_body', '') or '').strip()
    looks_form = bool(body) and (('urlencoded' in cl) or
                                 ('=' in body and '{' not in body
                                  and '<' not in body))
    if not body:
        body = map_qs(getattr(node, 'post_params', None))
        looks_form = looks_form or bool(body)

    # Pick a form content type: multipart stays multipart; a form-shaped body is
    # urlencoded; any other body (JSON, XML, …) maps to the text/plain trick,
    # the only cross-site enctype that can carry a raw blob.
    if 'multipart' in cl:
        ctype = 'multipart/form-data'
    elif looks_form or not body:
        ctype = CSRF_FORM_ENCTYPES[0]
    else:
        ctype = 'text/plain'

    method = (getattr(node, 'req_method', '') or '').strip().upper()
    if method not in ('GET', 'POST'):
        method = 'POST' if body else 'GET'

    # The values go on the wire percent-encoded; the PoC holds the raw value (the
    # browser re-encodes on submit), so decode when a %XX escape is present.
    decode = bool(re.search(r'%[0-9A-Fa-f]{2}', '%s&%s' % (query, body)))

    return {'method': method, 'url': url, 'query': query, 'body': body,
            'ctype': ctype, 'decode': decode}


def csrf_fields_in_body(text, field_names=()):
    """The anti-CSRF token field NAMES present in a urlencoded body/query string
    (`a=1&csrf=…`, one line or one per line) — by the shared anti-CSRF name
    heuristics (csrf / xsrf / authenticity_token / csrfmiddlewaretoken / _token /
    nonce / …) plus any `field_names`. Used to blank the stale token before a
    fresh one is captured. Pure."""
    from urllib.parse import unquote
    out = []
    for raw in re.findall(r'(?:^|[&\n])([^=&\n]+)=', text or ''):
        name = unquote(raw).strip()
        if name and _is_csrf_name(name, field_names) and name not in out:
            out.append(name)
    return out


def csrf_cookie_from_header(cookie_header, field_names=()):
    """The (name, value) of the first anti-CSRF-looking COOKIE in a Cookie header
    (`session=…; csrfKey=XYZ; …`) — by the shared anti-CSRF name heuristics plus any
    `field_names`, so ANY csrf-ish cookie name counts (csrfKey, csrf, xsrf, …), not
    just a literal 'csrfKey'. ('', '') when none. The anti-CSRF cookie (e.g. the
    non-session csrfKey) is delivered as a Set-Cookie header, never as a form field,
    so it lives in the captured request's Cookie — this plucks it out for the <img>
    cookie-injection payload. Pure."""
    for part in (cookie_header or '').split(';'):
        if '=' not in part:
            continue
        name, _, value = part.strip().partition('=')
        name = name.strip()
        if name and _is_csrf_name(name, field_names):
            return name, value.strip()
    return '', ''


class _CSRFDialog(tk.Toplevel):
    """CSRFer — build a Cross-Site Request Forgery proof-of-concept page. Pick a
    method, type the target URL, query params and body (name=value pairs joined by
    & — a real request body — newlines also separate them), choose a content type,
    press **Generate**, then **Copy output** or **Save…** the HTML onto an exploit
    server / attacker page. Non-modal. When opened from a Send to CSRFer action,
    `node` seeds every field from the captured request; the operator then clicks
    Generate."""

    def __init__(self, parent, node=None):
        super().__init__(bg=C['bg'])
        self.title('CSRFer')
        self._seed_node = node
        try:
            self.lift()
        except Exception:
            dbg_exc('csrf dialog: lift', cat='tools')
        self._build()
        self.update_idletasks()
        req = (max(self.winfo_reqwidth(), 620), self.winfo_reqheight())
        self.minsize(*req)
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except Exception:
            dbg_exc('csrf dialog: geometry', cat='tools')
        lock_popup_size(self)
        self.protocol('WM_DELETE_WINDOW', self.destroy)
        self.bind('<Escape>', lambda _e: self.destroy())

    def _build(self):
        # State for the Manage / View toggles — they used to be checkbuttons in
        # the dialog; they now live only in the Options ▾ menu (_options_items).
        self._auto = tk.BooleanVar(value=True)
        self._decode = tk.BooleanVar(value=False)
        self._encode = tk.BooleanVar(value=False)   # URL-Encode Payloads (off)
        self._no_referrer = tk.BooleanVar(value=False)  # no-referrer meta (off)
        self._wrap = tk.BooleanVar(value=False)
        # Captured request headers (Cookie / Referer) — used to fetch and list the
        # csrf tokens for the same session (Manage ▸ Show captured CSRF tokens).
        self._seed_headers = {}

        # Search acts on the input + output boxes (Options ▾ ▸ Search).
        self.search_bar = SearchHub(
            self, groups=[lambda: [self._url, self._query, self._body, self.out]])

        # Target URL / Query params / Body — each LABEL sits ON TOP of its widget.
        # The Options ▾ button shares the Target URL label's line, at the far
        # right (like the Clickjacker's top bar) — no separate title row.
        fields = tk.Frame(self, bg=C['bg'])
        fields.pack(fill='x', padx=8, pady=(8, 2))

        def field_label(text):
            tk.Label(fields, text=text, bg=C['bg'], font=C['font'],
                     anchor='w').pack(fill='x', pady=(4, 0))

        # A gap below this row separates the Options ▾ button from the Target URL
        # entry under it (external pady — the button keeps its own size).
        urow = tk.Frame(fields, bg=C['bg'])
        urow.pack(fill='x', pady=(4, 6))
        tk.Label(urow, text='Target URL:', bg=C['bg'], font=C['font'],
                 anchor='w').pack(side='left')
        self._opt_btn = scroll_menu(urow, 'Options', self._options_items, width=10)
        self._opt_btn.pack(side='right')
        self._url = Entry95(fields)
        self._url.pack(fill='x', pady=(0, 2))
        attach_tooltip(self._url, 'The server that receives the forged request '
                       '(the form action). A query string already in it is merged '
                       'with the Query Payloads box below.')

        # Cookie-inject URL + carrier-type dropdown (to its right), and the cookie to
        # plant. When set, the carrier element is emitted BEFORE the form and submits
        # it once loaded; the CRLF Set-Cookie line is mounted onto the endpoint.
        field_label('Cookie-inject URL:')
        irow = tk.Frame(fields, bg=C['bg'])
        irow.pack(fill='x', pady=(0, 2))
        self._inject = Entry95(irow)
        self._inject.pack(side='left', fill='x', expand=True)
        tk.Label(irow, text='Type:', bg=C['bg'],
                 font=C['font']).pack(side='left', padx=(8, 4))
        self._inject_type = tk.StringVar(value='img')
        styled_dropdown(irow, self._inject_type,
                        ['img', 'iframe', 'script', 'link'],
                        width=8).pack(side='left')
        attach_tooltip(self._inject, 'Optional cookie-injection endpoint — the '
                       'reflection point only, after the root, e.g. /?search=test. '
                       'It becomes the src of a carrier element (picked by the '
                       'dropdown) placed BEFORE the form; its onerror/onload submits '
                       'the form, so the forged cookie is planted first. A PARTIAL '
                       'value (no scheme) is concatenated onto the Target URL\'s root '
                       'origin; a full absolute URL is used as-is. The CRLF '
                       'Set-Cookie line is mounted from the Inject-cookie field. '
                       'Blank = a plain form PoC with no cookie injection.')
        field_label('Inject cookie:')
        self._inject_cookie = Entry95(fields)
        self._inject_cookie.pack(fill='x', pady=(0, 2))
        attach_tooltip(self._inject_cookie, 'The cookie to plant, as name=value — '
                       'e.g. csrf=fake. Mounted onto the Cookie-inject URL as '
                       '%0d%0aSet-Cookie:%20<name=value>%3b%20SameSite=None (the CRLF '
                       'header-injection reflection). Blank = use the Cookie-inject '
                       'URL verbatim (write the whole %0d%0a payload yourself). '
                       '(Options ▾ ▸ Manage ▸ Capture CSRF tokens lists the '
                       'csrf / csrfKey values to paste in.)')

        field_label('Query Payloads:')
        qw = tk.Frame(fields, bg=C['bg'])
        qw.pack(fill='x', pady=(0, 2))
        self._query = dual_scrollbars(EditText95(qw, width=64, height=3,
                                                 wrap='none'))
        attach_tooltip(self._query, 'URL query parameters as a real request: '
                       'name=value pairs joined by & (newlines also separate them; '
                       'name alone = empty value). Added to the target URL. For '
                       'GET, the Body Payloads move here.')

        field_label('Body Payloads:')
        bw = tk.Frame(fields, bg=C['bg'])
        bw.pack(fill='x', pady=(0, 2))
        self._body = dual_scrollbars(EditText95(bw, width=64, height=5,
                                                wrap='none'))
        attach_syntax(self._body)        # ZAP-style colour scheme for the body
        attach_tooltip(self._body, 'Request body exactly as it goes on the wire: '
                       'name=value pairs joined by & (newlines also separate them; '
                       'name alone = empty value). Each becomes a hidden form '
                       'input. POST only — switch to GET and these move to Query '
                       'Payloads (the method-based anti-CSRF bypass), and this box '
                       'is locked until POST.')

        # Method + Content-Type — moved down to sit right above the Output box.
        mrow = tk.Frame(self, bg=C['bg'])
        mrow.pack(fill='x', padx=8, pady=(4, 2))
        tk.Label(mrow, text='Method:', bg=C['bg'],
                 font=C['font']).pack(side='left', padx=(0, 6))
        self._method = tk.StringVar(value='POST')
        styled_dropdown(mrow, self._method, ['GET', 'POST'],
                        command=lambda _v: self._sync(), width=6).pack(side='left')
        tk.Label(mrow, text='Content-Type:', bg=C['bg'],
                 font=C['font']).pack(side='left', padx=(12, 4))
        # A dropdown restricted to the three content types a cross-site <form>
        # can actually send — the operator picks one, never types a free value
        # (any other string just falls back to urlencoded on the wire anyway).
        # The button shows the current value as its label.
        self._ctype = tk.StringVar(value=CSRF_FORM_ENCTYPES[0])
        self._ctype_menu = styled_dropdown(mrow, self._ctype,
                                           list(CSRF_FORM_ENCTYPES), width=30)
        self._ctype_menu.pack(side='left')
        attach_tooltip(self._ctype_menu, 'The form content type — the three a '
                       'cross-site <form> truly sends:\n  • '
                       + '\n  • '.join(CSRF_FORM_ENCTYPES)
                       + '\nGET requests carry no body, so this is ignored for GET.')

        # PoC-delivery mode — how the request is issued. Default is the hidden-input
        # form; the navigation modes are top-level GETs (the SameSite-Lax bypass). The
        # width is fixed to the longest option so the button doesn't resize on pick.
        self._mode = tk.StringVar(value=CSRF_POC_MODES[0])
        self._mode_menu = styled_dropdown(mrow, self._mode, list(CSRF_POC_MODES),
                                          command=lambda _v: self._sync(), width=18)
        fit_dropdown_to_options(self._mode_menu)   # fix width to the widest option
        self._mode_menu.pack(side='left', padx=(12, 0))
        attach_tooltip(self._mode_menu, 'How the PoC issues the request:\n'
                       '  • Input form — an auto-submitting hidden-input <form> '
                       '(the default; honours Method, Content-Type and cookie '
                       'injection).\n  • document.location — a <script> top-level GET '
                       'navigation with every param in the query string; carries a '
                       'SameSite=Lax session cookie (the Lax-bypass class). Add any '
                       '_method override as a payload param yourself.\n  • window.open '
                       '— the same via window.open().\n  • Anchor link — a visible '
                       '<a href> the victim clicks.')

        tk.Label(self, text='Output:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8, pady=(4, 0))
        ow = tk.Frame(self, bg=C['bg'])
        ow.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.out = dual_scrollbars(EditText95(ow, width=72, height=12, wrap='none'))
        attach_syntax(self.out)          # ZAP-style colour scheme for the HTML PoC

        barf = tk.Frame(self, bg=C['bg'])
        barf.pack(fill='x', padx=8, pady=(0, 8))
        Btn(barf, text='  Generate  ', command=self._generate,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        Btn(barf, text=' Save… ', command=self._save).pack(side='right')
        Btn(barf, text=' Copy output ', command=self._copy).pack(side='right',
                                                                 padx=4)
        bind_rightclick_menu(self.out, self._opt_btn.open_menu)
        self._sync()
        self._apply_seed()

    def _manage_vars(self):
        """The Manage-section toggles, by key."""
        return {'auto': self._auto, 'decode': self._decode,
                'encode': self._encode, 'noref': self._no_referrer}

    def _options_items(self):
        """Options ▾ — Manage (the output toggles, moved out of the dialog),
        View (word wrap), Tools (the shared toolkit over the boxes) and Search."""
        reopen = lambda: _reopen_menu(self._opt_btn)
        items = [(divider('Manage'), None)]
        # Capture FRESH csrf tokens by requesting the token page (read-only GET, the
        # real request dropped) so the operator can copy the values. No auto-apply.
        items.append(('Capture CSRF tokens…',
                      lambda: self._open_capture_tokens(reopen)))
        items += mark_rows(
            [('auto', 'Auto-submit on load'),
             ('decode', 'URL-Decode body'),
             ('encode', 'URL-Encode Payloads'),
             ('noref', 'No referrer')],
            lambda k: self._manage_vars()[k].get(),
            lambda k: self._toggle(k, reopen))
        items.append((divider('View'), None))
        items.append(('Reset view', lambda: self._reset_view(reopen)))
        items += mark_rows([('wrap', 'Word wrap')],
                           lambda _k: self._wrap.get(),
                           lambda _k: self._toggle_wrap(reopen))
        items += tools_rows(lambda: [self.out, self._query, self._body], self)
        items += self.search_bar.rows()
        return items

    def _toggle(self, key, reopen=None):
        """Flip a Manage toggle (auto-submit / URL-decode / URL-encode / capture).
        Regenerate if a PoC is already shown, then reopen the menu."""
        var = self._manage_vars()[key]
        var.set(not var.get())
        if self.out.get('1.0', 'end-1c').strip():
            self._generate()
        if reopen:
            reopen()

    def _toggle_wrap(self, reopen=None):
        """View ▸ Word wrap — wrap the Output box's long lines, or not."""
        self._wrap.set(not self._wrap.get())
        self.out.config(wrap='word' if self._wrap.get() else 'none')
        if reopen:
            reopen()

    def _reset_view(self, reopen=None):
        """View ▸ Reset view — no word wrap, the Output scrolled back to the top."""
        self._wrap.set(False)
        self.out.config(wrap='none')
        try:
            self.out.see('1.0')
        except tk.TclError:
            dbg_exc('csrf dialog: reset view scroll', cat='tools')
        if reopen:
            reopen()

    def _set_ctype(self, value):
        """Set the Content-Type dropdown to `value` (one of CSRF_FORM_ENCTYPES)."""
        self._ctype.set(value)

    def _apply_seed(self):
        """Prefill every field from a captured transaction (Send to CSRFer) —
        method, target URL (query stripped), query params and the body as the real
        one-line request body, and the form content type. The PoC is NOT built
        here: the operator reviews the fields and clicks Generate."""
        node = getattr(self, '_seed_node', None)
        if node is None:
            return
        # Keep the captured request's headers (Cookie / Referer) for the
        # Capture-fresh-CSRF-token fetch (same session as the operator).
        self._seed_headers = dict(getattr(node, 'req_headers', None) or {})
        seed = csrf_seed_from_node(node)
        self._method.set(seed['method'])
        self._set_ctype(seed['ctype'])
        # Percent-encoded wire values → turn on URL-decode so the PoC holds the raw
        # value (the browser re-encodes on submit; a %40 left as-is double-encodes).
        self._decode.set(seed['decode'])
        self._sync()                       # grey ctype when the method is GET
        self._url.delete(0, 'end')
        self._url.insert(0, seed['url'])
        if seed['query']:
            self._query.set_content(seed['query'])
        if seed['method'] == 'POST' and seed['body']:
            self._body.set_content(seed['body'])
        # Cookie injection is not seeded here — it is configured in Manage ▸ Cookie
        # injection… (the reflecting endpoint + the login that captures the pair).

    def _sync(self):
        """Keep the form controls in step with the method. GET has no content type
        on the wire, so the Content-Type is greyed; and a cross-site GET carries
        its params in the query string, so any Body Payloads MOVE into Query
        Payloads and the Body box is locked until POST (the method-based anti-CSRF
        bypass). The Manage toggles live in Options ▾ ▸ Manage."""
        is_post = self._method.get() == 'POST'
        # Content-Type only matters for a POST <form>: a GET carries no body, and the
        # navigation modes (document.location / window.open / Anchor link) emit no
        # form at all, so grey it in those cases too.
        is_form = self._mode.get() in ('Input form', 'form')
        self._ctype_menu.config(
            state='normal' if (is_post and is_form) else 'disabled')
        if is_post:
            self._body.config(state='normal')
            return
        # GET: fold the Body Payloads into the Query Payloads, then lock the Body.
        body = self._body.get('1.0', 'end-1c').strip()
        if body:
            q = self._query.get('1.0', 'end-1c').strip()
            self._query.set_content(('%s&%s' % (q, body)) if q else body)
            self._body.set_content('')
        self._body.config(state='disabled')

    @staticmethod
    def _pairs(text):
        """Parse a form string into [(name, value), …]. Fields are separated the
        way a real request carries them — by `&` — and newlines separate them too,
        so a one-line `a=1&b=2` body and a line-per-pair box both parse the same;
        `name` alone means an empty value, and blank fields are skipped."""
        out = []
        norm = (text or '').replace('\r\n', '\n').replace('\n', '&')
        for field in norm.split('&'):
            if not field.strip():
                continue
            n, eq, v = field.partition('=')
            out.append((n, v) if eq else (n, ''))
        return out

    def _local_csrf_tokens(self):
        """The anti-CSRF tokens ALREADY present (no network), as [(source, name,
        value), …] deduped: the csrf PARAMS in the Query / Body Payloads and the csrf
        COOKIES the captured request carried (e.g. csrfKey). All matched by the shared
        anti-CSRF name heuristics — never a hardcoded name."""
        fields = get_csrf_config().get('fields') or []
        headers = getattr(self, '_seed_headers', None) or {}
        rows, seen = [], set()

        def add(source, name, value):
            key = (name, value)
            if name and key not in seen:
                seen.add(key)
                rows.append((source, name, value))

        for text in (self._query.get('1.0', 'end-1c'),
                     self._body.get('1.0', 'end-1c')):
            for n, v in self._pairs(text):
                if _is_csrf_name(n, fields):
                    add('form param', n, v)
        cookie_hdr = next((v for k, v in headers.items()
                           if str(k).lower() == 'cookie'), '')
        for part in cookie_hdr.split(';'):
            if '=' in part:
                nm, _, vv = part.strip().partition('=')
                if _is_csrf_name(nm.strip(), fields):
                    add('request cookie', nm.strip(), vv.strip())
        return rows

    def _capture_src(self):
        """The token-issuing page to REQUEST for fresh tokens — the configured source
        URL, else the captured request's Referer, else the target URL. All captured /
        derived context, nothing hardcoded."""
        headers = getattr(self, '_seed_headers', None) or {}
        return (get_csrf_config().get('source_url')
                or next((v for k, v in headers.items()
                         if str(k).lower() == 'referer'), '')
                or self._url.get().strip())

    def _open_capture_tokens(self, reopen=None):
        """Manage ▸ Capture CSRF tokens — open the popup that fetches FRESH anti-CSRF
        tokens by requesting the token page (a read-only GET; the state-changing
        request is dropped, so the single-use token is not burned) and lists them to
        copy. Nothing is auto-applied."""
        _CSRFCaptureDialog(self, self._capture_src(),
                           dict(getattr(self, '_seed_headers', None) or {}),
                           self._local_csrf_tokens())

    def _generate(self):
        method = self._method.get()
        # Body pairs are always passed: for POST they are the form inputs; for GET
        # they merge in as query inputs (the method-based anti-CSRF bypass).
        html = csrf_poc_html(
            method,
            self._url.get().strip(),
            self._pairs(self._query.get('1.0', 'end-1c')),
            self._pairs(self._body.get('1.0', 'end-1c')),
            enctype=self._ctype.get().strip(),
            auto_submit=self._auto.get(),
            decode_values=self._decode.get(),
            encode_values=self._encode.get(),
            inject_url=self._inject.get().strip(),
            inject_cookie=self._inject_cookie.get().strip(),
            inject_type=self._inject_type.get(),
            mode=self._mode.get(),
            no_referrer=self._no_referrer.get())
        self.out.set_content(html)
        dbg_ok('csrf: generated PoC', cat='tools', method=method,
               enctype=self._ctype.get().strip(), mode=self._mode.get(),
               html_len=len(html))

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.out.get('1.0', 'end-1c'))

    def _save(self):
        html = self.out.get('1.0', 'end-1c')
        if not html.strip():
            warn_unavailable(self, 'Save CSRF PoC',
                             'Nothing to save yet — press Generate first.')
            return
        path = filedialog.asksaveasfilename(
            parent=self, title='Save CSRF PoC', defaultextension='.html',
            initialfile='csrf-poc.html',
            filetypes=[('HTML', '*.html'), ('All files', '*.*')])
        if not path:
            return
        try:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(html)
            dbg_ok('csrf: saved PoC to file', cat='tools', bytes=len(html))
        except OSError as e:
            dbg_exc('csrf: saving PoC file', cat='tools')
            warn_unavailable(self, 'Save CSRF PoC',
                             'Could not write the file:\n%s' % e)


class _CSRFCaptureDialog(tk.Toplevel):
    """CSRFer ▸ Manage ▸ Capture CSRF tokens — fetch FRESH anti-CSRF tokens on
    demand. Press Capture to GET the token page (with the captured session's Cookie)
    and read the tokens out of its HTML and Set-Cookie; this is a read-only request —
    the state-changing form is DROPPED, never submitted, so the single-use token is
    not burned. Every token (the form params + request cookies already in play, plus
    the freshly fetched ones) is listed by source, matched by the shared anti-CSRF
    name heuristics (csrf / xsrf / csrfKey / authenticity_token / _token / nonce / …,
    never a hardcoded name). Nothing is auto-applied: copy the csrf PARAM into the
    form and the csrfKey-style COOKIE value into the Cookie-inject URL."""

    def __init__(self, owner, src, headers, local_rows):
        super().__init__(bg=C['bg'])
        self.title('Capture CSRF tokens')
        self._owner = owner
        self._headers = headers or {}
        self._fields = get_csrf_config().get('fields') or []
        self._rows = list(local_rows or [])
        self._seen = {(n, v) for _s, n, v in self._rows}
        try:
            self.transient(owner)
            self.lift()
        except Exception:
            dbg_exc('csrf capture dialog: transient/lift', cat='tools')

        pad = {'padx': 10}
        tk.Label(self, text='Token page to request:', bg=C['bg'], font=C['font'],
                 anchor='w', justify='left').pack(fill='x', pady=(10, 0), **pad)
        row = tk.Frame(self, bg=C['bg']); row.pack(fill='x', pady=(0, 2), **pad)
        self._url = Entry95(row)
        self._url.pack(side='left', fill='x', expand=True)
        if src:
            self._url.insert(0, src)
        self._btn = Btn(row, text=' Capture ', command=self._capture,
                        bg=C['go_bg'], fg=C['action_fg'])
        self._btn.pack(side='left', padx=(4, 0))

        ow = tk.Frame(self, bg=C['bg'])
        ow.pack(fill='both', expand=True, **pad)
        self._txt = dual_scrollbars(Text95(ow, width=76, height=10, wrap='none'))
        self._repaint()

        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', pady=(10, 10), **pad)
        Btn(bar, text=' Copy output ', command=self._copy).pack(side='left')
        Btn(bar, text=' Close ', command=self.destroy).pack(side='right')

        self.update_idletasks()
        self.minsize(max(self.winfo_reqwidth(), 500), self.winfo_reqheight())
        try:
            self.geometry('+%d+%d' % (owner.winfo_rootx() + 60,
                                      owner.winfo_rooty() + 60))
        except Exception:
            dbg_exc('csrf capture dialog: geometry', cat='tools')
        lock_popup_size(self)
        self.protocol('WM_DELETE_WINDOW', self.destroy)
        self.bind('<Escape>', lambda _e: self.destroy())

    def _repaint(self):
        if self._rows:
            width = max(len(n) for _s, n, _v in self._rows)
            body = '\n'.join('%-*s = %s    [%s]' % (width, n, v, s)
                             for s, n, v in self._rows)
        else:
            body = ''
        self._txt.set_content(body)

    def _add(self, source, name, value):
        key = (name, value)
        if name and key not in self._seen:
            self._seen.add(key)
            self._rows.append((source, name, value))
            return True
        return False

    def _capture(self):
        """Fetch the token page on a worker thread, then list any fresh tokens.
        Feedback is given as popups (no inline info labels)."""
        url = self._url.get().strip()
        if not url:
            warn_unavailable(self, 'Capture CSRF tokens',
                             'Enter a token page URL to request.')
            return
        self._btn.config(text=' Capturing… ', state='disabled')
        inbox = UiInbox.of(self)
        fields, headers = self._fields, self._headers

        dbg_info('csrf capture: fetching token page', cat='tools',
                 field_count=len(fields))

        def worker():
            try:
                res = helper._fetch_csrf_material(url, fields, headers)
            except Exception as e:                       # pragma: no cover
                dbg_exc('csrf capture: fetch token page failed', cat='tools')
                res = (None, None, '%s: %s' % (type(e).__name__, e))
            inbox.post(lambda: self._captured(res))

        import threading
        threading.Thread(target=worker, daemon=True,
                         name='csrf-capture').start()

    def _captured(self, res):
        try:
            self._btn.config(text=' Capture ', state='normal')
        except tk.TclError:
            dbg_exc('csrf capture: restoring button (dialog gone?)',
                    cat='tools')
            return
        body_tokens, resp_cookies, err = res
        if err:
            dbg_warn('csrf capture: could not reach token page', cat='tools')
            warn_unavailable(self, 'Capture CSRF tokens',
                             'Could not reach the token page:\n%s' % err)
            return
        n = 0
        for name, value in (body_tokens or {}).items():
            n += self._add('fetched page param', name, value)
        for name, value in (resp_cookies or {}).items():
            if _is_csrf_name(name, self._fields):
                n += self._add('fetched Set-Cookie', name, value)
        self._repaint()
        if not n:
            warn_unavailable(self, 'Capture CSRF tokens',
                             'No new anti-CSRF tokens were found on that page.')

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self._txt.get('1.0', 'end-1c'))


# ─────────────────────────────────────────────
# Fuzzer payload engine — GENERATORS that produce a payload list (number range /
# charset brute-force / regex expansion; file loading stays in the dialog) and
# per-payload PROCESSORS that transform each payload in order (encode / hash).
# All pure + dependency-free; the Fuzzer dialog (dialogs.py) drives them. Kept
# here beside the Encode/Sign/Crack tooling since it is the same "transform a
# value" family. See FuzzerDialog in dialogs.py.
# ─────────────────────────────────────────────

# Processor key -> human label, in menu order: encoders first, then hashes. A
# per-position chain is a list of these keys, applied left-to-right to each
# payload (so e.g. ['base64','url'] = URL-encode the Base64 of the payload).
FUZZ_PROCESSORS = [
    ('url',       'URL-encode (special)'),
    ('url_all',   'URL-encode (all bytes)'),
    ('base64',    'Base64'),
    ('base64url', 'Base64 (URL-safe)'),
    ('hex',       'Hex'),
    ('octal',     'Octal escape'),
    ('html',      'HTML entities'),
    ('unicode',   'Unicode \\uXXXX escape'),
    ('upper',     'Uppercase'),
    ('lower',     'Lowercase'),
    ('md5',       'MD5'),
    ('sha1',      'SHA-1'),
    ('sha256',    'SHA-256'),
    ('sha512',    'SHA-512'),
]
_FUZZ_PROC_LABELS = dict(FUZZ_PROCESSORS)


def _fuzz_proc_one(value, key):
    """Apply a single processor `key` to the string `value`."""
    if key == 'url':
        return quote(value, safe='')
    if key == 'url_all':
        return ''.join('%%%02X' % b for b in value.encode('utf-8', 'replace'))
    if key == 'base64':
        return base64.b64encode(value.encode('utf-8', 'replace')).decode('ascii')
    if key == 'base64url':
        return base64.urlsafe_b64encode(
            value.encode('utf-8', 'replace')).decode('ascii')
    if key == 'hex':
        return value.encode('utf-8', 'replace').hex()
    if key == 'octal':
        return ''.join('\\%03o' % b for b in value.encode('utf-8', 'replace'))
    if key == 'html':
        return _html.escape(value, quote=True)
    if key == 'unicode':
        return ''.join('\\u%04x' % ord(c) for c in value)
    if key == 'upper':
        return value.upper()
    if key == 'lower':
        return value.lower()
    if key in ('md5', 'sha1', 'sha256', 'sha512'):
        return hashlib.new(key, value.encode('utf-8', 'replace')).hexdigest()
    return value


def fuzz_process_payload(value, chain):
    """Apply a processor chain (ordered list of FUZZ_PROCESSORS keys) to `value`,
    left to right. Unknown keys and per-step errors are skipped; an empty/None
    chain returns `value` unchanged."""
    for key in (chain or ()):
        try:
            value = _fuzz_proc_one(value, key)
        except Exception:
            pass
    return value


def fuzz_proc_label(key):
    """Human label for a processor key (falls back to the key itself)."""
    return _FUZZ_PROC_LABELS.get(key, key)


# Encoder vs Encrypter split (Fuzzer Processors ▾ → Encoder / Encrypter). The
# encoders are the reversible codings; the encrypters are the one-way hashes. The
# Set-encoder / Set-encrypter chain manager draws its Mode list from one of these.
_FUZZ_HASH_KEYS = ('md5', 'sha1', 'sha256', 'sha512')
FUZZ_ENCODERS = [(k, l) for k, l in FUZZ_PROCESSORS if k not in _FUZZ_HASH_KEYS]
FUZZ_ENCRYPTERS = [(k, l) for k, l in FUZZ_PROCESSORS if k in _FUZZ_HASH_KEYS]


def fuzz_apply_chain(value, chain):
    """Apply an ordered Fuzzer transform `chain` to `value`, left to right. Each
    transform is a dict ``{'kind','mode','prefix','suffix'}``: the running value is
    wrapped as ``prefix + value + suffix`` and then run through the single coding
    (an *encoder*) or hash (an *encrypter*) named by `mode` (see
    fuzz_process_payload). An empty/None chain returns `value` unchanged, so e.g.
    ``prefix:FUZZ:suffix`` base64-encoded is one encoder transform, and
    ``[encoder, encrypter]`` encodes then hashes the result."""
    for t in (chain or ()):
        wrapped = (t.get('prefix') or '') + value + (t.get('suffix') or '')
        value = fuzz_process_payload(wrapped, [t.get('mode')])
    return value


# ── generators ──────────────────────────────────────────────────────
# Shared hard cap so a mis-typed range/brute spec cannot blow up memory.
FUZZ_GEN_LIMIT = 100000


def fuzz_gen_number_range(start, stop, step=1, pad=0, base=10):
    """Payload list of the numbers start..stop INCLUSIVE, stepping by `step`
    (negative steps count down). `pad` zero-pads to a fixed width; base 16 emits
    lowercase hex. Bounded by FUZZ_GEN_LIMIT. Raises ValueError on bad input."""
    start, stop, step = int(start), int(stop), int(step)
    if step == 0:
        raise ValueError('step must not be 0')
    pad = max(0, int(pad))
    if base not in (10, 16):
        base = 10
    if step > 0:
        rng = range(start, stop + 1, step)
    else:
        rng = range(start, stop - 1, step)
    out = []
    for n in rng:
        if len(out) >= FUZZ_GEN_LIMIT:
            break
        if base == 16:
            s = format(n, 'x') if n >= 0 else '-' + format(-n, 'x')
        else:
            s = str(n)
        if pad:
            neg = s.startswith('-')
            body = s[1:] if neg else s
            s = ('-' if neg else '') + body.rjust(pad, '0')
        out.append(s)
    return out


def fuzz_gen_iprange(oct1, oct2, oct3, oct4):
    """IPv4 address payloads built from four octet specs. Each octet is either a
    single fixed value ('192') or an inclusive range ('0-255'); a blank octet
    means 0. Every octet (and both ends of a range) must be within 0-255. Emits
    the cartesian product ``a.b.c.d`` across the four ranges in order, bounded by
    FUZZ_GEN_LIMIT. Raises ValueError on bad input."""
    def parse(spec, idx):
        spec = (spec or '').strip()
        if spec == '':
            return [0]
        if '-' in spec:
            lo_s, _, hi_s = spec.partition('-')
            try:
                lo, hi = int(lo_s.strip()), int(hi_s.strip())
            except ValueError:
                raise ValueError('Octet %d: bad range %r' % (idx, spec))
            if lo > hi:
                lo, hi = hi, lo
            if not (0 <= lo <= 255 and 0 <= hi <= 255):
                raise ValueError('Octet %d: range must be within 0-255' % idx)
            return list(range(lo, hi + 1))
        try:
            v = int(spec)
        except ValueError:
            raise ValueError('Octet %d: not a number %r' % (idx, spec))
        if not (0 <= v <= 255):
            raise ValueError('Octet %d: must be 0-255' % idx)
        return [v]

    a = parse(oct1, 1)
    b = parse(oct2, 2)
    c = parse(oct3, 3)
    d = parse(oct4, 4)
    out = []
    for w in a:
        for x in b:
            for y in c:
                for z in d:
                    if len(out) >= FUZZ_GEN_LIMIT:
                        return out
                    out.append('%d.%d.%d.%d' % (w, x, y, z))
    return out


# Burp-style "Null payloads": an empty payload substitutes NOTHING at its
# position, so the request is sent unchanged. Generating N of them repeats one
# request N times (e.g. 5 failed logins per username to trip an account lock in
# Cluster bomb). An empty string can't ride through the payload text box (blank
# lines are skipped there like wordlist noise), so a null is carried as this
# visible sentinel and turned back into '' at substitution time. The '\u00a7'
# marker char (Burp's own) makes it unmistakable and unlikely to be a real
# payload.
FUZZ_NULL_TOKEN = '\u00a7NULL\u00a7'


def fuzz_gen_null(count):
    """`count` Burp-style null (empty) payloads. Each substitutes NOTHING at its
    position, so the request is sent `count` times unchanged \u2014 handy for
    repeating one request N times. Returns FUZZ_NULL_TOKEN sentinels (rendered
    empty at substitution); bounded by FUZZ_GEN_LIMIT. Raises ValueError on a
    non-positive count."""
    n = int(count)
    if n < 1:
        raise ValueError('count must be 1 or more')
    return [FUZZ_NULL_TOKEN] * min(n, FUZZ_GEN_LIMIT)


# Named character sets for the brute-force generator.
FUZZ_CHARSETS = [
    ('digits', '0123456789'),
    ('lower',  'abcdefghijklmnopqrstuvwxyz'),
    ('upper',  'ABCDEFGHIJKLMNOPQRSTUVWXYZ'),
    ('alpha',  'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'),
    ('alnum',  '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'),
    ('hex',    '0123456789abcdef'),
]
_FUZZ_CHARSETS = dict(FUZZ_CHARSETS)


def fuzz_gen_bruteforce(charset, min_len, max_len):
    """Every string over `charset` with length in [min_len, max_len] inclusive
    (shorter first). `charset` may be a named set key (see FUZZ_CHARSETS) or a
    literal set of characters. Bounded by FUZZ_GEN_LIMIT."""
    chars = _FUZZ_CHARSETS.get(charset, charset)
    # De-duplicate while preserving order so a literal set behaves predictably.
    seen = set()
    chars = [c for c in chars if not (c in seen or seen.add(c))]
    if not chars:
        raise ValueError('empty character set')
    lo, hi = max(1, int(min_len)), max(1, int(max_len))
    if hi < lo:
        lo, hi = hi, lo
    out = []
    for length in range(lo, hi + 1):
        for combo in itertools.product(chars, repeat=length):
            out.append(''.join(combo))
            if len(out) >= FUZZ_GEN_LIMIT:
                return out
    return out


# Regex-subset expansion. Not a full engine — enough to turn a pattern into a
# payload set: literals, '.', char classes [..] (ranges + \d \w \s shorthands),
# groups (..), alternation |, and quantifiers ? * + {n} {n,m}. Unbounded * / +
# are capped at `star_max` repeats; total output is bounded by `limit`.
_RX_DOT = list('aA0_-')                         # representative '.' alphabet
_RX_CLASS = {'d': list('0123456789'),
             'w': list('abcdefghijklmnopqrstuvwxyz'
                       'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'),
             's': list(' \t')}


def _rx_cap(items, limit):
    """Truncate a list of expansion strings to `limit` (keep it bounded)."""
    return items[:limit] if len(items) > limit else items


def _rx_class(src, i):
    """Parse a '[...]' character class starting at src[i]=='['; return
    (list_of_single_char_strings, next_index)."""
    i += 1
    chars = []
    while i < len(src) and src[i] != ']':
        c = src[i]
        if c == '\\' and i + 1 < len(src):
            nxt = src[i + 1]
            chars.extend(_RX_CLASS.get(nxt, [nxt]))
            i += 2
            continue
        if (i + 2 < len(src) and src[i + 1] == '-' and src[i + 2] != ']'):
            for o in range(ord(c), ord(src[i + 2]) + 1):
                chars.append(chr(o))
            i += 3
            continue
        chars.append(c)
        i += 1
    return [[ch] for ch in chars] or [['']], (i + 1 if i < len(src) else i)


def _rx_seq(src, i, limit, star_max):
    """Parse a sequence up to '|' or ')'; return (list_of_strings, next_index)."""
    acc = ['']
    while i < len(src) and src[i] not in '|)':
        c = src[i]
        if c == '(':
            atom, i = _rx_alt(src, i + 1, limit, star_max)
            if i < len(src) and src[i] == ')':
                i += 1
        elif c == '[':
            cls, i = _rx_class(src, i)
            atom = [''.join(x) for x in cls]
        elif c == '.':
            atom, i = list(_RX_DOT), i + 1
        elif c == '\\' and i + 1 < len(src):
            nxt = src[i + 1]
            atom = list(_RX_CLASS.get(nxt, [nxt]))
            i += 2
        else:
            atom, i = [c], i + 1
        # optional quantifier on this atom
        lo, hi, i = _rx_quant(src, i, star_max)
        reps = []
        for n in range(lo, hi + 1):
            if n == 0:
                reps.append([''])
            else:
                r = ['']
                for _ in range(n):
                    r = _rx_cap([a + b for a in r for b in atom], limit)
                reps.append(r)
        atom_exp = _rx_cap([s for group in reps for s in group], limit)
        acc = _rx_cap([a + b for a in acc for b in atom_exp], limit)
    return acc, i


def _rx_quant(src, i, star_max):
    """Read a quantifier at src[i] if present; return (lo, hi, next_index)."""
    if i >= len(src):
        return 1, 1, i
    c = src[i]
    if c == '?':
        return 0, 1, i + 1
    if c == '*':
        return 0, star_max, i + 1
    if c == '+':
        return 1, star_max, i + 1
    if c == '{':
        j = src.find('}', i)
        if j != -1:
            spec = src[i + 1:j]
            try:
                if ',' in spec:
                    a, b = spec.split(',', 1)
                    lo = int(a) if a else 0
                    hi = int(b) if b else lo + star_max
                else:
                    lo = hi = int(spec)
                return lo, hi, j + 1
            except ValueError:
                dbg('fuzz regex: unparseable quantifier, treating literally',
                    cat='tools')
    return 1, 1, i


def _rx_alt(src, i, limit, star_max):
    """Parse an alternation (seq ('|' seq)*); return (list_of_strings, next_i)."""
    out, (seq, i) = [], _rx_seq(src, i, limit, star_max)
    out.extend(seq)
    while i < len(src) and src[i] == '|':
        seq, i = _rx_seq(src, i + 1, limit, star_max)
        out.extend(seq)
        out = _rx_cap(out, limit)
    return out, i


def fuzz_gen_regex(pattern, limit=10000, star_max=3):
    """Expand a regex-subset `pattern` into matching strings (see the comment on
    _RX_* for the supported grammar). Bounded to `limit`; unbounded * / + repeat
    at most `star_max` times. Raises ValueError on an empty result."""
    if not pattern:
        raise ValueError('empty pattern')
    limit = min(int(limit), FUZZ_GEN_LIMIT)
    out, _ = _rx_alt(pattern, 0, limit, int(star_max))
    out = [s for s in out if s != '']
    if not out:
        raise ValueError('pattern produced no payloads')
    return out


# ── CBC bit-flipping attack ─────────────────────────────────────────
# A TARGETED CBC bit-flip, not a blind sweep. In CBC each plaintext block is
# P[j] = D(C[j]) XOR C[j-1], so a byte you XOR into one ciphertext block flips
# the SAME byte position of the NEXT plaintext block by the same XOR delta (and
# garbles the block you touched beyond recognition). Given the current plaintext
# and the change you want, we compute delta = cur XOR want for each differing
# byte and apply it to the block that masks the target — producing one crafted
# ciphertext, re-encoded in the seed's own wire format. Classic use: picoCTF
# "More Cookies" and any CBC-cookie auth flag flip, for authorised testing.
#
# Block layout of the decoded seed:
#   has_iv=True  -> IV ‖ C0 ‖ C1 ‖ …   ; plaintext block j is masked by block j
#                   (so blob offset == plaintext offset). Flipping inside block 0
#                   (the IV) garbles nothing; flipping block k>=1 garbles P[k-1].
#   has_iv=False -> C0 ‖ C1 ‖ …         ; plaintext block j (j>=1) is masked by
#                   block j-1 (blob offset == plaintext offset − block_size), and
#                   P0 cannot be flipped (its IV is server-side). Flipping block k
#                   garbles P[k].

# Seed wire formats. The '…x2' forms are DOUBLE base64 (base64 of base64) — the
# shape picoCTF "More Cookies" and several CBC-cookie apps use, where one decode
# still leaves base64 text and only the second reaches the raw ciphertext.
CBC_SEED_FORMATS = ('base64', 'base64url', 'base64x2', 'base64urlx2',
                    'hex', 'raw')


def _b64_decode(s, url):
    body = ''.join((s or '').split())
    body += '=' * (-len(body) % 4)
    return base64.urlsafe_b64decode(body) if url else base64.b64decode(body)


def _cbc_seed_decode(seed, fmt):
    """Decode a seed string in `fmt` (see CBC_SEED_FORMATS) to a mutable
    bytearray. The '…x2' forms decode base64 twice. Raises ValueError on
    malformed input."""
    s = (seed or '').strip()
    if not s:
        raise ValueError('seed is empty')
    try:
        if fmt == 'raw':
            return bytearray(s.encode('latin-1', 'replace'))
        if fmt == 'hex':
            return bytearray(bytes.fromhex(''.join(s.split())))
        url = fmt in ('base64url', 'base64urlx2')
        inner = _b64_decode(s, url)
        if fmt in ('base64x2', 'base64urlx2'):
            inner = _b64_decode(inner.decode('ascii'), url)
        return bytearray(inner)
    except ValueError:
        raise
    except Exception as e:
        dbg_warn('cbc: seed decode failed', cat='tools', fmt=fmt, err=e)
        raise ValueError('could not decode seed as %s: %s' % (fmt, e))


def _cbc_seed_encode(blob, fmt, like=''):
    """Re-encode `blob` (bytes) in `fmt` (see CBC_SEED_FORMATS). The '…x2' forms
    base64-encode twice. Only the OUTERMOST layer's padding is matched to `like`
    (strip '=' when the original seed carried none); the inner layer stays fully
    padded, as the server re-decodes it."""
    raw = bytes(blob)
    if fmt == 'raw':
        return raw.decode('latin-1')
    if fmt == 'hex':
        return raw.hex()
    url = fmt in ('base64url', 'base64urlx2')
    enc = base64.urlsafe_b64encode if url else base64.b64encode
    if fmt in ('base64x2', 'base64urlx2'):
        out = enc(enc(raw)).decode('ascii')
    else:
        out = enc(raw).decode('ascii')
    if '=' not in (like or '').strip():
        out = out.rstrip('=')
    return out


def fuzz_gen_cbc_bitflip(seed, known_plaintext, find, replace, *,
                         seed_fmt='base64', block_size=16, has_iv=True):
    """Craft one CBC bit-flipped ciphertext from `seed`.

    `known_plaintext` is what the seed currently decrypts to; `find` is the
    substring of it to change and `replace` the value to force in (same length).
    Returns ``([payload], note)`` where `payload` is the re-encoded crafted
    ciphertext and `note` is a human warning about which plaintext block(s) the
    attack necessarily garbles ('' when the flip is clean, e.g. an IV-only edit).
    Raises ValueError on any input that cannot yield a valid flip."""
    blob = _cbc_seed_decode(seed, seed_fmt)
    B = int(block_size)
    if B <= 0:
        raise ValueError('block size must be positive')
    if len(blob) % B != 0:
        raise ValueError('decoded length %d is not a multiple of block size %d'
                         % (len(blob), B))
    kp = known_plaintext or ''
    if not find:
        raise ValueError('nothing to find — enter the text to change')
    if len(find) != len(replace):
        raise ValueError('find (%d) and replace (%d) must be the same length'
                         % (len(find), len(replace)))
    idx = kp.find(find)
    if idx < 0:
        raise ValueError('find text is not present in the known plaintext')
    find_b = find.encode('latin-1', 'replace')
    repl_b = replace.encode('latin-1', 'replace')

    out = bytearray(blob)
    garbled = set()
    changed = False
    for k in range(len(find_b)):
        if find_b[k] == repl_b[k]:
            continue
        p_off = idx + k                       # plaintext byte offset
        b_off = p_off if has_iv else p_off - B
        if b_off < 0:
            raise ValueError(
                'offset %d is in the first block, whose IV is server-side and '
                'cannot be flipped; try "First block is IV" if the seed carries '
                'its IV' % p_off)
        if b_off >= len(blob):
            raise ValueError('offset %d is past the end of the ciphertext'
                             % p_off)
        out[b_off] ^= (find_b[k] ^ repl_b[k]) & 0xFF
        changed = True
        touched = b_off // B
        if has_iv:
            if touched >= 1:
                garbled.add(touched - 1)      # C[t] decrypts to P[t-1]
        else:
            garbled.add(touched)              # C[t] decrypts to P[t]
    if not changed:
        raise ValueError('find and replace are identical — nothing to flip')

    payload = _cbc_seed_encode(out, seed_fmt, like=seed)
    note = ''
    if garbled:
        blocks = ', '.join('#%d' % b for b in sorted(garbled))
        note = ('this flip garbles plaintext block(s) %s (bytes %d–%d of the '
                'decrypted value) — unavoidable in CBC. It works only if those '
                'bytes are not themselves validated.'
                % (blocks, min(garbled) * B, (max(garbled) + 1) * B - 1))
    return [payload], note


# ── CBC blind bit/byte sweep ────────────────────────────────────────
# When you DON'T know the plaintext or where the interesting field lives (the
# picoCTF "More Cookies" case): mutate the decoded seed exhaustively and let the
# server tell you which mutation matters. 'bit' flips each bit in turn
# (len×8 candidates); 'byte' tries every other value at each byte (len×255).
# Each candidate is a complete, re-encoded cookie — drop it straight into a
# §FUZZ§ position. `start`/`stop` bound the byte window so a long token does
# not explode; the whole thing is capped at FUZZ_GEN_LIMIT.

def fuzz_gen_cbc_sweep(seed, *, seed_fmt='base64', mode='bit',
                       start=0, stop=None):
    """Every single-`mode` mutation of `seed` over byte offsets [start, stop).

    mode='bit'  -> flip one bit at a time (8 candidates per byte).
    mode='byte' -> set each byte to every value but its own (255 per byte).
    Returns a list of re-encoded seed strings. Bounded by FUZZ_GEN_LIMIT.
    Raises ValueError on bad input."""
    blob = _cbc_seed_decode(seed, seed_fmt)
    n = len(blob)
    lo = max(0, int(start or 0))
    hi = n if stop in (None, '') else min(n, int(stop))
    if hi <= lo:
        raise ValueError('empty byte window (start %d, stop %d, length %d)'
                         % (lo, hi, n))
    if mode not in ('bit', 'byte'):
        raise ValueError('mode must be "bit" or "byte"')
    out = []
    for i in range(lo, hi):
        orig = blob[i]
        if mode == 'bit':
            for bit in range(8):
                blob[i] = orig ^ (1 << bit)
                out.append(_cbc_seed_encode(blob, seed_fmt, like=seed))
                if len(out) >= FUZZ_GEN_LIMIT:
                    blob[i] = orig
                    return out
        else:
            for val in range(256):
                if val == orig:
                    continue
                blob[i] = val
                out.append(_cbc_seed_encode(blob, seed_fmt, like=seed))
                if len(out) >= FUZZ_GEN_LIMIT:
                    blob[i] = orig
                    return out
        blob[i] = orig
    return out


# ─────────────────────────────────────────────
# Deobfuscator — the popup over deobfuscate.py. Static only: it rewrites the code
# as text and never runs it.
# ─────────────────────────────────────────────
def node_response_code(node):
    """A node's response body as text for the Deobfuscator (Content-Encoding undone
    whatever the Decompress toggle says), or '' when it has none or it is binary."""
    if getattr(node, 'resp_bytes', None) is not None:
        return ''                         # media, not code
    raw, headers, text = node_body(node, 'resp')
    if raw is None:
        return ''
    data, _coding, decoded = decode_body(raw, headers)
    if not decoded and getattr(node, 'resp_raw', None) is None:
        return text
    if b'\0' in data[:4096]:
        return ''
    return data.decode('utf-8', 'replace')


def send_to_deobfuscator(parent, node, on_save=None):
    """Open the Deobfuscator on `node`'s response, or warn when there is no code.
    `on_save(new_node)` adds a node to the graph (Options ▸ Save in Site Structure)."""
    code = node_response_code(node)
    if not code.strip():
        warn_unavailable(parent, 'Send to Deobfuscator',
                         'This response has no text body to deobfuscate.')
        return None
    return DeobfuscatorDialog(parent, code, node, on_save)


def deobfuscated_node(node, code):
    """A new edited SiteNode: `node`'s request, with `code` as its response body."""
    new = SiteNode(url=node.url, node_type=node.node_type, parent_url=node.parent_url)
    new.req_method   = node.req_method
    new.req_url      = node.req_url
    new.req_headers  = dict(node.req_headers or {})
    new.req_body     = node.req_body
    new.req_raw      = node.req_raw
    new.headers      = dict(node.headers or {})
    # Just the body changes; the graph tags the copy as a numbered duplicate (N).
    new.title        = node.title
    new.status_code  = node.status_code
    new.content_type = node.content_type
    new.resp_status  = node.resp_status
    new.resp_reason  = node.resp_reason
    # The body is new text, so the original's encoding and length no longer apply.
    new.resp_headers = {k: v for k, v in (node.resp_headers or {}).items()
                        if k.lower() not in ('content-encoding', 'content-length',
                                             'transfer-encoding')}
    new.resp_body    = code
    new.raw_html     = code
    new.text_content = code
    new.scanned      = True
    new.edited       = True
    return new


def _labeled_io_split(parent, left_label, right_label):
    """An Input | Output horizontal split with the two labels in a strip ABOVE the
    panes, so the draggable vertical sash spans only the textboxes — it never
    crosses the label line (the same fix as the request/response boxes). The left
    label's width tracks the left pane as the sash is dragged. Returns
    (input_txt, output_txt): input editable (EditText95), output read-only
    (Text95), both with body syntax colouring and their own scrollbars."""
    cont = tk.Frame(parent, bg=C['bg'])
    cont.pack(fill='both', expand=True, padx=8, pady=(0, 4))
    lab = tk.Frame(cont, bg=C['bg'])
    lab.pack(fill='x')
    lab.columnconfigure(0, weight=0)       # col 0 tracks the left pane's width
    lab.columnconfigure(1, weight=1)
    tk.Label(lab, text=left_label, bg=C['bg'],
             font=C['font_b']).grid(row=0, column=0, sticky='w')
    tk.Label(lab, text=right_label, bg=C['bg'],
             font=C['font_b']).grid(row=0, column=1, sticky='w', padx=(6, 0))
    split = _paned(cont, 'horizontal')
    split.pack(fill='both', expand=True, pady=(2, 0))

    def box(cls):
        pane = tk.Frame(split, bg=C['bg'])
        wrap = tk.Frame(pane, bg=C['bg'])
        wrap.pack(fill='both', expand=True)
        txt = cls(wrap)
        dual_scrollbars(txt)
        attach_syntax(txt, 'body')
        split.add(pane, minsize=200, stretch='always')
        return pane, txt

    lpane, input_txt = box(EditText95)
    _rpane, output_txt = box(Text95)

    def _sync_labels(_e=None):
        try:
            w = lpane.winfo_width()
        except tk.TclError:
            return
        if w > 1:
            lab.columnconfigure(0, minsize=w)
    lpane.bind('<Configure>', _sync_labels, add='+')

    def _centre(_arg=None):
        w = split.winfo_width()
        if w <= 400:                            # 2 × the panes' minsize
            return False
        split.sash_place(0, (w - 6) // 2, 1)    # 6 = the sash width (_paned)
        return True
    _centre_req = _when_shown(split, _centre)
    cont._reset_view = _centre_req          # Options ▾ ▸ Reset view
    _centre_req()                           # first render: centred
    reset_view_on_resize(cont)              # a window resize re-centres it
    return cont, input_txt, output_txt


class DeobfuscatorDialog(tk.Toplevel):
    """The code on the left (editable), its deobfuscated form on the right, and what
    was done below. Nothing runs until the user picks a type and clicks
    **Deobfuscate**; the work runs on a worker thread so a large script doesn't
    freeze the app."""

    def __init__(self, parent, code='', node=None, on_save=None):
        super().__init__(bg=C['bg'])
        self.node, self.on_save = node, on_save
        source = (node.req_url or node.url or '') if node is not None else ''
        self.title('Deobfuscator — %s' % source if source else 'Deobfuscator')
        self._output = ''
        self._run_id = 0
        self.minsize(640, 420)
        self.geometry('1100x650')
        remember_popup_geometry(self, 'DeobfuscatorDialog')
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except tk.TclError:
            dbg_exc('deobfuscator dialog: geometry', cat='tools')
        self._build()
        self.input_txt.set_content(code)
        self._set_notes('Choose a type and click Deobfuscate.')
        self.bind('<Escape>', lambda _e: self.destroy())

    def _build(self):
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(8, 4))
        labels = [label for _key, label in DEOB_KINDS]
        self.kind_var = tk.StringVar(value=labels[0])
        self.kind_btn = styled_dropdown(bar, self.kind_var, labels,
                                        width=max(len(l) for l in labels) + 2,
                                        height=len(labels))
        self.kind_btn.pack(side='left', padx=(0, 4))
        self.progress = Chicago95Progress(bar, width=150, height=16)
        self.progress.pack(side='left', padx=(0, 6))
        self.status = StatusBox(bar, size=18)
        self.status.pack(side='left', padx=(0, 6))
        self.identify_btn = Btn(bar, text=' Identify Obfuscation ',
                                command=self._identify)
        self.identify_btn.pack(side='left')
        self._opt_btn = build_codec_menus(
            bar, lambda: [self.input_txt, self.output_txt], side='right',
            show_media=True, crlf=False, reset_view=self._reset_view,
            extra_items=self._opt_extra)

        bottom = tk.Frame(self, bg=C['bg'])
        bottom.pack(side='bottom', fill='x', padx=8, pady=(0, 6))
        self.run_btn = Btn(bottom, text=' Deobfuscate ', command=self._run)
        self.run_btn.pack(side='bottom', anchor='w', pady=(4, 0))
        # Options ▾ ▸ Search: the clicked box (Search) or Input + Deobfuscated
        # together (Search all).
        self.search_bar = SearchHub(
            self, groups=[lambda: [self.input_txt, self.output_txt]])
        self.notes_txt = Text95(bottom, height=4, wrap='word', font=C['font'])
        self.notes_txt.pack(side='top', fill='x')

        cont, self.input_txt, self.output_txt = _labeled_io_split(
            self, 'Input', 'Deobfuscated')
        self._view_conts = [cont]          # Options ▾ ▸ Reset view re-centres it
        bind_rightclick_menu(self, self._opt_btn.open_menu)

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the Input/Output resize bar."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def _opt_extra(self):
        return [(divider('Save'), None),
                ('Save in Site Structure', self._send_to_graph)] + self.search_bar.rows()

    def _kind(self):
        label = self.kind_var.get()
        return next(key for key, lbl in DEOB_KINDS if lbl == label)

    def _run(self):
        """Deobfuscate the input box as the chosen type on a worker thread. A newer
        run supersedes one still working, so only the latest result is shown."""
        code = body_source_text(self.input_txt)
        kind = self._kind()
        self._run_id += 1
        run_id = self._run_id
        self.status.clear()
        self.progress.start()
        self._set_notes('Working…')
        inbox = UiInbox.of(self)

        dbg_info('deobfuscate: starting', cat='tools', kind=kind,
                 input_len=len(code or ''))

        def work():
            try:
                result = deobfuscate(code, kind)
                error = None
                dbg_ok('deobfuscate: done', cat='tools', kind=kind,
                       out_len=len(result.text), found=result.found)
            except Exception as e:      # hostile input must not take the app down
                dbg_exc('deobfuscate: failed', cat='tools', kind=kind)
                result, error = None, '%s: %s' % (type(e).__name__, e)
            inbox.post(lambda: self._show(run_id, result, error))
        threading.Thread(target=work, daemon=True).start()

    def _identify(self):
        """Identify the input box's obfuscation on a worker thread and select the
        best match in the dropdown; every match is listed in the notes."""
        code = body_source_text(self.input_txt)
        self._run_id += 1
        run_id = self._run_id
        self.status.clear()
        self.progress.start()
        self._set_notes('Identifying…')
        inbox = UiInbox.of(self)

        dbg_info('deob identify: starting', cat='tools',
                 input_len=len(code or ''))

        def work():
            try:
                kinds, error = deob_identify(code), None
                dbg_ok('deob identify: done', cat='tools',
                       matches=len(kinds))
            except Exception as e:      # hostile input must not take the app down
                dbg_exc('deob identify: failed', cat='tools')
                kinds, error = [], '%s: %s' % (type(e).__name__, e)
            inbox.post(lambda: self._show_identified(run_id, kinds, error))
        threading.Thread(target=work, daemon=True).start()

    def _show_identified(self, run_id, kinds, error):
        if run_id != self._run_id:
            return
        self.progress.reset()
        if error or not kinds:
            self.status.fail()
            self._set_notes('Could not identify this input (%s)' % error if error
                            else 'No known obfuscation identified.')
            return
        labels = [_DEOB_LABELS[k] for k in kinds]
        self.kind_var.set(labels[0])
        (self.status.success if len(kinds) == 1 else self.status.question)()
        self._set_notes('Identified: ' + ', '.join(labels))

    def _show(self, run_id, result, error):
        if run_id != self._run_id:
            return
        self.progress.reset()
        if error:
            self.status.fail()
            self._set_notes('Could not deobfuscate this input (%s)' % error)
            return
        self._output = result.text
        self.output_txt.set_content(result.text)
        if result.found:
            self.status.success()
        else:
            self.status.fail()
        self._set_notes('\n'.join('• ' + n for n in result.notes))
        self.search_bar.refresh()

    def _set_notes(self, text):
        self.notes_txt.set_content(text)

    def _send_to_graph(self):
        """Add the deobfuscated code to the graph as a new node, beside the original."""
        if not self._output:
            warn_unavailable(self, 'Save in Site Structure',
                             'There is nothing to send yet. Click Deobfuscate first.')
            return
        if self.node is None or not self.on_save:
            warn_unavailable(self, 'Save in Site Structure',
                             'This code did not come from a node, so it cannot be '
                             'added to the graph.')
            return
        self.on_save(deobfuscated_node(self.node, self._output))
        self._set_notes('Added to the graph as a new node.')



# ─────────────────────────────────────────────
# WebAssembly disassembler dialog — the SAME layout and mechanics as the
# Deobfuscator (input on the left, its disassembly on the right, a type dropdown,
# Identify, a run button, notes, Options, search, worker thread); the one
# difference is it disassembles a .wasm instead of deobfuscating code. Static:
# disassemble.py never runs the module. Opened from Options ▸ Send to Disassembler
# in the Site Structure, Node Inspector and History.
# ─────────────────────────────────────────────
def node_response_bytes(node):
    """A node's response body as the decoded wire BYTES (Content-Encoding undone),
    or None when it has no response. Works for a binary (resp_bytes / resp_raw)
    body as well as a text one — what the disassembler needs for a .wasm."""
    raw, headers, _text = node_body(node, 'resp')
    if raw is None:
        return None
    data, _coding, _decoded = decode_body(raw, headers)
    return data


def send_to_disassembler(parent, node, on_save=None):
    """Open the WebAssembly Disassembler on `node`'s response, or warn when the
    response is not a .wasm binary. `on_save(new_node)` adds a node to the graph
    (Options ▸ Save in Site Structure), exactly like the Deobfuscator."""
    data = node_response_bytes(node)
    if not data or not is_wasm(data):
        warn_unavailable(parent, 'Send to Disassembler',
                         'This response is not a WebAssembly (.wasm) binary '
                         '(it must start with the \\0asm magic).')
        return None
    return DisassemblerDialog(parent, data, node, on_save)


def disassembled_node(node, wat):
    """A new edited SiteNode: `node`'s request, with the WAT `wat` as its response
    body (mirrors `deobfuscated_node`)."""
    new = SiteNode(url=node.url, node_type=node.node_type, parent_url=node.parent_url)
    new.req_method   = node.req_method
    new.req_url      = node.req_url
    new.req_headers  = dict(node.req_headers or {})
    new.req_body     = node.req_body
    new.req_raw      = node.req_raw
    new.headers      = dict(node.headers or {})
    # Just the body changes; the graph tags the copy as a numbered duplicate (N).
    new.title        = node.title
    new.status_code  = node.status_code
    new.content_type = node.content_type
    new.resp_status  = node.resp_status
    new.resp_reason  = node.resp_reason
    # The body is new text (WAT), so the original's encoding/length no longer apply.
    new.resp_headers = {k: v for k, v in (node.resp_headers or {}).items()
                        if k.lower() not in ('content-encoding', 'content-length',
                                             'transfer-encoding')}
    new.resp_body    = wat
    new.raw_html     = wat
    new.text_content = wat
    new.scanned      = True
    new.edited       = True
    return new


class DisassemblerDialog(tk.Toplevel):
    """The input (the .wasm as hex) on the left, its disassembly on the right, and
    what was done below — the same workbench as the Deobfuscator. Nothing runs
    until the user picks a view and clicks **Disassemble**; the work runs on a
    worker thread so a large module doesn't freeze the app."""

    def __init__(self, parent, data=b'', node=None, on_save=None):
        super().__init__(bg=C['bg'])
        self.node, self.on_save = node, on_save
        source = (node.req_url or node.url or '') if node is not None else ''
        self.title('Disassembler — %s' % source if source else 'Disassembler')
        self._output = ''
        self._run_id = 0
        self.minsize(640, 420)
        self.geometry('1100x650')
        remember_popup_geometry(self, 'DisassemblerDialog')
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except tk.TclError:
            dbg_exc('disassembler dialog: geometry', cat='tools')
        self._build()
        self.input_txt.set_content(bytes(data or b'').hex())
        self._set_notes('Choose a view and click Disassemble.')
        self.bind('<Escape>', lambda _e: self.destroy())

    def _build(self):
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(8, 4))
        labels = [label for _key, label in DISASM_KINDS]
        self.kind_var = tk.StringVar(value=labels[0])
        self.kind_btn = styled_dropdown(bar, self.kind_var, labels,
                                        width=max(len(l) for l in labels) + 2,
                                        height=len(labels))
        self.kind_btn.pack(side='left', padx=(0, 4))
        self.progress = Chicago95Progress(bar, width=150, height=16)
        self.progress.pack(side='left', padx=(0, 6))
        self.status = StatusBox(bar, size=18)
        self.status.pack(side='left', padx=(0, 6))
        self.identify_btn = Btn(bar, text=' Identify Format ',
                                command=self._identify)
        self.identify_btn.pack(side='left')
        self._opt_btn = build_codec_menus(
            bar, lambda: [self.input_txt, self.output_txt], side='right',
            show_media=True, crlf=False, reset_view=self._reset_view,
            extra_items=self._opt_extra)

        bottom = tk.Frame(self, bg=C['bg'])
        bottom.pack(side='bottom', fill='x', padx=8, pady=(0, 6))
        self.run_btn = Btn(bottom, text=' Disassemble ', command=self._run)
        self.run_btn.pack(side='bottom', anchor='w', pady=(4, 0))
        # Options ▾ ▸ Search: the clicked box (Search) or Input + Disassembly
        # together (Search all).
        self.search_bar = SearchHub(
            self, groups=[lambda: [self.input_txt, self.output_txt]])
        self.notes_txt = Text95(bottom, height=4, wrap='word', font=C['font'])
        self.notes_txt.pack(side='top', fill='x')

        cont, self.input_txt, self.output_txt = _labeled_io_split(
            self, 'Input (.wasm hex)', 'Disassembly')
        self._view_conts = [cont]          # Options ▾ ▸ Reset view re-centres it
        bind_rightclick_menu(self, self._opt_btn.open_menu)

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the Input/Output resize bar."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def _opt_extra(self):
        return [(divider('Save'), None),
                ('Save in Site Structure', self._send_to_graph)] + self.search_bar.rows()

    def _kind(self):
        label = self.kind_var.get()
        return next(key for key, lbl in DISASM_KINDS if lbl == label)

    @staticmethod
    def _input_bytes(text):
        """The .wasm bytes from the input box: its text read as hex (whitespace,
        `0x` and `\\x` ignored, an odd trailing nibble dropped)."""
        h = re.sub(r'(?i)0x|\\x|[^0-9a-f]', '', text or '')
        if len(h) % 2:
            h = h[:-1]
        try:
            return bytes.fromhex(h)
        except ValueError:
            dbg_warn('disassemble: input hex did not parse', cat='tools',
                     hex_len=len(h))
            return b''

    def _run(self):
        """Disassemble the input box as the chosen view on a worker thread. A newer
        run supersedes one still working, so only the latest result is shown."""
        data = self._input_bytes(body_source_text(self.input_txt))
        kind = self._kind()
        self._run_id += 1
        run_id = self._run_id
        self.status.clear()
        self.progress.start()
        self._set_notes('Working…')
        inbox = UiInbox.of(self)

        dbg_info('disassemble: starting', cat='tools', kind=kind,
                 input_len=len(data or b''))

        def work():
            try:
                result = disassemble(data, kind)
                error = None
                dbg_ok('disassemble: done', cat='tools', kind=kind,
                       out_len=len(getattr(result, 'text', '') or ''))
            except Exception as e:      # hostile input must not take the app down
                dbg_exc('disassemble: failed', cat='tools', kind=kind)
                result, error = None, '%s: %s' % (type(e).__name__, e)
            inbox.post(lambda: self._show(run_id, result, error))
        threading.Thread(target=work, daemon=True).start()

    def _identify(self):
        """Identify the input box's binary format on a worker thread; the result
        (WASM? version / sections / size) goes in the notes."""
        data = self._input_bytes(body_source_text(self.input_txt))
        self._run_id += 1
        run_id = self._run_id
        self.status.clear()
        self.progress.start()
        self._set_notes('Identifying…')
        inbox = UiInbox.of(self)

        dbg_info('disasm identify: starting', cat='tools',
                 input_len=len(data or b''))

        def work():
            try:
                ok, summary = disasm_identify(data)
                error = None
                dbg_ok('disasm identify: done', cat='tools', recognized=ok)
            except Exception as e:      # hostile input must not take the app down
                dbg_exc('disasm identify: failed', cat='tools')
                ok, summary, error = False, '', '%s: %s' % (type(e).__name__, e)
            inbox.post(lambda: self._show_identified(run_id, ok, summary, error))
        threading.Thread(target=work, daemon=True).start()

    def _show_identified(self, run_id, ok, summary, error):
        if run_id != self._run_id:
            return
        self.progress.reset()
        if error:
            self.status.fail()
            self._set_notes('Could not identify this input (%s)' % error)
            return
        (self.status.success if ok else self.status.fail)()
        self._set_notes(summary)

    def _show(self, run_id, result, error):
        if run_id != self._run_id:
            return
        self.progress.reset()
        if error:
            self.status.fail()
            self._set_notes('Could not disassemble this input (%s)' % error)
            return
        self._output = result.text
        self.output_txt.set_content(result.text)
        if result.found:
            self.status.success()
        else:
            self.status.fail()
        self._set_notes('\n'.join('• ' + n for n in result.notes))
        self.search_bar.refresh()

    def _set_notes(self, text):
        self.notes_txt.set_content(text)

    def _send_to_graph(self):
        """Add the disassembly to the graph as a new node, beside the original."""
        if not self._output:
            warn_unavailable(self, 'Save in Site Structure',
                             'There is nothing to send yet. Click Disassemble first.')
            return
        if self.node is None or not self.on_save:
            warn_unavailable(self, 'Save in Site Structure',
                             'This did not come from a node, so it cannot be '
                             'added to the graph.')
            return
        self.on_save(disassembled_node(self.node, self._output))
        self._set_notes('Added to the graph as a new node.')
