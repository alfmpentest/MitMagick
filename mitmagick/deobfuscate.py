# ── mitmagick/deobfuscate.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (re, base64, …) are already
# defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# JavaScript deobfuscation — pure and STATIC: captured code comes from the target,
# so it is only ever tokenized and rewritten, never executed.
#   deobfuscate(text, kind) -> DeobResult(text, notes, found)
# `kind` is a DEOB_KINDS key. Handles string-array obfuscators (obfuscator.io /
# javascript-obfuscator: rotated arrays, offset decoders, base64 and RC4 encodings,
# aliases), Dean Edwards' packer, eval / Function of constant strings, JSFuck,
# AAEncode, JJEncode, encoded literals and constant expressions, and plain text
# encodings. HTML input has each inline <script> rewritten and the markup kept.
# ─────────────────────────────────────────────
from collections import namedtuple
from urllib.parse import unquote as _deob_unquote
import codecs

DeobResult = namedtuple('DeobResult', 'text notes found', defaults=(True,))

DEOB_MAX_CHARS = 5_000_000
_DEOB_MAX_ROUNDS = 6          # eval inside eval inside …

_DEOB_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<str>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
  | (?P<num>0[xX][0-9a-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?
        |(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?)
  | (?P<id>[A-Za-z_$\u0080-\U0010ffff][\w$\u0080-\U0010ffff]*)
  | (?P<punct>>>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=
        |=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=
        |<<|>>|\*\*|.)
""", re.X | re.S)

_DEOB_KEYWORDS = frozenset(
    'return typeof instanceof in of new delete void throw case do else yield '
    'await var let const function if for while switch catch finally try break '
    'continue default class extends'.split())
# After these, an expression starts (so '/' opens a regex and '[' an array).
_DEOB_VALUE_END = (')', ']', '}')
# Tokens that bind looser than + and -, so `<here> 1 + 2 <here>` can fold.
_DEOB_LOOSE_LEFT = frozenset(
    '( , [ = ; { } : ? == === != !== < > <= >= && || ?? return case'.split())
_DEOB_LOOSE_RIGHT = frozenset(
    ') ] , ; } : ? == === != !== < > <= >= && || ??'.split())
_DEOB_B64 = ('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/')
_DEOB_STD_B64 = ('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')


class _DeobTok:
    __slots__ = ('kind', 'text')

    def __init__(self, kind, text):
        self.kind, self.text = kind, text


def _deob_scan_template(s, i):
    """The end of the template literal opening at s[i] (nested ${…} included)."""
    n, j, depth = len(s), i + 1, 0
    while j < n:
        c = s[j]
        if c == '\\':
            j += 2
            continue
        if depth == 0 and c == '`':
            return j + 1
        if c == '$' and s[j + 1:j + 2] == '{':
            depth += 1
            j += 2
            continue
        if depth and c == '}':
            depth -= 1
        j += 1
    return n


def _deob_scan_regex(s, i):
    """The end of the regex literal opening at s[i], or None if it isn't one."""
    n, j, in_class = len(s), i + 1, False
    while j < n:
        c = s[j]
        if c == '\n':
            return None
        if c == '\\':
            j += 2
            continue
        if c == '[':
            in_class = True
        elif c == ']':
            in_class = False
        elif c == '/' and not in_class:
            j += 1
            while j < n and (s[j].isalnum() or s[j] in '_$'):
                j += 1
            return j
        j += 1
    return None


def _deob_tokenize(src):
    """Tokens covering all of `src`; any stray character is a one-char punct, so
    this never fails and joining the tokens gives `src` back."""
    toks, i, n, prev = [], 0, len(src), None
    while i < n:
        c = src[i]
        if c == '`':
            j = _deob_scan_template(src, i)
            tok = _DeobTok('tmpl', src[i:j])
        elif c == '/' and src[i + 1:i + 2] not in ('/', '*') and (
                prev is None or (prev.kind == 'punct'
                                 and prev.text not in _DEOB_VALUE_END)
                or (prev.kind == 'id' and prev.text in _DEOB_KEYWORDS)):
            j = _deob_scan_regex(src, i)
            tok = (_DeobTok('regex', src[i:j]) if j else _DeobTok('punct', '/'))
            j = j or i + 1
        else:
            m = _DEOB_TOKEN.match(src, i)
            j = m.end()
            tok = _DeobTok(m.lastgroup, m.group())
        toks.append(tok)
        if tok.kind not in ('ws', 'comment'):
            prev = tok
        i = j
    return toks


_DEOB_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', 'v': '\v',
                 '0': '\0'}
_DEOB_ESC_RX = re.compile(
    r'\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\}|(\r\n|.))', re.S)


def _deob_unquote_js(literal):
    """The value of a JS string literal (quotes included in `literal`)."""
    def one(m):
        h = m.group(1) or m.group(2) or m.group(3)
        if h:
            cp = int(h, 16)
            return chr(cp) if cp <= 0x10ffff else ''
        e = m.group(4)
        if e in ('\n', '\r\n', '\r', '\u2028', '\u2029'):
            return ''
        return _DEOB_ESCAPES.get(e, e)
    val = _DEOB_ESC_RX.sub(one, literal[1:-1])
    try:          # a \uD83D\uDE00 pair is one character
        return val.encode('utf-16', 'surrogatepass').decode('utf-16')
    except UnicodeError:
        dbg_warn('utf-16 surrogate rejoin failed; using raw literal', cat='deobf')
        return val


def _deob_quote_js(value, q="'"):
    """`value` as a readable JS string literal: only what must stay escaped is."""
    out = []
    for ch in value:
        cp = ord(ch)
        if ch == '\\' or ch == q:
            out.append('\\' + ch)
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        elif cp < 0x20 or 0x7f <= cp < 0xa0:
            out.append('\\x%02x' % cp)
        elif cp in (0x2028, 0x2029) or 0xd800 <= cp < 0xe000:
            out.append('\\u%04x' % cp)
        else:
            out.append(ch)
    # A literal </script> would end an inline script block when read back as HTML.
    return q + re.sub(r'</(script)', r'<\\/\1', ''.join(out), flags=re.I) + q


def _deob_num_value(text):
    """The int value of a number literal, or None (floats, BigInt, legacy octal)."""
    t = text.replace('_', '')
    try:
        if t[:2].lower() in ('0x', '0b', '0o'):
            return int(t, 0)
        if t.isdigit() and (t == '0' or t[0] != '0'):
            return int(t)
    except ValueError:
        pass
    return None


class _DeobUnresolved(Exception):
    """A value depends on something only known by running the code."""


class _DeobCode:
    """One script's tokens, with bracket pairs and in-place edits. Significant
    tokens (not whitespace / comments) are addressed by position `p`. Edits only
    blank or retext tokens, so positions stay valid until sync()."""

    def __init__(self, src):
        self.toks = _deob_tokenize(src)
        self._index()

    def _index(self):
        self.sig = [t for t in self.toks if t.kind not in ('ws', 'comment')]
        self.pair = {}
        stack = []
        for p, t in enumerate(self.sig):
            if t.kind != 'punct':
                continue
            if t.text in ('(', '[', '{'):
                stack.append(p)
            elif t.text in (')', ']', '}') and stack:
                o = stack.pop()
                self.pair[o], self.pair[p] = p, o

    def text(self):
        return ''.join(t.text for t in self.toks)

    def sync(self):
        """Re-tokenize after edits."""
        self.toks = _deob_tokenize(self.text())
        self._index()

    def t(self, p):
        return self.sig[p].text if 0 <= p < len(self.sig) else None

    def kind(self, p):
        return self.sig[p].kind if 0 <= p < len(self.sig) else None

    def is_p(self, p, text):
        return self.kind(p) == 'punct' and self.t(p) == text

    def is_id(self, p, text=None):
        return self.kind(p) == 'id' and (text is None or self.t(p) == text)

    def replace_many(self, edits):
        """Apply [(a, b, text), …] (non-overlapping) in one linear pass."""
        if not edits:
            return
        idx = {id(t): i for i, t in enumerate(self.toks)}
        for a, b, text in edits:
            first = self.sig[a]
            for i in range(idx[id(first)], idx[id(self.sig[b])] + 1):
                self.toks[i].text = ''
            first.text = text

    def args(self, open_p):
        """[(a, b), …] of the top-level arguments in the parens opening at open_p."""
        close = self.pair.get(open_p)
        if close is None:
            return None
        out, start, p = [], open_p + 1, open_p + 1
        while p < close:
            if p in self.pair and self.pair[p] > p:
                p = self.pair[p] + 1
                continue
            if self.is_p(p, ','):
                out.append((start, p - 1))
                start = p + 1
            p += 1
        if start < close:
            out.append((start, close - 1))
        return out


# ── constant arithmetic (decoder indexes, checksum expressions) ─────────────
class _DeobEval:
    """Evaluates + - * / % ( ) over literals, plus parseInt(<decoder call>) through
    `call(p_name, p_open)`, and names bound in `env` (a wrapper's parameters).
    Anything else raises _DeobUnresolved."""

    def __init__(self, code, a, b, call=None, env=None):
        self.c, self.p, self.end, self.call, self.env = code, a, b, call, env or {}

    def run(self):
        v = self.expr()
        if self.p <= self.end:
            raise _DeobUnresolved()
        return v

    def _peek(self):
        return self.c.t(self.p) if self.p <= self.end else None

    def expr(self):
        v = self.term()
        while self._peek() in ('+', '-') and self.c.kind(self.p) == 'punct':
            op = self.c.t(self.p)
            self.p += 1
            r = self.term()
            v = v + r if op == '+' else v - r
        return v

    def term(self):
        v = self.unary()
        while self._peek() in ('*', '/', '%') and self.c.kind(self.p) == 'punct':
            op = self.c.t(self.p)
            self.p += 1
            r = self.unary()
            if op == '*':
                v = v * r
            elif r == 0:
                v = float('nan')
            elif op == '/':
                v = v / r
            else:
                v = math.fmod(v, r)
        return v

    def unary(self):
        tok = self._peek()
        if tok in ('-', '+') and self.c.kind(self.p) == 'punct':
            self.p += 1
            v = self.unary()
            return -v if tok == '-' else v
        return self.primary()

    def primary(self):
        c, p = self.c, self.p
        if p > self.end:
            raise _DeobUnresolved()
        kind, tok = c.kind(p), c.t(p)
        if kind == 'num':
            v = _deob_num_value(tok)
            if v is None:
                try:
                    v = float(tok.replace('_', ''))
                except ValueError:
                    raise _DeobUnresolved()
            self.p += 1
            return v
        if kind == 'str':
            v = _deob_parse_index(_deob_unquote_js(tok))
            if v is None:
                raise _DeobUnresolved()
            self.p += 1
            return v
        if tok == '(' and kind == 'punct':
            close = c.pair.get(p)
            if close is None or close > self.end:
                raise _DeobUnresolved()
            v = _DeobEval(c, p + 1, close - 1, self.call, self.env).run()
            self.p = close + 1
            return v
        if kind == 'id' and tok in self.env:
            v = self.env[tok]
            if isinstance(v, str):
                v = _deob_parse_index(v)
            if v is None:
                raise _DeobUnresolved()
            self.p += 1
            return v
        if tok == 'parseInt' and c.is_p(p + 1, '(') and self.call:
            close = c.pair.get(p + 1)
            args = c.args(p + 1)
            if close is None or close > self.end or not args:
                raise _DeobUnresolved()
            a, b = args[0]
            if not (c.kind(a) == 'id' and c.is_p(a + 1, '(')
                    and c.pair.get(a + 1) == b):
                raise _DeobUnresolved()
            self.p = close + 1
            return _deob_parse_int(self.call(a, a + 1))
        raise _DeobUnresolved()


def _deob_parse_index(s):
    """A decoder's string index ('0x1f', '12') as a number, or None."""
    try:
        return int(s.strip(), 0)
    except ValueError:
        return None


def _deob_parse_int(s):
    """JS parseInt(s) with no radix."""
    m = re.match(r'\s*([+-]?)(0[xX][0-9a-fA-F]+|\d+)', s)
    if not m:
        return float('nan')
    v = int(m.group(2), 0) if m.group(2)[:2].lower() == '0x' else int(m.group(2))
    return float(-v if m.group(1) == '-' else v)


# ── string-array decoding ───────────────────────────────────────────────────
def _deob_b64(s):
    """Decode obfuscator.io's base64 (lowercase-first alphabet) to text."""
    table = str.maketrans(_DEOB_B64, _DEOB_STD_B64)
    clean = s.translate(table).rstrip('=')
    clean = re.sub(r'[^A-Za-z0-9+/]', '', clean)
    clean = clean[:len(clean) - (1 if len(clean) % 4 == 1 else 0)]
    raw = base64.b64decode(clean + '=' * (-len(clean) % 4))
    return raw.decode('utf-8', 'replace')


def _deob_rc4(s, key):
    """obfuscator.io's RC4: base64 text, then RC4 over its characters."""
    data = _deob_b64(s)
    state, j = list(range(256)), 0
    for i in range(256):
        j = (j + state[i] + ord(key[i % len(key)])) % 256
        state[i], state[j] = state[j], state[i]
    i = j = 0
    out = []
    for ch in data:
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        out.append(chr(ord(ch) ^ state[(state[i] + state[j]) % 256]))
    return ''.join(out)


class _DeobStringArrays:
    """Finds string arrays, their rotators and decoders across all the script
    blocks, inlines every decoder call, then removes that machinery once nothing
    refers to it. One run is one round of the pipeline."""

    def __init__(self, blocks):
        self.blocks = blocks
        self.arrays = {}      # name -> {'values', 'block', 'range'}
        self.decoders = {}    # name -> {'array', 'offset', 'mode', 'block', 'range'}
        self.aliases = {}     # alias -> decoder / wrapper / alias
        self.wrappers = {}    # name -> {'block', 'params', 'target', 'open', 'range'}
        self.rotators = []    # {'block', 'range'}
        self.notes = []

    def run(self):
        dbg('string-array pass: start', cat='deobf', blocks=len(self.blocks))
        for b in self.blocks:
            self._find_arrays(b)
        if not self.arrays:
            dbg('string-array pass: no string arrays found', cat='deobf')
            return 0
        for b in self.blocks:
            self._find_decoders(b)
        if not self.decoders:
            dbg_warn('string-array pass: arrays found but no decoders', cat='deobf',
                     arrays=len(self.arrays))
            return 0
        self._link_indirections()
        for b in self.blocks:
            self._rotate(b)
        done, left = 0, 0
        for b in self.blocks:
            d, l = self._inline(b)
            done += d
            left += l
        for b in self.blocks:
            b.sync()
        if done:
            self.notes.insert(0, 'Decoded %d string%s from %d string array%s'
                              % (done, '' if done == 1 else 's', len(self.arrays),
                                 '' if len(self.arrays) == 1 else 's'))
        if left:
            self.notes.append('%d decoder call%s could not be resolved statically'
                              % (left, '' if left == 1 else 's'))
        elif done:
            self._remove_machinery()
        dbg_ok('string-array pass: done', cat='deobf', arrays=len(self.arrays),
               decoders=len(self.decoders), decoded=done, unresolved=left)
        return done

    # A plain `NAME = ['a', 'b']`, or a function that returns one and replaces
    # itself: function NAME(){var x=['a'];NAME=function(){return x;};return NAME();}
    def _find_arrays(self, c):
        for p in range(len(c.sig)):
            if c.is_id(p) and c.is_p(p + 1, '=') and c.is_p(p + 2, '[') \
                    and c.t(p - 1) in ('var', 'let', 'const'):
                vals = self._strings_in(c, p + 2)
                if vals is None:
                    continue
                end = c.pair[p + 2]
                rng = ((p - 1, end + 1) if c.is_p(end + 1, ';') else None)
                self.arrays[c.t(p)] = {'values': vals, 'block': c, 'range': rng,
                                       'rotated': 0}
            elif c.is_id(p, 'function') and c.is_id(p + 1) and c.is_p(p + 2, '(') \
                    and c.is_p(p + 3, ')') and c.is_p(p + 4, '{') \
                    and c.t(p + 5) in ('var', 'let', 'const') and c.is_id(p + 6) \
                    and c.is_p(p + 7, '=') and c.is_p(p + 8, '['):
                vals = self._strings_in(c, p + 8)
                if vals is None:
                    continue
                self.arrays[c.t(p + 1)] = {'values': vals, 'block': c, 'rotated': 0,
                                           'range': (p, c.pair[p + 4])}

    @staticmethod
    def _strings_in(c, open_p):
        close = c.pair.get(open_p)
        if close is None or close == open_p + 1:
            return None
        vals = []
        for p in range(open_p + 1, close):
            if (p - open_p) % 2:
                if c.kind(p) != 'str':
                    return None
                vals.append(_deob_unquote_js(c.t(p)))
            elif not c.is_p(p, ','):
                return None
        return vals

    def _find_decoders(self, c):
        for p in range(len(c.sig)):
            name, params_open, stmt = None, None, None
            if c.is_id(p, 'function') and c.is_id(p + 1) and c.is_p(p + 2, '('):
                name, params_open, stmt = c.t(p + 1), p + 2, p
            elif c.is_id(p, 'function') and c.is_p(p + 1, '(') and c.is_p(p - 1, '=') \
                    and c.is_id(p - 2) and c.t(p - 3) in ('var', 'let', 'const'):
                name, params_open, stmt = c.t(p - 2), p + 1, p - 3
            if name is None or name in self.arrays:
                continue
            close = c.pair.get(params_open)
            if close is None or not c.is_p(close + 1, '{'):
                continue
            body_open, body_close = close + 1, c.pair.get(close + 1)
            if body_close is None:
                continue
            spec = self._decoder_spec(c, name, params_open, close, body_open, body_close)
            if not spec:
                continue
            end = body_close
            if stmt != p and c.is_p(end + 1, ';'):
                end += 1
            spec.update(block=c, range=(stmt, end) if stmt == p or end != body_close
                        else None)
            self.decoders[name] = spec

    def _decoder_spec(self, c, name, params_open, params_close, a, b):
        arr = next((c.t(p) for p in range(a, b + 1)
                    if c.kind(p) == 'id' and c.t(p) in self.arrays), None)
        if arr is None:
            return None
        body = ' '.join(c.t(p) for p in range(a, b + 1))
        if _DEOB_B64[:26] in body or 'atob' in body:
            # Only RC4 XORs; its 256 may be hidden in a number expression.
            mode = 'rc4' if re.search(r'\^|\b(0x100|256)\b', body) else 'base64'
        elif self._plain_decoder_shape(c, name, arr, params_open, params_close, a, b):
            mode = 'plain'
        else:
            return None
        offset = 0
        for p in range(a, b):
            if not c.is_id(p):
                continue
            if c.is_p(p + 1, '=') and c.t(p + 2) == c.t(p) and c.is_p(p + 3, '-'):
                start = p + 4
            elif c.is_p(p + 1, '-='):
                start = p + 2
            else:
                continue
            stop = start
            while stop < b and not c.is_p(stop, ';') and not c.is_p(stop, ','):
                stop += 1
            try:
                offset = _DeobEval(c, start, stop - 1).run()
            except _DeobUnresolved:
                return None
            break
        return {'array': arr, 'offset': int(offset), 'mode': mode}

    @staticmethod
    def _plain_decoder_shape(c, name, arr, params_open, params_close, a, b):
        """A plain decoder only indexes the array: no property access, no strings
        and no outside names, so a real function that happens to read an ordinary
        array (console.log(names[i])) is never mistaken for one."""
        known = {name, arr} | _DEOB_KEYWORDS
        for p in range(params_open + 1, params_close):
            if c.kind(p) == 'id':
                known.add(c.t(p))
        for p in range(a, b + 1):
            if c.kind(p) == 'id' and (c.t(p - 1) in ('var', 'let', 'const', ',', '(')):
                known.add(c.t(p))
        saw_return = False
        for p in range(a, b + 1):
            k, tok = c.kind(p), c.t(p)
            if k == 'str' or tok == '.':
                return False
            if k == 'id':
                if tok not in known:
                    return False
                saw_return = saw_return or tok == 'return'
        return saw_return

    def _link_indirections(self):
        """Aliases (`var a = decoder`) and wrappers (`function w(x, y) { return
        decoder(y - 5, x); }`), which may point at each other, to a fixed point."""
        decls = {}
        for c in self.blocks:
            for p in range(len(c.sig)):
                if c.is_id(p) and (
                        (c.is_p(p + 1, '=') and c.t(p - 1) in ('var', 'let', 'const', ','))
                        or c.is_id(p - 1, 'function')):
                    decls[c.t(p)] = decls.get(c.t(p), 0) + 1
                elif c.is_id(p, 'function'):
                    o = p + 1 if c.is_p(p + 1, '(') else p + 2
                    for q in range(o + 1, c.pair.get(o, o)):
                        if c.kind(q) == 'id':
                            decls[c.t(q)] = decls.get(c.t(q), 0) + 1
        # A reused short name could be another variable in another scope, so only
        # unique names and generated (_0x…) ones count.
        unique = lambda n: decls.get(n, 0) == 1 or n.startswith('_0x')
        changed = True
        while changed:
            changed = False
            for c in self.blocks:
                changed = self._find_aliases(c, unique) or changed
                changed = self._find_wrappers(c, unique) or changed

    def _known(self, name):
        return name in self.decoders or name in self.aliases or name in self.wrappers

    def _find_aliases(self, c, unique):
        changed = False
        for p in range(len(c.sig)):
            if not (c.is_id(p) and c.is_p(p + 1, '=') and c.is_id(p + 2)
                    and c.t(p - 1) in ('var', 'let', 'const', ',')
                    and c.t(p + 3) in (';', ',')):
                continue
            if self._known(c.t(p + 2)) and not self._known(c.t(p)) and unique(c.t(p)):
                self.aliases[c.t(p)] = c.t(p + 2)
                changed = True
        return changed

    def _find_wrappers(self, c, unique):
        changed = False
        for p in range(len(c.sig)):
            if not c.is_id(p, 'function'):
                continue
            if c.is_id(p + 1) and c.is_p(p + 2, '('):
                name, po, stmt = c.t(p + 1), p + 2, p
            elif c.is_p(p + 1, '(') and c.is_p(p - 1, '=') and c.is_id(p - 2) \
                    and c.t(p - 3) in ('var', 'let', 'const'):
                name, po, stmt = c.t(p - 2), p + 1, p - 3
            else:
                continue
            pc = c.pair.get(po)
            if pc is None or not c.is_p(pc + 1, '{') or self._known(name) \
                    or not unique(name):
                continue
            a, b = pc + 1, c.pair.get(pc + 1)
            if b is None or not c.is_id(a + 1, 'return') or not c.is_id(a + 2) \
                    or not c.is_p(a + 3, '(') or not self._known(c.t(a + 2)):
                continue
            close = c.pair.get(a + 3)
            if close is None or close + (2 if c.is_p(close + 1, ';') else 1) != b:
                continue
            params = [c.t(q) for q in range(po + 1, pc) if c.kind(q) == 'id']
            if c.t(a + 2) in params:        # the parameter, not the outer decoder
                continue
            end = b + 1 if stmt != p and c.is_p(b + 1, ';') else b
            self.wrappers[name] = {'block': c, 'target': a + 2, 'open': a + 3,
                                   'range': (stmt, end), 'params': params}
            changed = True
        return changed

    def _resolve(self, name):
        """Follow aliases: the decoder or wrapper a name ends at, as (kind, spec)."""
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        if name in self.decoders:
            return 'decoder', self.decoders[name]
        if name in self.wrappers:
            return 'wrapper', self.wrappers[name]
        return None, None

    def _decode(self, spec, index, key):
        vals = self.arrays[spec['array']]['values']
        i = int(index) - spec['offset']
        if not 0 <= i < len(vals):
            raise _DeobUnresolved()
        val = vals[i]
        try:
            if spec['mode'] == 'base64':
                return _deob_b64(val)
            if spec['mode'] == 'rc4':
                if not key:
                    raise _DeobUnresolved()
                return _deob_rc4(val, key)
        except (ValueError, UnicodeError):
            raise _DeobUnresolved()
        return val

    @staticmethod
    def _arg_value(c, a, b, env):
        """A call argument: a string as a string, anything else as a number."""
        if a == b and c.kind(a) == 'str':
            return _deob_unquote_js(c.t(a))
        if a == b and c.kind(a) == 'id' and c.t(a) in env:
            return env[c.t(a)]
        return _DeobEval(c, a, b, env=env).run()

    def _eval_call(self, c, name_p, open_p, env=None, depth=0):
        """The string returned by the decoder or wrapper call at name_p, or raises."""
        kind, spec = self._resolve(c.t(name_p))
        args = c.args(open_p)
        if spec is None or args is None or depth > 16:
            raise _DeobUnresolved()
        env = env or {}
        values = []
        for a, b in args:
            try:
                values.append(self._arg_value(c, a, b, env))
            except _DeobUnresolved:
                values.append(None)        # may be a parameter nothing reads
        if kind == 'wrapper':
            bound = {n: v for n, v in zip(spec['params'], values) if v is not None}
            return self._eval_call(spec['block'], spec['target'], spec['open'],
                                   bound, depth + 1)
        if not values or values[0] is None:
            raise _DeobUnresolved()
        index = values[0]
        if isinstance(index, str):
            index = _deob_parse_index(index)
        if index is None or index != int(index):
            raise _DeobUnresolved()
        key = values[1] if len(values) > 1 and isinstance(values[1], str) else ''
        return self._decode(spec, index, key)

    def _rotate(self, c):
        """Apply each `(function(arr, n){…push(…shift())…}(NAME, N))`."""
        for p in range(len(c.sig)):
            if not (c.is_id(p) and c.t(p) in self.arrays and c.is_p(p + 1, ',')
                    and c.is_p(p - 1, '(')):
                continue
            head = p - 1
            brace_end = head - 1
            wrapped = c.is_p(brace_end, ')')   # (function(){…})(NAME, N)
            if wrapped:
                brace_end -= 1
            if not c.is_p(brace_end, '}'):
                continue
            brace = c.pair.get(brace_end)
            if brace is None or not c.is_p(brace - 1, ')'):
                continue
            params = c.pair.get(brace - 1)
            if params is None or not c.is_id(params - 1, 'function'):
                continue
            body = [c.t(q) for q in range(brace, brace_end + 1)]
            if 'push' not in ' '.join(body) or 'shift' not in ' '.join(body):
                continue
            close = c.pair.get(head)
            args = c.args(head)
            if close is None or not args or len(args) < 2:
                continue
            start = params - 2                 # the ( or ! before `function`
            end = close + 1 if not wrapped and c.is_p(close + 1, ')') else close
            if c.is_p(end + 1, ';'):
                end += 1
            info = self.arrays[c.t(p)]
            try:
                n = _DeobEval(c, *args[1]).run()
                count = self._rotation_count(c, p, brace, brace_end, n)
            except _DeobUnresolved:
                dbg_warn('string-array rotation unresolved; left encoded',
                         cat='deobf', array=c.t(p))
                self.decoders = {k: v for k, v in self.decoders.items()
                                 if v['array'] != c.t(p)}
                self.notes.append('The rotation of string array %s could not be '
                                  'worked out, so it was left encoded' % c.t(p))
                continue
            vals = info['values']
            if vals:
                count %= len(vals)
                info['values'] = vals[count:] + vals[:count]
            info['rotated'] = count
            self.rotators.append({'block': c, 'range': (start, end)})
            self.notes.append('Rotated string array by %d' % count)

    def _rotation_count(self, c, array_p, a, b, n):
        for p in range(a, b):                  # checksum style
            if c.is_id(p, 'parseInt'):
                return self._checksum_rotation(c, array_p, p, b, n)
        pre_inc = any(c.is_p(p, '(') and c.is_p(p + 1, '++') and c.is_p(p + 3, ')')
                      for p in range(a, b))
        for p in range(a, b):
            if c.is_id(p, 'while') and c.is_p(p + 1, '('):
                if c.is_p(p + 2, '--'):
                    return int(n) + (0 if pre_inc else -1)
                if c.is_p(p + 3, '--'):
                    return int(n) + (1 if pre_inc else 0)
        raise _DeobUnresolved()

    def _checksum_rotation(self, c, array_p, parse_p, b, target):
        """`while(1){try{ x = parseInt(d(1))/1+…; if(x===N)break; else rotate }…}`:
        try each rotation until the expression equals N."""
        start = parse_p
        while start > 0 and not c.is_p(start - 1, '='):
            start -= 1
        stop = parse_p
        while stop < b and not c.is_p(stop, ';'):
            stop += 1
        info = self.arrays[c.t(array_p)]
        original = info['values']
        call = lambda name_p, open_p: self._eval_call(c, name_p, open_p)
        for count in range(len(original)):
            info['values'] = original[count:] + original[:count]
            try:
                if _DeobEval(c, start, stop - 1, call).run() == target:
                    info['values'] = original
                    return count
            except _DeobUnresolved:
                pass
        info['values'] = original
        raise _DeobUnresolved()

    def _inline(self, c):
        """Replace decoder calls with their strings: (done, unresolved)."""
        edits, done, left = [], 0, 0
        skip_to = -1
        for p in range(len(c.sig)):
            if p <= skip_to or not c.is_id(p) or self._resolve(c.t(p))[0] is None \
                    or not c.is_p(p + 1, '(') or c.is_p(p - 1, '.') \
                    or c.is_id(p - 1, 'function'):
                continue
            if self._inside_machinery(c, p):
                continue
            try:
                val = self._eval_call(c, p, p + 1)
            except _DeobUnresolved:
                left += 1
                continue
            edits.append((p, c.pair[p + 1], _deob_quote_js(val)))
            skip_to = c.pair[p + 1]
            done += 1
        c.replace_many(edits)
        return done, left

    def _inside_machinery(self, c, p):
        spans = [v['range'] for v in self.decoders.values()
                 if v['block'] is c and v.get('range')]
        spans += [w['range'] for w in self.wrappers.values() if w['block'] is c]
        spans += [r['range'] for r in self.rotators if r['block'] is c]
        return any(a <= p <= b for a, b in spans)

    def _remove_machinery(self):
        """Delete arrays, rotators, decoders and aliases when nothing else uses
        them (the blocks were re-synced, so definitions are located again)."""
        names = (set(self.arrays) | set(self.decoders) | set(self.aliases)
                 | set(self.wrappers))
        fresh = _DeobStringArrays(self.blocks)
        for b in self.blocks:
            fresh._find_arrays(b)
        for b in self.blocks:
            fresh._find_decoders(b)
        fresh._link_indirections()
        spans = {id(b): [] for b in self.blocks}
        for v in (list(fresh.arrays.values()) + list(fresh.decoders.values())
                  + list(fresh.wrappers.values())):
            if v.get('range'):
                spans[id(v['block'])].append(v['range'])
        for b in self.blocks:
            spans[id(b)] += self._rotator_spans(b, fresh)
            spans[id(b)] += self._alias_spans(b)
        removable = True
        for b in self.blocks:
            covered = spans[id(b)]
            for p in range(len(b.sig)):
                if b.kind(p) == 'id' and b.t(p) in names \
                        and not any(a <= p <= e for a, e in covered):
                    removable = False
        if not removable:
            return
        for b in self.blocks:
            b.replace_many([(a, e, '') for a, e in self._outermost(spans[id(b)])])
            b.sync()
        self.notes.append('Removed the decoder and string-array code')

    @staticmethod
    def _outermost(spans):
        out = []
        for a, e in sorted(set(spans)):
            if out and a <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((a, e))
        return out

    def _rotator_spans(self, c, fresh):
        spans = []
        for p in range(len(c.sig)):
            if not (c.is_id(p) and c.t(p) in fresh.arrays and c.is_p(p + 1, ',')
                    and c.is_p(p - 1, '(')):
                continue
            brace_end = p - 2
            wrapped = c.is_p(brace_end, ')')
            if wrapped:
                brace_end -= 1
            brace = c.pair.get(brace_end) if c.is_p(brace_end, '}') else None
            if brace is None or not c.is_p(brace - 1, ')'):
                continue
            params = c.pair.get(brace - 1)
            if params is None or not c.is_id(params - 1, 'function'):
                continue
            close = c.pair.get(p - 1)
            if close is None:
                continue
            end = close + 1 if not wrapped and c.is_p(close + 1, ')') else close
            if c.is_p(end + 1, ';'):
                end += 1
            spans.append((params - 2, end))
        return spans

    def _alias_spans(self, c):
        spans = []
        for p in range(len(c.sig)):
            if not (c.is_id(p) and c.t(p) in self.aliases and c.is_p(p + 1, '=')
                    and c.t(p + 2) in (self.aliases[c.t(p)],)):
                continue
            decl = c.t(p - 1) in ('var', 'let', 'const')
            if decl and c.is_p(p + 3, ';'):      # var a=d;
                spans.append((p - 1, p + 3))
            elif decl and c.is_p(p + 3, ','):    # var a=d, b=1;
                spans.append((p, p + 3))
            elif c.is_p(p - 1, ','):             # var b=1, a=d;
                spans.append((p - 1, p + 2))
        return spans


# ── Dean Edwards' packer: eval(function(p,a,c,k,e,d){…}('payload',a,c,'k|e|y'.split('|'),…))
def _deob_packer_word(n, base):
    digits = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    out = ''
    while True:
        out = digits[n % base] + out
        n //= base
        if not n:
            return out


def _deob_unpack(c):
    """Expand packer-wrapped code in place: the number of expansions."""
    edits = []
    for p in range(len(c.sig)):
        if not (c.is_id(p, 'eval') and c.is_p(p + 1, '(') and c.is_id(p + 2, 'function')
                and c.is_p(p + 3, '(')):
            continue
        params = c.pair.get(p + 3)
        brace = params + 1 if params else None
        end_brace = c.pair.get(brace) if brace and c.is_p(brace, '{') else None
        if end_brace is None or not c.is_p(end_brace + 1, '('):
            continue
        q = end_brace + 2
        if not (c.kind(q) == 'str' and c.is_p(q + 1, ',') and c.kind(q + 2) == 'num'
                and c.is_p(q + 3, ',') and c.kind(q + 4) == 'num'
                and c.is_p(q + 5, ',') and c.kind(q + 6) == 'str'
                and c.is_p(q + 7, '.') and c.is_id(q + 8, 'split')):
            continue
        base = _deob_num_value(c.t(q + 2))
        count = _deob_num_value(c.t(q + 4))
        if not base or not 2 <= base <= 62 or count is None:
            continue
        words = _deob_unquote_js(c.t(q + 6)).split('|')
        table = {}
        for i in range(min(count, len(words))):
            table[_deob_packer_word(i, base)] = words[i]
        payload = _deob_unquote_js(c.t(q))
        out = re.sub(r'\b\w+\b', lambda m: table.get(m.group()) or m.group(), payload)
        close = c.pair.get(p + 1)
        if close is not None:
            edits.append((p, close, out))
    c.replace_many(edits)
    return len(edits)


# ── literal and expression clean-up ─────────────────────────────────────────
def _deob_fold_calls(c):
    """Inline calls on constants: String.fromCharCode(…), atob, unescape,
    decodeURIComponent, ['a','b'].join(''). The number of folds."""
    edits, done_to = [], -1
    for p in range(len(c.sig)):
        if p <= done_to:
            continue
        val, end = None, None
        if c.is_id(p, 'String') and c.is_p(p + 1, '.') and c.is_id(p + 2, 'fromCharCode') \
                and c.is_p(p + 3, '('):
            args = c.args(p + 3)
            if args and all(a == b and _deob_num_value(c.t(a) or '') is not None
                            for a, b in args):
                try:
                    val = ''.join(chr(_deob_num_value(c.t(a))) for a, _b in args)
                    end = c.pair[p + 3]
                except (ValueError, OverflowError):
                    val = None
        elif c.t(p) in ('atob', 'unescape', 'decodeURIComponent', 'decodeURI') \
                and c.kind(p) == 'id' and c.is_p(p + 1, '(') and not c.is_p(p - 1, '.') \
                and c.kind(p + 2) == 'str' and c.is_p(p + 3, ')'):
            raw = _deob_unquote_js(c.t(p + 2))
            try:
                if c.t(p) == 'atob':
                    val = base64.b64decode(raw, validate=True).decode('latin-1')
                else:
                    val = _deob_unquote(raw)
                end = p + 3
            except ValueError:
                val = None
        elif c.is_p(p, '[') and p in c.pair and c.is_p(c.pair[p] + 1, '.') \
                and c.is_id(c.pair[p] + 2, 'join') and c.is_p(c.pair[p] + 3, '(') \
                and c.kind(c.pair[p] + 4) == 'str' and c.is_p(c.pair[p] + 5, ')') \
                and (c.kind(p - 1) == 'punct' and c.t(p - 1) not in _DEOB_VALUE_END
                     or p == 0 or c.t(p - 1) in _DEOB_KEYWORDS):
            vals = _DeobStringArrays._strings_in(c, p)
            if vals is not None:
                val = _deob_unquote_js(c.t(c.pair[p] + 4)).join(vals)
                end = c.pair[p] + 5
        if val is not None:
            edits.append((p, end, _deob_quote_js(val)))
            done_to = end
    c.replace_many(edits)
    return len(edits)


def _deob_inline_eval(c):
    """eval('code') and Function('code')() become the code itself."""
    edits = []
    for p in range(len(c.sig)):
        if c.is_id(p, 'eval') and c.is_p(p + 1, '(') and c.kind(p + 2) == 'str' \
                and c.is_p(p + 3, ')') and not c.is_p(p - 1, '.'):
            code = _deob_unquote_js(c.t(p + 2))
            # eval('x;'); would otherwise leave `x;;`
            end = p + 4 if code.rstrip().endswith(';') and c.is_p(p + 4, ';') else p + 3
            edits.append((p, end, code))
        elif c.is_id(p, 'Function') and c.is_p(p + 1, '(') and c.kind(p + 2) == 'str' \
                and c.is_p(p + 3, ')') and c.is_p(p + 4, '(') and c.is_p(p + 5, ')'):
            start = p - 1 if c.is_id(p - 1, 'new') else p
            edits.append((start, p + 5, _deob_unquote_js(c.t(p + 2))))
    c.replace_many(edits)
    return len(edits)


def _deob_dot_access(c):
    """x['prop'] becomes x.prop wherever `[` is an index, not an array."""
    edits = []
    for p in range(len(c.sig)):
        if not (c.is_p(p, '[') and c.kind(p + 1) == 'str' and c.is_p(p + 2, ']')):
            continue
        prev_kind, prev = c.kind(p - 1), c.t(p - 1)
        indexable = (prev_kind in ('str', 'tmpl', 'num') or prev in (')', ']')
                     or (prev_kind == 'id' and prev not in _DEOB_KEYWORDS)
                     or prev in ('this', 'super'))
        if not indexable or prev_kind == 'num':
            continue
        name = _deob_unquote_js(c.t(p + 1))
        if re.fullmatch(r'[A-Za-z_$][\w$]*', name):
            edits.append((p, p + 2, '.' + name))
    c.replace_many(edits)
    return len(edits)


def _deob_clean_literals(c):
    """Readable strings, decimal numbers, and !0 / !1 / void 0 by their names."""
    changed = 0
    for t in c.sig:
        if t.kind == 'str' and '\\' in t.text:
            new = _deob_quote_js(_deob_unquote_js(t.text), t.text[0])
            if new != t.text:
                t.text = new
                changed += 1
        elif t.kind == 'num' and t.text[:2].lower() == '0x' and not t.text.endswith('n'):
            v = _deob_num_value(t.text)
            if v is not None and v <= 2 ** 53:
                t.text = str(v)
                changed += 1
    edits, p = [], 0
    n = len(c.sig)
    while p < n:
        nxt = None
        if c.is_p(p, '!') and c.is_p(p + 1, '!') and c.is_p(p + 2, '[') and c.is_p(p + 3, ']') \
                and c.t(p + 4) not in ('.', '['):
            nxt = (p + 3, 'true')
        elif c.is_p(p, '!') and c.is_p(p + 1, '[') and c.is_p(p + 2, ']') \
                and c.t(p + 3) not in ('.', '['):
            nxt = (p + 2, 'false')
        elif c.is_p(p, '!') and c.kind(p + 1) == 'num' and c.t(p + 1) in ('0', '1'):
            nxt = (p + 1, 'true' if c.t(p + 1) == '0' else 'false')
        elif c.is_id(p, 'void') and c.t(p + 1) == '0':
            nxt = (p + 1, 'undefined')
        if nxt:
            edits.append((p, nxt[0], nxt[1]))
            p = nxt[0]
        p += 1
    c.replace_many(edits)
    return changed + len(edits)


def _deob_fold_constants(c):
    """Fold number arithmetic and string concatenation that precedence allows."""
    total = 0
    for _round in range(32):
        edits, p, n = [], 1, len(c.sig)
        while p < n:
            step = _deob_fold_at(c, p)
            if step:
                edits.append(step)
                p = step[1] + 2     # the next operator's left side was just used
            else:
                p += 1
        if not edits:
            break
        c.replace_many(edits)
        total += len(edits)
        c.sync()
    return total


def _deob_fold_at(c, p):
    """The fold for the operator at position p, as (a, b, text), or None."""
    if c.kind(p) != 'punct':
        return None
    op, left, right = c.t(p), c.kind(p - 1), c.kind(p + 1)
    before, after = c.t(p - 2), c.t(p + 2)
    if op == '+' and left == 'str' and right == 'str':
        safe = (before is None or before in _DEOB_LOOSE_LEFT or before == '+')
        if safe and after not in ('.', '[', '(', '*', '/', '%', '**'):
            return (p - 1, p + 1, _deob_quote_js(
                _deob_unquote_js(c.t(p - 1)) + _deob_unquote_js(c.t(p + 1))))
        return None
    if left != 'num' or right != 'num' or op not in ('+', '-', '*', '/', '%'):
        return None
    a, b = _deob_num_value(c.t(p - 1)), _deob_num_value(c.t(p + 1))
    if a is None or b is None:
        return None
    start = p - 1
    signed = before == '-' and (c.t(p - 3) is None or c.t(p - 3) in _DEOB_LOOSE_LEFT)
    if op in ('+', '-'):
        if signed:
            a, start = -a, p - 2
        elif not (before is None or before in _DEOB_LOOSE_LEFT):
            return None
        if not (after is None or after in _DEOB_LOOSE_RIGHT):
            return None
        val = a + b if op == '+' else a - b
    else:
        if before in ('*', '/', '%', '**', '.', '!', '~', '++', '--', 'typeof', 'void'):
            return None
        if after in ('**', '.', '[', '('):
            return None
        if op == '*':
            val = a * b
        elif b == 0 or a % b:       # only exact results; JS division is a float
            return None
        else:
            val = a // b if op == '/' else a % b
    if abs(val) > 2 ** 53:
        return None
    return (start, p + 1, str(val))


def _deob_propagate_numbers(c):
    """Replace reads of a variable assigned a number exactly once (`split=4;` then
    `split*2`). Skipped when anything makes that uncertain: another write, a use
    before the assignment, or the name appearing as a parameter."""
    params = set()
    for p in range(len(c.sig)):
        if c.is_id(p, 'function'):
            o = p + 1 if c.is_p(p + 1, '(') else p + 2
            if c.is_p(o, '(') and o in c.pair:
                params.update(c.t(q) for q in range(o, c.pair[o]) if c.kind(q) == 'id')
        elif c.is_p(p, '=>') and c.is_p(p - 1, ')') and p - 1 in c.pair:
            params.update(c.t(q) for q in range(c.pair[p - 1], p) if c.kind(q) == 'id')
        elif c.is_p(p, '=>') and c.kind(p - 1) == 'id':
            params.add(c.t(p - 1))
        elif c.is_id(p, 'catch') and c.is_p(p + 1, '(') and p + 1 in c.pair:
            params.update(c.t(q) for q in range(p + 1, c.pair[p + 1]) if c.kind(q) == 'id')
    writes, reads = {}, {}
    enclosing, stack = {}, []
    for p in range(len(c.sig)):
        if c.kind(p) == 'punct' and p in c.pair:
            if c.pair[p] > p:
                stack.append(c.t(p))
            elif stack:
                stack.pop()
        enclosing[p] = stack[-1] if stack else None
    assign_ops = {'=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=',
                  '**=', '&&=', '||=', '??=', '++', '--'}
    for p in range(len(c.sig)):
        if c.kind(p) != 'id' or c.t(p) in _DEOB_KEYWORDS or c.is_p(p - 1, '.') \
                or c.is_p(p - 1, '?.'):
            continue
        name = c.t(p)
        if c.t(p + 1) in assign_ops or c.t(p - 1) in ('++', '--', 'var', 'let', 'const',
                                                      'function', 'class', 'in', 'of'):
            writes.setdefault(name, []).append(p)
        elif c.t(p + 1) in ('in', 'of'):
            writes.setdefault(name, []).append(p)
        else:
            reads.setdefault(name, []).append(p)
    edits = []
    for name, ps in writes.items():
        if len(ps) != 1 or name in params or name not in reads:
            continue
        w = ps[0]
        if not (c.is_p(w + 1, '=') and _deob_num_value(c.t(w + 2) or '') is not None
                and c.kind(w + 2) == 'num' and c.t(w + 3) in (';', None)
                and (c.t(w - 1) in (None, ';', '{', '}', 'var', 'let', 'const'))):
            continue
        if any(r < w for r in reads[name]):
            continue
        value = c.t(w + 2)
        for r in reads[name]:
            if c.t(r + 1) == ':' or (enclosing[r] == '{' and c.t(r - 1) in ('{', ',')
                                     and c.t(r + 1) in ('}', ',')):
                continue
            edits.append((r, r, value))
    c.replace_many(edits)
    return len(edits)


def _deob_rename(c):
    """`_0x4bd822` names become v1, v2, … (consistently, and never a name in use)."""
    used = {t.text for t in c.sig if t.kind == 'id'}
    table, n = {}, 0
    for t in c.sig:
        if t.kind == 'id' and re.fullmatch(r'_0x[0-9a-fA-F]+', t.text):
            if t.text not in table:
                n += 1
                while 'v%d' % n in used:
                    n += 1
                table[t.text] = 'v%d' % n
            t.text = table[t.text]
    return len(table)


_DEOB_SCRIPT = re.compile(r'(<script\b[^>]*>)(.*?)(</script\s*>)', re.I | re.S)


def _deob_is_html(text):
    head = text.lstrip()[:2000].lower()
    return head.startswith(('<!doctype', '<html', '<head', '<body', '<!--', '<script',
                            '<div', '<?xml')) or bool(_DEOB_SCRIPT.search(text[:200000]))


def _deob_is_js_tag(tag):
    m = re.search(r'\btype\s*=\s*["\']?([^"\'\s>]+)', tag, re.I)
    if not m:
        return True
    return m.group(1).lower() in ('text/javascript', 'application/javascript', 'module',
                                  'application/x-javascript', 'text/ecmascript')


# ── encodings that replace the whole script ─────────────────────────────────
class _DeobCantDecode(Exception):
    """The encoded script uses something these decoders don't model."""


class _JsUndefined:
    def __repr__(self):
        return 'undefined'


_JS_UNDEF = _JsUndefined()
_JS_DATE = 'Thu Jan 01 1970 00:00:00 GMT+0000 (Coordinated Universal Time)'
_JS_ARRAY_METHODS = frozenset(
    'at concat copyWithin entries every fill filter find findIndex flat flatMap forEach '
    'includes indexOf join keys lastIndexOf map pop push reduce reverse shift slice some '
    'sort splice toString unshift values'.split())
_JS_STRING_METHODS = frozenset(
    'anchor at big bold charAt charCodeAt concat endsWith fixed fontcolor fontsize '
    'includes indexOf italics link match padEnd padStart repeat replace search slice '
    'small split startsWith strike sub substr substring sup toLowerCase toString '
    'toUpperCase trim'.split())


class _JsFn:
    """A built-in function value: enough to be called or turned into a string."""
    def __init__(self, name, this=None, body=None):
        self.name, self.this, self.body = name, this, body


class _JsOpaque:
    """An object known only by its string form (a regex, an iterator)."""
    def __init__(self, text):
        self.text = text


class _JsFuckEval:
    """Models the JavaScript semantics JSFuck relies on (coercions, built-in method
    names, Function bodies) over the six characters []()!+. Nothing is executed:
    the Function body or eval string that the real script would run is captured."""

    def __init__(self, src):
        self.s, self.i = src, 0
        self.captured = []

    def run(self):
        v = self.additive()
        if self.i != len(self.s):
            raise _DeobCantDecode()
        return v

    def additive(self):
        v = self.unary()
        while self.s[self.i:self.i + 1] == '+':
            self.i += 1
            v = self.add(v, self.unary())
        return v

    def unary(self):
        ops = 0
        start = self.i
        while self.s[self.i:self.i + 1] in ('!', '+'):
            self.i += 1
            ops += 1
        v = self.postfix()
        for k in range(start + ops - 1, start - 1, -1):
            v = (not self.truthy(v)) if self.s[k] == '!' else self.num(v)
        return v

    def postfix(self):
        v = self.primary()
        while True:
            c = self.s[self.i:self.i + 1]
            if c == '[':
                self.i += 1
                key = self.additive()
                self.expect(']')
                v = self.get(v, key)
            elif c == '(':
                self.i += 1
                args = []
                if self.s[self.i:self.i + 1] != ')':
                    args.append(self.additive())
                self.expect(')')
                v = self.call(v, args)
            else:
                return v

    def primary(self):
        c = self.s[self.i:self.i + 1]
        self.i += 1
        if c == '(':
            v = self.additive()
            self.expect(')')
            return v
        if c == '[':
            if self.s[self.i:self.i + 1] == ']':
                self.i += 1
                return []
            v = self.additive()
            self.expect(']')
            return [v]
        raise _DeobCantDecode()

    def expect(self, c):
        if self.s[self.i:self.i + 1] != c:
            raise _DeobCantDecode()
        self.i += 1

    # ── coercions ──
    @staticmethod
    def truthy(v):
        if isinstance(v, bool):
            return v
        if isinstance(v, float):
            return v == v and v != 0
        if isinstance(v, str):
            return bool(v)
        return v is not _JS_UNDEF

    def num(self, v):
        if isinstance(v, bool):
            return 1.0 if v else 0.0
        if isinstance(v, float):
            return v
        if v is _JS_UNDEF:
            return float('nan')
        s = self.text(v).strip()
        if not s:
            return 0.0
        if s in ('Infinity', '+Infinity'):
            return float('inf')
        if s == '-Infinity':
            return float('-inf')
        try:
            return float(s) if not s.lower().startswith(('inf', 'nan')) else float('nan')
        except ValueError:
            return float('nan')

    def text(self, v):
        if isinstance(v, str):
            return v
        if isinstance(v, bool):
            return 'true' if v else 'false'
        if v is _JS_UNDEF:
            return 'undefined'
        if isinstance(v, float):
            return self.num_text(v)
        if isinstance(v, list):
            return ','.join('' if x is _JS_UNDEF else self.text(x) for x in v)
        if isinstance(v, _JsFn):
            if v.body is not None:
                return 'function anonymous(\n) {\n%s\n}' % v.body
            return 'function %s() { [native code] }' % v.name
        if isinstance(v, _JsOpaque):
            return v.text
        raise _DeobCantDecode()

    @staticmethod
    def num_text(v):
        if v != v:
            return 'NaN'
        if v in (float('inf'), float('-inf')):
            return 'Infinity' if v > 0 else '-Infinity'
        if v == int(v) and abs(v) < 1e21:
            return str(int(v))
        r = repr(v)
        return re.sub(r'e([+-])0*(\d)', r'e\1\2', r)

    def add(self, a, b):
        if isinstance(a, (list, _JsFn, _JsOpaque)):
            a = self.text(a)
        if isinstance(b, (list, _JsFn, _JsOpaque)):
            b = self.text(b)
        if isinstance(a, str) or isinstance(b, str):
            return self.text(a) + self.text(b)
        return self.num(a) + self.num(b)

    # ── members and calls ──
    def get(self, obj, key):
        k = self.text(key)
        if obj is _JS_UNDEF:
            raise _DeobCantDecode()
        if k == 'constructor':
            if isinstance(obj, _JsOpaque):
                return _JsFn('RegExp' if obj.text.startswith('/') else 'Object')
            return _JsFn({str: 'String', list: 'Array', bool: 'Boolean', float: 'Number',
                          _JsFn: 'Function'}[type(obj)])
        if isinstance(obj, str) or isinstance(obj, list):
            if k == 'length':
                return float(len(obj))
            if k.isdigit():
                return obj[int(k)] if int(k) < len(obj) else _JS_UNDEF
            names = _JS_STRING_METHODS if isinstance(obj, str) else _JS_ARRAY_METHODS
            return _JsFn(k, obj) if k in names else _JS_UNDEF
        if k == 'fromCharCode' and isinstance(obj, _JsFn) and obj.name == 'String':
            return _JsFn('fromCharCode')
        if k in ('toString', 'toFixed', 'source', 'name'):
            if k == 'source' and isinstance(obj, _JsOpaque):
                return obj.text.strip('/')
            if k == 'name' and isinstance(obj, _JsFn):
                return obj.name
            return _JsFn(k, obj)
        return _JS_UNDEF

    def call(self, fn, args):
        if not isinstance(fn, _JsFn):
            raise _DeobCantDecode()
        a0 = args[0] if args else _JS_UNDEF
        if fn.body is not None:
            return self.call_body(fn.body)
        if fn.this is None:
            return self.call_global(fn.name, a0, args)
        return self.call_method(fn.name, fn.this, a0, args)

    def call_global(self, name, a0, args):
        if name == 'Function':
            return _JsFn('anonymous', body=self.text(a0) if args else '')
        if name == 'String':
            return self.text(a0) if args else ''
        if name == 'Array':
            return [a0] if args else []
        if name == 'Number':
            return self.num(a0) if args else 0.0
        if name == 'Boolean':
            return self.truthy(a0)
        if name == 'fromCharCode':
            return chr(int(self.num(a0)))
        if name == 'Date':
            return _JS_DATE
        if name == 'RegExp':
            return _JsOpaque('/(?:)/')
        if name == 'eval':
            self.captured.append(self.text(a0))
            return _JS_UNDEF
        if name == 'unescape':
            return re.sub(r'%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})',
                          lambda m: chr(int(m.group(1) or m.group(2), 16)), self.text(a0))
        if name == 'escape':
            return re.sub(r"[^A-Za-z0-9@*_+\-./]",
                          lambda m: '%%%02X' % ord(m.group()), self.text(a0))
        raise _DeobCantDecode()

    def call_body(self, body):
        """A Function(body)(): return a known global or literal, else `body` is the
        script itself, which is captured instead of being run."""
        m = re.fullmatch(r'\s*return\s*(.*?)\s*;?\s*', body, re.S)
        if m:
            expr = m.group(1)
            if expr in ('eval', 'escape', 'unescape', 'Date', 'Function', 'String',
                        'Array', 'Number', 'Boolean'):
                return _JsFn(expr)
            if expr == 'new Date':
                return _JS_DATE
            if expr == 'this':
                return _JsOpaque('[object Window]')
            when = re.fullmatch(r'new Date\((\d+)\)', expr)
            if when:
                moment = datetime.utcfromtimestamp(int(when.group(1)) / 1000)
                return moment.strftime('%a %b %d %Y %H:%M:%S ') + 'GMT+0000 (UTC)'
            if re.fullmatch(r'/.*/[a-z]*', expr, re.S):
                return _JsOpaque(expr)
            if re.fullmatch(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', expr, re.S):
                return _deob_unquote_js(expr)
        self.captured.append(body)
        return _JS_UNDEF

    def call_method(self, name, this, a0, args):
        if name == 'toString' and isinstance(this, float) and args:
            return self.radix(this, int(self.num(a0)))
        if name == 'toString':
            return self.text(this)
        if isinstance(this, str):
            return self.string_method(name, this, a0, args)
        if isinstance(this, list):
            if name in ('entries', 'keys', 'values'):
                return _JsOpaque('[object Array Iterator]')
            if name == 'concat':
                return this + (a0 if isinstance(a0, list) else [a0])
            if name == 'join':
                sep = ',' if a0 is _JS_UNDEF else self.text(a0)
                return sep.join('' if x is _JS_UNDEF else self.text(x) for x in this)
            if name == 'slice':
                return this[int(self.num(a0)) if args else 0:]
            if name == 'at':
                return this[int(self.num(a0))] if this else _JS_UNDEF
            if name in ('flat', 'reverse', 'sort'):
                return list(this)
        raise _DeobCantDecode()

    def string_method(self, name, this, a0, args):
        attr = self.text(a0).replace('"', '&quot;')
        tags = {'italics': '<i>%s</i>', 'bold': '<b>%s</b>', 'sub': '<sub>%s</sub>',
                'sup': '<sup>%s</sup>', 'big': '<big>%s</big>', 'small': '<small>%s</small>',
                'strike': '<strike>%s</strike>', 'fixed': '<tt>%s</tt>'}
        if name in tags:
            return tags[name] % this
        attrs = {'fontcolor': '<font color="%s">%s</font>',
                 'fontsize': '<font size="%s">%s</font>',
                 'link': '<a href="%s">%s</a>', 'anchor': '<a name="%s">%s</a>'}
        if name in attrs:
            return attrs[name] % (attr, this)
        if name == 'concat':
            return this + self.text(a0)
        if name == 'slice':
            return this[int(self.num(a0)) if args else 0:]
        if name == 'substr':
            return this[int(self.num(a0)) if args else 0:]
        if name == 'at':
            return this[int(self.num(a0))] if this else _JS_UNDEF
        if name == 'charAt':
            i = int(self.num(a0)) if args else 0
            return this[i] if 0 <= i < len(this) else ''
        if name == 'split':
            return [this] if not args else (
                list(this) if self.text(a0) == '' else this.split(self.text(a0)))
        if name == 'toUpperCase':
            return this.upper()
        if name == 'toLowerCase':
            return this.lower()
        if name == 'trim':
            return this.strip()
        raise _DeobCantDecode()

    @staticmethod
    def radix(v, base):
        if v != int(v) or not 2 <= base <= 36:
            raise _DeobCantDecode()
        n, out = abs(int(v)), ''
        digits = '0123456789abcdefghijklmnopqrstuvwxyz'
        while True:
            out = digits[n % base] + out
            n //= base
            if not n:
                return ('-' if v < 0 else '') + out


def _deob_is_jsfuck(src):
    body = re.sub(r'\s', '', src)
    return len(body) > 20 and sum(ch in '[]()!+' for ch in body) / len(body) > 0.95


def _deob_jsfuck(src):
    """The script a JSFuck program runs (or the string it evaluates to)."""
    ev = _JsFuckEval(re.sub(r'[\s;]', '', src))
    try:
        v = ev.run()
    except (_DeobCantDecode, RecursionError, IndexError, ValueError, OverflowError,
            KeyError):
        dbg_exc('jsfuck evaluation failed', cat='deobf', src_len=len(src))
        raise _DeobCantDecode()
    if ev.captured:
        return '\n'.join(ev.captured)
    if isinstance(v, str):
        return v
    raise _DeobCantDecode()


_DEOB_AA_DIGITS = sorted(
    ((tok.replace(' ', ''), val) for tok, val in (
        ('(c^_^o)', 0), ('(ﾟΘﾟ)', 1), ('((o^_^o) - (ﾟΘﾟ))', 2), ('(o^_^o)', 3),
        ('(ﾟｰﾟ)', 4), ('((ﾟｰﾟ) + (ﾟΘﾟ))', 5), ('((o^_^o) +(o^_^o))', 6),
        ('((ﾟｰﾟ) + (o^_^o))', 7), ('((ﾟｰﾟ) + (ﾟｰﾟ))', 8),
        ('((ﾟｰﾟ) + (ﾟｰﾟ) + (ﾟΘﾟ))', 9), ('(ﾟДﾟ) .ﾟωﾟﾉ', 10), ('(ﾟДﾟ) .ﾟΘﾟﾉ', 11),
        ("(ﾟДﾟ) ['c']", 12), ('(ﾟДﾟ) .ﾟｰﾟﾉ', 13), ('(ﾟДﾟ) .ﾟДﾟﾉ', 14),
        ('(ﾟДﾟ) [ﾟΘﾟ]', 15))),
    key=lambda pair: -len(pair[0]))
_DEOB_AA_CHAR = '(ﾟДﾟ)[ﾟεﾟ]+'
_DEOB_AA_END = '(ﾟДﾟ)[ﾟoﾟ]'
_DEOB_AA_HEX = '(oﾟｰﾟo)+'


def _deob_is_aaencode(src):
    return '(ﾟДﾟ)' in src and 'ﾟεﾟ' in src and 'ﾟωﾟﾉ' in src


def _deob_aaencode(src):
    """Read AAEncode's emoticon digits back into characters."""
    compact = re.sub(r'\s', '', src)
    start = compact.find(_DEOB_AA_END + '+' + _DEOB_AA_CHAR)
    if start < 0:
        raise _DeobCantDecode()
    body = compact[start + len(_DEOB_AA_END) + 1:]
    out = []
    for piece in body.split(_DEOB_AA_CHAR)[1:]:
        base, i = 8, 0
        if piece.startswith(_DEOB_AA_HEX):
            base, i = 16, len(_DEOB_AA_HEX)
        value, seen = 0, False
        while i < len(piece) and not piece.startswith(_DEOB_AA_END, i):
            if piece[i] == '+':
                i += 1
                continue
            hit = next(((t, d) for t, d in _DEOB_AA_DIGITS if piece.startswith(t, i)), None)
            if hit is None:
                raise _DeobCantDecode()
            value, seen = value * base + hit[1], True
            i += len(hit[0])
        if not seen:
            raise _DeobCantDecode()
        out.append(chr(value))
    if not out:
        raise _DeobCantDecode()
    return ''.join(out)


_DEOB_JJ_DIGITS = {'___': '0', '__$': '1', '_$_': '2', '_$$': '3', '$__': '4', '$_$': '5',
                   '$$_': '6', '$$$': '7', '$___': '8', '$__$': '9', '$_$_': 'a',
                   '$_$$': 'b', '$$__': 'c', '$$_$': 'd', '$$$_': 'e', '$$$$': 'f',
                   '_$': 'o', '__': 't', '_': 'u'}


def _deob_jj_name(src):
    m = re.match(r'\s*([A-Za-z_$][\w$]*)=~\[\];\1=\{___:\+\+\1', src)
    return m.group(1) if m else None


def _deob_jjencode(src):
    """Read JJEncode's symbol table and string pieces back into the script."""
    name = _deob_jj_name(src)
    if name is None:
        raise _DeobCantDecode()
    g = re.escape(name)
    head = re.search(r'%s\.\$\(%s\.\$\(%s\.\$\$\+"\\""\+' % (g, g, g), src)
    tail = src.rfind('"\\"")())()')
    if not head or tail < head.end():
        raise _DeobCantDecode()
    body = src[head.end():tail]
    term = re.compile(r'"((?:[^"\\]|\\.)*)"|%s\.([_$]+)|\(!\[\]\+""\)\[%s\.([_$]+)\]|\+'
                      % (g, g), re.S)
    out, i = [], 0
    while i < len(body):
        m = term.match(body, i)
        if not m:
            raise _DeobCantDecode()
        if m.group(1) is not None:
            out.append(_deob_unquote_js('"%s"' % m.group(1)))
        elif m.group(2):
            if m.group(2) not in _DEOB_JJ_DIGITS:
                raise _DeobCantDecode()
            out.append(_DEOB_JJ_DIGITS[m.group(2)])
        elif m.group(3):
            at = _DEOB_JJ_DIGITS.get(m.group(3), '')
            if not at.isdigit() or int(at) >= 5:
                raise _DeobCantDecode()
            out.append('false'[int(at)])
        i = m.end()
    return _deob_unescape_text(''.join(out))


_DEOB_TEXT_ESC = re.compile(r'\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}'
                            r'|([0-7]{1,3})|(["\'\\/]))')


def _deob_unescape_text(text):
    """Decode \\x41, \\u0041, \\u{41}, \\101 and \\" anywhere in `text`."""
    def one(m):
        if m.group(5):
            return m.group(5)
        if m.group(4):
            return chr(int(m.group(4), 8))
        cp = int(m.group(1) or m.group(2) or m.group(3), 16)
        return chr(cp) if cp <= 0x10ffff else m.group()
    return _DEOB_TEXT_ESC.sub(one, text)


def _deob_base64_text(text):
    """Decode text that is entirely base64 (either alphabet), or None."""
    compact = re.sub(r'\s', '', text)
    if not compact or not re.fullmatch(r'[A-Za-z0-9+/_-]+={0,2}', compact):
        return None
    compact = compact.replace('-', '+').replace('_', '/').rstrip('=')
    if len(compact) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(compact + '=' * (-len(compact) % 4))
        return raw.decode('utf-8')
    except (ValueError, UnicodeError):
        dbg('base64 text decode failed; not base64', cat='deobf', text_len=len(compact))
        return None


_DEOB_TEXT_KINDS = {
    'escapes': lambda t: _deob_unescape_text(t),
    'url': lambda t: _deob_unquote(t),
    'base64': lambda t: _deob_base64_text(t),
    'html': lambda t: _html.unescape(t),
    'rot13': lambda t: codecs.encode(t, 'rot13'),
}
_DEOB_SCRIPT_KINDS = {
    'jsfuck': ('JSFuck', _deob_is_jsfuck, _deob_jsfuck),
    'aaencode': ('AAEncode', _deob_is_aaencode, _deob_aaencode),
    'jjencode': ('JJEncode', _deob_jj_name, _deob_jjencode),
}


def _deob_decode_script(src, kinds):
    """Undo the whole-script encodings in `kinds`: (source, notes, undecodable)."""
    notes = []
    for _depth in range(_DEOB_MAX_ROUNDS):
        for key in kinds:
            label, detect, decode = _DEOB_SCRIPT_KINDS[key]
            if not detect(src):
                continue
            dbg_info('whole-script decode attempt', cat='deobf', kind=key,
                     label=label, src_len=len(src))
            try:
                src = decode(src)
            except _DeobCantDecode:
                dbg_warn('whole-script decode failed', cat='deobf', kind=key,
                         label=label)
                return src, notes + ['This looks like %s, but it could not be decoded'
                                     % label], True
            dbg_ok('whole-script decode done', cat='deobf', kind=key, out_len=len(src))
            note = 'Decoded %s' % label
            if note not in notes:
                notes.append(note)
            break
        else:
            break
    return src, notes, False


def _deob_left_notes(js):
    """Notes for obfuscation still in the output, so a clean-looking result isn't
    taken for a complete one."""
    notes = []
    if re.search(r'while\s*\(\s*(?:true|!!\[\]|1)\s*\)\s*\{\s*switch\b', js):
        notes.append('Control-flow flattening (while/switch) was not undone')
    proxies = re.findall(r"""['"]?\w{5}['"]?\s*:\s*function\s*\(\s*\w+\s*,\s*\w+\s*\)"""
                         r"""\s*\{\s*return\s+\w+\s*\S{1,3}\s*\w+\s*;?\s*\}""", js)
    if len(proxies) >= 3:
        notes.append('Object call proxies (obj.abcde(a, b) for a + b) were not undone')
    return notes


def _deob_pipeline(blocks, passes):
    """Run `passes` over the script blocks, in place: the notes."""
    notes = []
    tally = {'packed': 0, 'evals': 0, 'cleaned': 0}
    for _round in range(_DEOB_MAX_ROUNDS):
        progress = 0
        if 'array' in passes:
            for c in blocks:      # a decoder may be split across constant strings
                tally['cleaned'] += _deob_fold_constants(c)
                c.sync()
            sa = _DeobStringArrays(blocks)
            if sa.run():
                progress += 1
            notes += [n for n in sa.notes if n not in notes]
        for c in blocks:
            if 'clean' in passes:
                tally['cleaned'] += _deob_clean_literals(c)
                c.sync()
                tally['cleaned'] += _deob_dot_access(c)
                c.sync()
            if 'fold' in passes:
                tally['cleaned'] += _deob_fold_constants(c)
            if 'calls' in passes:
                folded = _deob_fold_calls(c)
                if folded:
                    tally['cleaned'] += folded
                    progress += 1
                    c.sync()
            if 'packer' in passes:
                n = _deob_unpack(c)
                tally['packed'] += n
                if n:
                    progress += n
                    c.sync()
            if 'eval' in passes:
                e = _deob_inline_eval(c)
                tally['evals'] += e
                if e:
                    progress += e
                    c.sync()
        if not progress:
            break
    if tally['packed']:
        notes.append('Unpacked %d packer-wrapped script%s'
                     % (tally['packed'], '' if tally['packed'] == 1 else 's'))
    if tally['evals']:
        notes.append('Inlined %d eval / Function string%s'
                     % (tally['evals'], '' if tally['evals'] == 1 else 's'))
    renamed = 0
    for c in blocks:
        propagated = _deob_propagate_numbers(c) if 'propagate' in passes else 0
        if propagated:
            tally['cleaned'] += propagated
            c.sync()
            tally['cleaned'] += _deob_fold_constants(c)
            _deob_dot_access(c)
            c.sync()
        if 'rename' in passes:
            renamed += _deob_rename(c)
            c.sync()
    if tally['cleaned']:
        plural = '' if tally['cleaned'] == 1 else 's'
        notes.append('Simplified %d encoded literal%s and constant expression%s'
                     % (tally['cleaned'], plural, plural))
    if renamed:
        notes.append('Renamed %d _0x… identifier%s' % (renamed, '' if renamed == 1 else 's'))
    dbg('pipeline passes complete', cat='deobf', passes=','.join(sorted(passes)),
        packed=tally['packed'], evals=tally['evals'], cleaned=tally['cleaned'],
        renamed=renamed)
    return notes


# (key, label shown in the Deobfuscator's dropdown), most useful first.
DEOB_KINDS = (
    ('auto', 'Auto-detect'),
    ('stringarray', 'Obfuscator.io (string array)'),
    ('packer', 'Dean Edwards packer'),
    ('eval', 'eval / Function strings'),
    ('jsfuck', 'JSFuck'),
    ('aaencode', 'AAEncode'),
    ('jjencode', 'JJEncode'),
    ('calls', 'atob / fromCharCode / unescape'),
    ('fold', 'Constant folding'),
    ('escapes', 'Hex / Unicode escapes'),
    ('url', 'URL encoding'),
    ('base64', 'Base64'),
    ('html', 'HTML entities'),
    ('rot13', 'ROT13'),
    ('rename', 'Rename _0x identifiers'),
    ('beautify', 'Beautify only'),
)
_DEOB_LABELS = dict(DEOB_KINDS)
# The passes of the script pipeline each kind runs.
_DEOB_PASSES = {
    'auto': {'array', 'clean', 'fold', 'calls', 'packer', 'eval', 'propagate', 'rename'},
    'stringarray': {'array', 'clean', 'fold', 'propagate', 'rename'},
    'packer': {'packer'},
    'eval': {'eval', 'calls', 'fold'},
    'calls': {'calls', 'fold'},
    'fold': {'clean', 'fold', 'propagate'},
    'rename': {'rename'},
    'beautify': set(),
    'jsfuck': set(),
    'aaencode': set(),
    'jjencode': set(),
}


def _deob_reformat(text):
    if _deob_is_html(text):
        return pretty_format(text, 'html') or text
    return pretty_format(text.strip(), 'js') or text


def _deob_not_found(kind):
    return ('No %s found in the input; it was only reformatted' % _DEOB_LABELS[kind]
            if kind != 'auto'
            else 'No known obfuscation found; the code was only reformatted')


def deobfuscate(text, kind='auto'):
    """Statically deobfuscate `text` as `kind` (a DEOB_KINDS key). Script kinds work
    on JavaScript or on the inline scripts of an HTML page. Returns
    DeobResult(text, notes, found); `notes` says what was done or why not, and
    `found` is False when nothing of that kind was there to undo."""
    text = text or ''
    dbg_info('deobfuscate: start', cat='deobf', kind=kind, input_len=len(text))
    if not text.strip():
        dbg_warn('deobfuscate: empty input', cat='deobf')
        return DeobResult(text, ['Nothing to deobfuscate: the input is empty'], False)
    if len(text) > DEOB_MAX_CHARS:
        dbg_warn('deobfuscate: input over size cap, left as-is', cat='deobf',
                 input_len=len(text), cap=DEOB_MAX_CHARS)
        return DeobResult(text, ['The input is over %d MB, so it was left as it is'
                                 % (DEOB_MAX_CHARS // 1_000_000)], False)
    if kind in _DEOB_TEXT_KINDS:
        dbg('deobfuscate: text-encoding kind', cat='deobf', kind=kind)
        out = _DEOB_TEXT_KINDS[kind](text)
        if out is None:
            dbg_warn('deobfuscate: input not valid for text kind', cat='deobf', kind=kind)
            return DeobResult(text, ['The input is not valid %s' % _DEOB_LABELS[kind]], False)
        if out == text:
            dbg('deobfuscate: text kind made no change', cat='deobf', kind=kind)
            return DeobResult(_deob_reformat(text), [_deob_not_found(kind)], False)
        dbg_ok('deobfuscate: text decoded', cat='deobf', kind=kind, out_len=len(out))
        return DeobResult(_deob_reformat(out), ['Decoded %s' % _DEOB_LABELS[kind]], True)
    exotic = (tuple(_DEOB_SCRIPT_KINDS) if kind == 'auto'
              else (kind,) if kind in _DEOB_SCRIPT_KINDS else ())
    is_html = _deob_is_html(text)
    dbg('deobfuscate: script kinds selected', cat='deobf', is_html=is_html,
        exotic=','.join(exotic) or '-')
    if is_html:
        parts = _DEOB_SCRIPT.split(text)     # text, open, body, close, text, …
        slots = [i for i in range(2, len(parts), 4)
                 if parts[i].strip() and _deob_is_js_tag(parts[i - 1])]
        if not slots and kind != 'beautify':
            dbg_warn('deobfuscate: no inline script in html', cat='deobf')
            return DeobResult(pretty_format(text, 'html') or text,
                              ['No inline script found in this HTML page'], False)
        dbg('deobfuscate: html inline scripts', cat='deobf', scripts=len(slots))
        sources = [parts[i] for i in slots]
    else:
        parts, slots, sources = None, [], [text]
    notes, kept = [], []
    for n, src in enumerate(sources):
        src, script_notes, failed = _deob_decode_script(src, exotic)
        notes += [x for x in script_notes if x not in notes]
        sources[n] = src
        if not failed:
            kept.append(n)
    blocks = {n: _DeobCode(sources[n]) for n in kept}
    notes += _deob_pipeline(list(blocks.values()), _DEOB_PASSES[kind])
    for c in blocks.values():
        notes += [x for x in _deob_left_notes(c.text()) if x not in notes]
    for n, c in blocks.items():
        sources[n] = c.text()
    if is_html:
        for i, src in zip(slots, sources):
            js = src.strip()
            parts[i] = '\n' + (pretty_format(js, 'js') or js).rstrip() + '\n'
        out = ''.join(parts)
        out = pretty_format(out, 'html') or out
    else:
        js = sources[0].strip()
        out = pretty_format(js, 'js') or js
    if kind == 'beautify':
        dbg_ok('deobfuscate: reformatted only', cat='deobf', out_len=len(out))
        return DeobResult(out, ['Reformatted the code'], True)
    if not notes:
        dbg('deobfuscate: nothing of kind found', cat='deobf', kind=kind, out_len=len(out))
        return DeobResult(out, [_deob_not_found(kind)], False)
    found = not any('could not be decoded' in x for x in notes)
    dbg_ok('deobfuscate: done', cat='deobf', kind=kind, found=found,
           notes=len(notes), out_len=len(out))
    return DeobResult(out, notes, found)


_DEOB_CALL_RX = re.compile(r"""\b(?:atob|unescape|decodeURIComponent)\s*\(\s*['"]"""
                           r"""|String\s*\.\s*fromCharCode\s*\(\s*(?:\d|0x)""")


def deob_identify(text):
    """The DEOB_KINDS keys `text` looks obfuscated with, most specific first; several
    can apply, and [] means none was recognised. Static, like deobfuscate()."""
    text = text or ''
    if not text.strip() or len(text) > DEOB_MAX_CHARS:
        return []
    found = []
    is_html = _deob_is_html(text)
    sources = [body for tag, body in ((m.group(1), m.group(2))
                                      for m in _DEOB_SCRIPT.finditer(text))
               if _deob_is_js_tag(tag)] if is_html else [text]
    for key, (_label, detect, _decode) in _DEOB_SCRIPT_KINDS.items():
        if any(detect(src) for src in sources):
            found.append(key)
    for key, prefix in (('stringarray', 'Decoded '), ('packer', 'Unpacked'),
                        ('eval', 'Inlined')):
        if found and key == 'stringarray':
            continue
        if any(n.startswith(prefix) for n in deobfuscate(text, key).notes):
            found.append(key)
    if any(_DEOB_CALL_RX.search(src) for src in sources):
        found.append('calls')
    if re.search(r'\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}', text):
        found.append('escapes')
    if not is_html:
        if re.search(r'%[0-9a-fA-F]{2}', text):
            found.append('url')
        if len(text.strip()) >= 8 and _deob_base64_text(text):
            found.append('base64')
    if re.search(r'&(?:#\d+|#x[0-9a-fA-F]+|lt|gt|amp|quot);', text) and not is_html:
        found.append('html')
    return found
