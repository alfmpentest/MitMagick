# ── mitmagick/syntax.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Pure and Tk-free: it carries its own imports, so it also
# works standalone. Private names are prefixed `_syn_` to avoid clashes in the
# shared namespace.

# ─────────────────────────────────────────────
# Syntax highlighting — ZAP-style (RSyntaxTextArea-like) colouring of headers and
# bodies. detect_lang() picks a language; highlight_spans() returns sorted,
# non-overlapping (tag, start, end) char-offset spans the UI maps to Tk tags.
# Identifiers get no span, so they keep the default (black) foreground.
# ─────────────────────────────────────────────
import json
import re

SYNTAX_MAX_CHARS = 1_000_000            # larger texts are not highlighted ([])
MAX_HIGHLIGHT_CHARS = SYNTAX_MAX_CHARS  # alias

SYNTAX_TAGS = ('keyword', 'string', 'number', 'comment', 'punct', 'tag', 'attr',
               'attrval', 'header_name', 'header_value', 'status', 'method',
               'url', 'json_key', 'boolean_null', 'regex')

# Mimics OWASP ZAP's RSyntaxTextArea defaults: bold blue keywords, red-brown
# strings, green italic comments, purple numbers, blue HTML tags with red
# attribute names; identifiers/variable names are untagged (stay black).
SYNTAX_COLORS = {
    'keyword':      {'foreground': '#0000FF', 'font_style': 'bold'},
    'string':       {'foreground': '#A31515', 'font_style': 'normal'},
    'number':       {'foreground': '#6F008A', 'font_style': 'normal'},
    'comment':      {'foreground': '#008000', 'font_style': 'italic'},
    'punct':        {'foreground': '#000080', 'font_style': 'normal'},
    'tag':          {'foreground': '#0000FF', 'font_style': 'normal'},
    'attr':         {'foreground': '#FF0000', 'font_style': 'normal'},
    'attrval':      {'foreground': '#0000FF', 'font_style': 'normal'},
    'header_name':  {'foreground': '#000080', 'font_style': 'bold'},
    'header_value': {'foreground': '#A31515', 'font_style': 'normal'},
    'status':       {'foreground': '#6F008A', 'font_style': 'bold'},
    'method':       {'foreground': '#0000FF', 'font_style': 'bold'},
    'url':          {'foreground': '#000080', 'font_style': 'normal'},
    'json_key':     {'foreground': '#0451A5', 'font_style': 'normal'},
    'boolean_null': {'foreground': '#0000FF', 'font_style': 'bold'},
    'regex':        {'foreground': '#811F3F', 'font_style': 'normal'},
}

_SYN_ALIASES = {'javascript': 'js', 'ecmascript': 'js', 'http': 'http-headers',
                'headers': 'http-headers', 'svg': 'xml', 'urlencoded': 'form'}


# ── language detection ──
_SYN_REQ_LINE = re.compile(r'[A-Z][A-Z-]{1,15} \S+ HTTP/\d(?:\.\d)?\s*$')
_SYN_STATUS_LINE = re.compile(r'HTTP/\d(?:\.\d)? \d{3}\b')
_SYN_HDR_LINE = re.compile(r'[!#$%&\'*+.^_`|~0-9A-Za-z-]+:[ \t]?.*$')
_SYN_FORM = re.compile(r'[\w.%\[\]~+-]+=[^&\s]*(?:&[\w.%\[\]~+-]+=?[^&\s]*)*')
_SYN_JS_HINT = re.compile(r'\b(?:function|var|let|const|return|=>|typeof|'
                          r'document\.|window\.)\b|=>')
_SYN_CSS_HINT = re.compile(r'^[^{}<>]{1,300}\{[^{}]*?[\w-]+\s*:[^{}]*\}', re.S)


def detect_lang(ctype, text) -> str:
    """'http-headers' | 'js' | 'json' | 'html' | 'xml' | 'css' | 'form' | 'text'
    for a header block/body, from its Content-Type first, then content sniffing."""
    ct = (ctype or '').split(';')[0].strip().lower()
    text = text or ''
    if ct:
        if 'json' in ct:
            return 'json'
        if 'javascript' in ct or 'ecmascript' in ct:
            return 'js'
        if 'html' in ct:
            return 'html'
        if 'css' in ct:
            return 'css'
        if 'xml' in ct or ct.endswith(('+svg', 'svg')):
            return 'xml'
        if 'x-www-form-urlencoded' in ct:
            return 'form'
    s = text.lstrip('﻿ \t\r\n')
    if not s:
        return 'text'
    first = s.split('\n', 1)[0].rstrip('\r')
    if _SYN_REQ_LINE.match(first) or _SYN_STATUS_LINE.match(first):
        return 'http-headers'
    head = s[:4096]
    hlines = [ln.rstrip('\r') for ln in head.split('\n\n', 1)[0].split('\n')]
    if len(hlines) >= 2 and all(_SYN_HDR_LINE.match(ln) for ln in hlines if ln):
        return 'http-headers'
    if s[0] in '{[':
        try:
            json.loads(s)
            return 'json'
        except Exception:
            pass
    low = head.lower()
    if low.startswith('<?xml'):
        return 'html' if '<html' in low else 'xml'
    if s[0] == '<':
        # leading comments say nothing about the dialect — look past them
        low = re.sub(r'^(?:\s*<!--.*?-->)+\s*', '', low, flags=re.S) or low
        if low.startswith('<?xml'):
            return 'html' if '<html' in low else 'xml'
        if re.match(r'<(?:!doctype\s+html|html|head|body|div|script|meta|link|'
                    r'span|p|a|table|form|iframe|title|!--)\b', low):
            return 'html'
        return 'xml' if re.match(r'<[\w:.-]+[\s>/]', low) else 'html'
    if '\n' not in s.strip() and '=' in s and _SYN_FORM.fullmatch(s.strip()):
        return 'form'
    if _SYN_CSS_HINT.match(s) and not _SYN_JS_HINT.search(head):
        return 'css'
    if _SYN_JS_HINT.search(head) and (';' in head or '{' in head):
        return 'js'
    return 'text'


# ── JavaScript ──
_SYN_JS_KEYWORDS = (
    'break case catch class const continue debugger default delete do else '
    'export extends finally for function if import in instanceof let new of '
    'return super switch this throw try typeof var void while with yield async '
    'await static get set enum implements interface package private protected '
    'public arguments').split()
_SYN_JS = re.compile(
    r'(?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))'
    r'|(?P<string>"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?|`(?:[^`\\]|\\.)*`?)'
    r'|(?P<regex>/(?![*/])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*)'
    r'|(?P<number>(?<![\w$])(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|'
    r'(?:\d[\d_]*\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)n?(?![\w$]))'
    r'|(?P<boolean_null>(?<![\w$.])(?:true|false|null|undefined|NaN|Infinity)(?![\w$]))'
    r'|(?P<keyword>(?<![\w$.])(?:' + '|'.join(_SYN_JS_KEYWORDS) + r')(?![\w$]))'
    r'|(?P<ident>[A-Za-z_$][\w$]*)'
    r'|(?P<punct>[{}()\[\];,.:?=+\-*%!<>&|^~]+|/)', re.S)
_SYN_REGEX_PREV_WORDS = {'return', 'typeof', 'case', 'do', 'else', 'in', 'of',
                         'new', 'delete', 'void', 'throw', 'yield', 'await',
                         'instanceof'}


def _syn_regex_allowed(text, start):
    """Is a '/' at `start` a regex literal (vs. division)? Look at the previous
    significant token."""
    i = start - 1
    while i >= 0 and text[i] in ' \t\r\n':
        i -= 1
    if i < 0:
        return True
    c = text[i]
    if c in ')]}' or c in '"\'`':
        return False
    if c.isalnum() or c in '_$':
        j = i
        while j >= 0 and (text[j].isalnum() or text[j] in '_$'):
            j -= 1
        return text[j + 1:i + 1] in _SYN_REGEX_PREV_WORDS
    return True


def _syn_js(text, base=0, out=None):
    out = [] if out is None else out
    pos, n = 0, len(text)
    search = _SYN_JS.search
    while pos < n:
        m = search(text, pos)
        if not m:
            break
        kind = m.lastgroup
        s, e = m.start(), m.end()
        if kind == 'regex' and not _syn_regex_allowed(text, s):
            out.append(('punct', base + s, base + s + 1))
            pos = s + 1
            continue
        if kind != 'ident':
            out.append((kind, base + s, base + e))
        pos = e if e > s else s + 1
    return out


# ── JSON ──
_SYN_JSON = re.compile(
    r'(?P<json_key>"(?:[^"\\\n]|\\.)*"(?=\s*:))'
    r'|(?P<string>"(?:[^"\\\n]|\\.)*"?)'
    r'|(?P<number>-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)'
    r'|(?P<boolean_null>\b(?:true|false|null)\b)'
    r'|(?P<punct>[{}\[\],:]+)'
    r'|(?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))', re.S)


def _syn_simple(rx, text, base=0, out=None):
    out = [] if out is None else out
    for m in rx.finditer(text):
        if m.lastgroup and m.end() > m.start():
            out.append((m.lastgroup, base + m.start(), base + m.end()))
    return out


# ── CSS ──
_SYN_CSS = re.compile(
    r'(?P<comment>/\*.*?(?:\*/|\Z))'
    r'|(?P<string>"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?)'
    r'|(?P<keyword>@[\w-]+|!important\b)'
    r'|(?P<tag>(?:(?<=[{}])|^)\s*[^{}@;/"\'\s][^{}@;/"\']{0,500}?(?=\s*\{))'
    r'|(?P<attr>(?<=[{;])\s*-?-?[A-Za-z][\w-]*(?=\s*:(?!:)))'
    r'|(?P<number>#[0-9A-Fa-f]{3,8}\b|(?<![\w-])-?(?:\d+\.?\d*|\.\d+)(?:%|[a-zA-Z]+)?)'
    # any word left over (not a selector/property) is a declaration value
    r'|(?P<attrval>(?<![\w-])-?[A-Za-z_][\w-]*)'
    r'|(?P<punct>[{}:;,()>+~]+)', re.S | re.M)


def _syn_css(text, base=0, out=None):
    out = [] if out is None else out
    for m in _SYN_CSS.finditer(text):
        kind = m.lastgroup
        s, e = m.start(), m.end()
        if kind in ('attr', 'tag'):           # drop the leading whitespace
            seg = m.group()
            s += len(seg) - len(seg.lstrip())
            if kind == 'tag':
                e = s + len(seg.strip())
        if e > s:
            out.append((kind, base + s, base + e))
    return out


# ── HTML / XML ──
_SYN_MARKUP = re.compile(
    r'(?P<comment><!--.*?(?:-->|\Z))'
    r'|(?P<cdata><!\[CDATA\[.*?(?:\]\]>|\Z))'
    r'|(?P<decl><[!?][^>]*>?)'
    r'|(?P<open></?)(?P<name>[A-Za-z_][\w:.-]*)'
    r'(?P<attrs>(?:"[^"]*"|\'[^\']*\'|[^\'">])*)(?P<close>/?>)?', re.S)
_SYN_ATTR = re.compile(
    r'(?P<attr>[^\s=/>"\']+)(?:(?P<eq>\s*=\s*)'
    r'(?P<attrval>"[^"]*"|\'[^\']*\'|[^\s>]+))?')
_SYN_ENTITY = re.compile(r'&(?:#\d+|#x[0-9a-fA-F]+|\w+);')


def _syn_markup(text, base=0, out=None, html=True):
    out = [] if out is None else out
    pos, n = 0, len(text)
    while pos < n:
        m = _SYN_MARKUP.search(text, pos)
        stop = m.start() if m else n
        if html and stop > pos:
            for em in _SYN_ENTITY.finditer(text, pos, stop):
                out.append(('keyword', base + em.start(), base + em.end()))
        if not m:
            break
        s, e = m.start(), m.end()
        if m.group('comment') is not None:
            out.append(('comment', base + s, base + e))
        elif m.group('cdata') is not None:
            out.append(('tag', base + s, base + s + 9))
            tail = 3 if text.endswith(']]>', s, e) else 0
            if e - tail > s + 9:
                out.append(('string', base + s + 9, base + e - tail))
            if tail:
                out.append(('tag', base + e - 3, base + e))
        elif m.group('decl') is not None:
            out.append(('tag', base + s, base + e))
        else:
            name_end = m.end('name')
            out.append(('tag', base + s, base + name_end))
            a0 = m.start('attrs')
            for am in _SYN_ATTR.finditer(m.group('attrs')):
                out.append(('attr', base + a0 + am.start('attr'),
                            base + a0 + am.end('attr')))
                if am.group('eq'):
                    eq = a0 + am.start('eq') + am.group('eq').index('=')
                    out.append(('punct', base + eq, base + eq + 1))
                    out.append(('attrval', base + a0 + am.start('attrval'),
                                base + a0 + am.end('attrval')))
            if m.group('close'):
                out.append(('tag', base + m.start('close'), base + e))
            # Embedded <script>/<style> bodies get their own language.
            name = m.group('name').lower()
            if html and m.group('open') == '<' and name in ('script', 'style') \
                    and m.group('close') and not m.group('close').startswith('/'):
                endm = re.compile(r'</' + name + r'\s*>', re.I).search(text, e)
                inner_end = endm.start() if endm else n
                inner = text[e:inner_end]
                if name == 'style':
                    _syn_css(inner, base + e, out)
                else:
                    attrs = m.group('attrs').lower()
                    t = re.search(r'type\s*=\s*["\']?([^"\'\s>]+)', attrs)
                    if t and 'json' in t.group(1):
                        _syn_simple(_SYN_JSON, inner, base + e, out)
                    elif not t or 'javascript' in t.group(1) or 'module' in t.group(1):
                        _syn_js(inner, base + e, out)
                e = inner_end
        pos = e if e > s else s + 1
    return out


# ── application/x-www-form-urlencoded ──
_SYN_FORM_TOK = re.compile(r'(?P<attr>[^=&\s]+)(?:(?P<eq>=)(?P<attrval>[^&\s]*))?'
                           r'|(?P<punct>&+)')


def _syn_form(text, base=0, out=None):
    out = [] if out is None else out
    for m in _SYN_FORM_TOK.finditer(text):
        if m.group('punct'):
            out.append(('punct', base + m.start(), base + m.end()))
            continue
        out.append(('attr', base + m.start('attr'), base + m.end('attr')))
        if m.group('eq'):
            out.append(('punct', base + m.start('eq'), base + m.end('eq')))
            if m.group('attrval'):
                out.append(('attrval', base + m.start('attrval'),
                            base + m.end('attrval')))
    return out


# ── HTTP header block (optionally followed by a body) ──
_SYN_REQ_PARTS = re.compile(r'([A-Z][A-Z-]*)( +)(\S+)(?:( +)(HTTP/[\d.]+))?')
_SYN_STATUS_PARTS = re.compile(r'(HTTP/[\d.]+)( +)(\d{3})(?:( +)(.*))?')
_SYN_HDR_PARTS = re.compile(r'([^:\s][^:\r\n]*)(:)([ \t]*)(.*)')


def _syn_http(text, base=0, out=None):
    out = [] if out is None else out
    sep = re.search(r'\r?\n\r?\n', text)
    head_end = sep.start() if sep else len(text)
    pos = 0
    first = True
    ctype = ''
    for line in text[:head_end].split('\n'):
        ln = line.rstrip('\r')
        if first and ln.strip():
            first = False
            m = _SYN_STATUS_PARTS.match(ln)
            if m:
                out.append(('keyword', base + pos, base + pos + m.end(1)))
                st = m.start(3)
                out.append(('status', base + pos + st, base + pos + len(ln.rstrip())))
                pos += len(line) + 1
                continue
            m = _SYN_REQ_PARTS.match(ln)
            if m:
                out.append(('method', base + pos, base + pos + m.end(1)))
                out.append(('url', base + pos + m.start(3), base + pos + m.end(3)))
                if m.group(5):
                    out.append(('keyword', base + pos + m.start(5),
                                base + pos + m.end(5)))
                pos += len(line) + 1
                continue
        m = _SYN_HDR_PARTS.match(ln)
        if m:
            out.append(('header_name', base + pos, base + pos + m.end(1)))
            out.append(('punct', base + pos + m.start(2), base + pos + m.end(2)))
            if m.group(4):
                out.append(('header_value', base + pos + m.start(4),
                            base + pos + len(ln.rstrip())))
            if m.group(1).strip().lower() == 'content-type':
                ctype = m.group(4)
        pos += len(line) + 1
    if sep:
        body_start = sep.end()
        body = text[body_start:]
        lang = detect_lang(ctype, body)
        if lang not in ('http-headers', 'text'):
            _syn_dispatch(body, lang, base + body_start, out)
    return out


def _syn_dispatch(text, lang, base, out):
    if lang == 'js':
        _syn_js(text, base, out)
    elif lang == 'json':
        _syn_simple(_SYN_JSON, text, base, out)
    elif lang == 'html':
        _syn_markup(text, base, out, html=True)
    elif lang == 'xml':
        _syn_markup(text, base, out, html=False)
    elif lang == 'css':
        _syn_css(text, base, out)
    elif lang == 'form':
        _syn_form(text, base, out)
    elif lang == 'http-headers':
        _syn_http(text, base, out)
    return out


def highlight_spans(text, lang) -> list:
    """Sorted, non-overlapping [(tag, start, end)] char-offset spans colouring
    `text` as `lang` (see detect_lang; 'javascript'/'http' accepted as aliases).
    [] for 'text', unknown languages, or text longer than SYNTAX_MAX_CHARS."""
    if not text or len(text) > SYNTAX_MAX_CHARS:
        return []
    lang = _SYN_ALIASES.get((lang or '').lower(), (lang or '').lower())
    try:
        spans = _syn_dispatch(text, lang, 0, [])
    except Exception:
        return []
    spans.sort(key=lambda t: (t[1], t[2]))
    out, last = [], 0
    for tag, s, e in spans:
        if s < last:
            s = last
        if e > s:
            out.append((tag, s, e))
            last = e
    return out


# ─────────────────────────────────────────────
# Pretty-printing for display — pretty_format(text, lang) re-indents JSON / JS /
# CSS / HTML / XML (SVG) by changing WHITESPACE ONLY: strings, comments, regex
# literals, <pre>/<textarea> and unquoted url(...) are copied verbatim. The
# result is checked against the input with all whitespace removed; any mismatch
# (or a parse it can't follow) returns None so the caller shows the original.
# Regex-tokenised, so a ~250 KB minified page formats in well under a second.
# ─────────────────────────────────────────────
PRETTY_MAX_CHARS = 1024 * 1024          # larger bodies (1 MiB+) are not formatted
PRETTY_LANGS = ('json', 'js', 'css', 'html', 'xml')
_SYN_PRETTY_IND = '  '

_SYN_PB_JS = re.compile(
    r'(?P<lc>//[^\n]*)|(?P<bc>/\*.*?(?:\*/|\Z))'
    r'|(?P<str>"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?|`(?:[^`\\]|\\.)*`?)'
    r'|(?P<re>/(?![*/])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*)'
    r'|(?P<ws>\s+)|(?P<p>[{}()\[\];,:])|(?P<w>[^{}()\[\];,:\s"\'`/]+|/)', re.S)
_SYN_PB_CSS = re.compile(
    r'(?P<bc>/\*.*?(?:\*/|\Z))'
    r'|(?P<str>"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?)'
    r'|(?P<url>url\(\s*[^)"\'\s][^)]*\))'
    r'|(?P<ws>\s+)|(?P<p>[{}();,:])|(?P<w>[^{}();,:\s"\'/]+|/)', re.S | re.I)
_SYN_PB_JOIN = {'else', 'catch', 'finally', 'while'}


class _SynBroken(Exception):
    """Input the pretty-printer won't touch (unbalanced / unterminated)."""


_SYN_PB_PAIRS = {')': '(', ']': '[', '}': '{'}
_SYN_PB_STR_DONE = re.compile(r'(["\'`])(?:(?!\1)[^\\]|\\.)*\1', re.S)


def _syn_pretty_braces(text, lang):
    """JSON / JS / CSS re-indenter (whitespace only). Raises _SynBroken on
    unbalanced brackets or an unterminated string / comment."""
    rx = _SYN_PB_CSS if lang == 'css' else _SYN_PB_JS
    out, stack, brackets = [], [], []
    ind = paren = 0
    bol = True                    # at the beginning of an output line
    pend = False                  # a space is pending before the next token
    n = len(text)

    def nl():
        nonlocal bol, pend
        if not bol:
            out.append('\n')
        bol, pend = True, False

    def emit(s):
        nonlocal bol, pend
        if bol:
            if out:
                out.append(_SYN_PRETTY_IND * ind)   # indent at emit time
        elif pend:
            out.append(' ')
        out.append(s)
        bol, pend = False, False

    def next_sig(p):
        m = rx.match(text, p)
        while m and m.lastgroup == 'ws':
            m = rx.match(text, m.end())
        return m

    pos = 0
    while pos < n:
        m = rx.match(text, pos)
        kind, tok = m.lastgroup, m.group()
        if kind == 're' and (lang != 'js' or not _syn_regex_allowed(text, pos)):
            kind, tok = 'w', '/'                       # division, not a regex
        pos += len(tok)
        if kind == 'str' and not _SYN_PB_STR_DONE.fullmatch(tok):
            raise _SynBroken('unterminated string')
        if kind == 'bc' and not tok.endswith('*/'):
            raise _SynBroken('unterminated comment')
        if kind == 'p':
            if tok in '([{':
                brackets.append(tok)
            elif tok in ')]}':
                if not brackets or brackets.pop() != _SYN_PB_PAIRS[tok]:
                    raise _SynBroken('unbalanced ' + tok)
        if kind == 'ws':
            if '\n' in tok and lang == 'js' and paren == 0:
                nl()                                   # keep ASI line breaks
            else:
                pend = True
        elif kind == 'lc':
            emit(tok)
            nl()
        elif kind != 'p':
            emit(tok)
        elif tok == '{' or (tok == '[' and lang == 'json'):
            close = '}' if tok == '{' else ']'
            nxt = next_sig(pos)
            prev = out[-1][-1:] if out else ''
            if tok == '{' and (prev.isalnum() or prev in ')]_$'):
                pend = True                            # if(a) {  /  a {
            if nxt is not None and nxt.group() == close:   # empty block / list
                emit(tok + close)
                brackets.pop()                     # the close is consumed here
                pos = nxt.end()
                continue
            emit(tok)
            stack.append(tok)
            ind += 1
            nl()
        elif tok == '}' or (tok == ']' and lang == 'json'):
            if stack:
                stack.pop()
            ind = max(0, ind - 1)
            nl()
            emit(tok)
            nxt = next_sig(pos)
            if nxt is None:
                continue
            w = nxt.group()
            if lang == 'js' and w in _SYN_PB_JOIN:
                pend = True                            # } else / } catch …
            elif w[:1] not in (')', ';', ',', '.', ']', '}', ':'):
                nl()
        elif tok in '([':
            paren += 1
            emit(tok)
        elif tok in ')]':
            paren = max(0, paren - 1)
            emit(tok)
        elif tok == ';':
            emit(tok)
            if paren == 0:
                nl()
            else:
                pend = True
        elif tok == ',':
            emit(tok)
            if paren == 0 and stack and lang != 'css' and \
                    (lang == 'json' or stack[-1] == '{'):
                nl()
            else:
                pend = True
        elif tok == ':':
            emit(tok)
            pend = lang == 'json'      # CSS: no space (a:hover ≠ a: hover)
        else:
            emit(tok)
    if brackets:
        raise _SynBroken('unclosed ' + brackets[-1])
    return ''.join(out).strip('\n') + ('\n' if text.endswith('\n') else '')


_SYN_PM_TOK = re.compile(
    r'(?P<comment><!--.*?(?:-->|\Z))|(?P<cdata><!\[CDATA\[.*?(?:\]\]>|\Z))'
    r'|(?P<decl><[!?](?:"[^"]*"|\'[^\']*\'|[^>])*>?)'
    r'|(?P<tag></?[A-Za-z_][\w:.-]*(?:"[^"]*"|\'[^\']*\'|[^\'">])*>?)'
    r'|(?P<text>[^<]+|<)', re.S)
_SYN_PM_NAME = re.compile(r'</?([A-Za-z_][\w:.-]*)')
_SYN_PM_VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
                'link', 'meta', 'param', 'source', 'track', 'wbr', 'keygen'}
_SYN_PM_INLINE = {'a', 'abbr', 'b', 'bdi', 'bdo', 'br', 'cite', 'code', 'data',
                  'dfn', 'em', 'i', 'kbd', 'mark', 'q', 's', 'samp', 'small',
                  'span', 'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr',
                  'img', 'label', 'abbr', 'font', 'tt', 'big'}
_SYN_PM_RAW = {'script', 'style'}
_SYN_PM_VERBATIM = {'pre', 'textarea', 'xmp', 'plaintext'}
_SYN_PM_AUTOCLOSE = {'li': {'li'}, 'p': {'p'}, 'dt': {'dt', 'dd'},
                     'dd': {'dt', 'dd'}, 'tr': {'tr', 'td', 'th'},
                     'td': {'td', 'th'}, 'th': {'td', 'th'}, 'option': {'option'}}


def _syn_pretty_markup(text, html=True):
    """HTML / XML re-indenter (whitespace only). In HTML, inline elements and
    text share a line; <script>/<style> content is formatted as JS / CSS;
    <pre>/<textarea> are copied verbatim."""
    out, stack = [], []           # stack of open block element names
    line = []                     # pieces of the current output line
    low = text.lower() if html else text

    def depth():
        return len(stack)

    def flush():
        if line:
            s = ''.join(line).strip()
            if s:
                out.append(_SYN_PRETTY_IND * depth() + s)
            line.clear()

    pos, n = 0, len(text)
    while pos < n:
        m = _SYN_PM_TOK.match(text, pos)
        kind, tok = m.lastgroup, m.group()
        pos = m.end()
        if kind == 'text':
            # verbatim: whitespace inside text is content (only the ends of a
            # formatted line are trimmed, in flush())
            line.append(tok)
            continue
        if (kind == 'comment' and not tok.endswith('-->')) or \
                (kind == 'cdata' and not tok.endswith(']]>')) or \
                (kind in ('decl', 'tag') and not tok.endswith('>')):
            raise _SynBroken('unterminated ' + kind)
        if kind in ('comment', 'cdata', 'decl'):
            flush()
            out.append(_SYN_PRETTY_IND * depth() + tok)
            continue
        nm = _SYN_PM_NAME.match(tok)
        name = nm.group(1)
        key = name.lower() if html else name
        closing = tok.startswith('</')
        selfclose = tok.rstrip('>').endswith('/') or (html and key in _SYN_PM_VOID)
        inline = html and key in _SYN_PM_INLINE
        if closing:
            if inline:
                line.append(tok)
                continue
            if not html and (not stack or stack[-1] != key):
                raise _SynBroken('mismatched </%s>' % name)
            flush()
            if key in stack:
                while stack and stack[-1] != key:
                    stack.pop()
                stack.pop()
            out.append(_SYN_PRETTY_IND * depth() + tok)
            continue
        if inline:
            line.append(tok)
            continue
        flush()
        if html:
            closes = _SYN_PM_AUTOCLOSE.get(key)
            if closes and stack and stack[-1] in closes:
                stack.pop()
        if html and not selfclose and (key in _SYN_PM_RAW or key in _SYN_PM_VERBATIM):
            end = low.find('</' + key, pos)
            end = n if end < 0 else end
            inner = text[pos:end]
            out.append(_SYN_PRETTY_IND * depth() + tok)
            pos = end
            if key in _SYN_PM_VERBATIM:
                # verbatim, glued to its open AND close tags (no added space)
                cm = re.compile(r'</' + re.escape(key) + r'\s*>', re.I).match(
                    text, end)
                tail = cm.group() if cm else ''
                out[-1] += inner + tail
                pos = end + len(tail)
                continue
            body = inner.strip()
            if body:
                lang = 'css' if key == 'style' else 'js'
                if key == 'script':
                    t = re.search(r'\btype\s*=\s*["\']?([^"\'\s>]+)', tok, re.I)
                    t = (t.group(1).lower() if t else '')
                    if t and 'json' in t:
                        lang = 'json'
                    elif t and not any(x in t for x in ('javascript', 'module',
                                                         'ecmascript')):
                        lang = None
                fmt = _syn_pretty_braces(body, lang) if lang else None
                if fmt is None or _syn_squash(fmt) != _syn_squash(body):
                    fmt = body
                pad = _SYN_PRETTY_IND * (depth() + 1)
                out.extend(pad + ln if ln.strip() else '' for ln in fmt.split('\n'))
            continue
        # XML: <a>short text</a> stays on one line
        if not selfclose:
            mm = re.match(r'([^<]{0,120})(</' + re.escape(name) + r'\s*>)', text[pos:])
            if mm and '\n' not in mm.group(1).strip():
                out.append(_SYN_PRETTY_IND * depth() + tok + mm.group(1).strip()
                           + mm.group(2))
                pos += mm.end()
                continue
        out.append(_SYN_PRETTY_IND * depth() + tok)
        if not selfclose:
            stack.append(key)
    flush()
    if not html and stack:
        raise _SynBroken('unclosed <%s>' % stack[-1])
    return '\n'.join(out) + ('\n' if text.endswith('\n') else '')


def _syn_squash(s):
    return re.sub(r'\s+', '', s)


def pretty_format(text, lang):
    """`text` re-indented for display when `lang` is one of PRETTY_LANGS, else
    None. Whitespace-only by construction and verified: None whenever the
    formatter would change anything but whitespace, the input is broken
    (unbalanced brackets / XML elements, unterminated string, comment or tag,
    invalid JSON), the text is empty, or it is over PRETTY_MAX_CHARS. Strings / comments / <pre> keep their whitespace."""
    if lang not in PRETTY_LANGS or not text or len(text) > PRETTY_MAX_CHARS:
        return None
    try:
        if lang == 'json':
            json.loads(text)                     # broken JSON → shown as-is
        if lang in ('html', 'xml'):
            out = _syn_pretty_markup(text, html=(lang == 'html'))
        else:
            out = _syn_pretty_braces(text, lang)
    except Exception:                            # _SynBroken, bad JSON, …
        return None
    if _syn_squash(out) != _syn_squash(text):
        return None
    return out


# ─────────────────────────────────────────────
# HTML-entity decoding for display — with 'Pretty-print bodies' on, every body
# box shows &#39; / &#x27; / &amp; / &lt; … as the characters they stand for.
# Only complete, ';'-terminated references are decoded (so a form body such as
# `a=1&copy=2` is never touched), and never into control chars or U+FFFD. The
# spans let an EDITABLE box map the user's edits back onto the original text,
# so what is sent keeps the entities the user did not touch.
# ─────────────────────────────────────────────
import html as _syn_html

_SYN_ENTITY = re.compile(
    r'&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});')


def _syn_entity_ok(ch):
    return bool(ch) and not any(
        ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f or c == '�'
        or 0xd800 <= ord(c) <= 0xdfff for c in ch)


def entity_decode_map(text):
    """(decoded text, spans) — `text` with its HTML character references
    decoded. spans: sorted (shown_start, shown_end, src_start, src_end) per
    decoded reference. Text with nothing to decode → (text, [])."""
    if not text or '&' not in text:
        return text, []
    out, spans, last, shift = [], [], 0, 0
    for m in _SYN_ENTITY.finditer(text):
        ref = m.group(0)
        ch = _syn_html.unescape(ref)
        if ch == ref or not _syn_entity_ok(ch):
            continue
        out.append(text[last:m.start()])
        s = m.start() + shift
        out.append(ch)
        spans.append((s, s + len(ch), m.start(), m.end()))
        shift += len(ch) - len(ref)
        last = m.end()
    if not spans:
        return text, []
    out.append(text[last:])
    return ''.join(out), spans


def entity_decode(text):
    """`text` with its HTML character references decoded (entity_decode_map)."""
    return entity_decode_map(text)[0]


def entity_undecode_edit(src, shown, edited, spans):
    """Map an edit of the entity-DECODED display (`shown` → `edited`) back onto
    `src` (the text before decoding): every untouched stretch keeps its
    original form (&#39; stays &#39;), every char the user typed, pasted or
    replaced goes in verbatim. A decoded reference only partly kept by an edit
    contributes the chars still visible."""
    if edited == shown:
        return src
    if not spans:
        return edited
    import bisect as _bis
    import difflib as _dl
    n = min(len(shown), len(edited))
    pre = 0
    while pre < n and shown[pre] == edited[pre]:
        pre += 1
    suf = 0
    while suf < n - pre and shown[-1 - suf] == edited[-1 - suf]:
        suf += 1
    a1, a2, b1, b2 = pre, len(shown) - suf, pre, len(edited) - suf
    if (a2 - a1) + (b2 - b1) <= 20000:
        sm = _dl.SequenceMatcher(None, shown[a1:a2], edited[b1:b2],
                                 autojunk=False)
        ops = [(a1 + i1, a1 + i2, b1 + j1, b1 + j2)
               for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != 'equal']
    else:
        ops = [(a1, a2, b1, b2)]
    s_starts = [s[0] for s in spans]

    def emit(a, b):
        """shown[a:b] (unchanged) in its original form."""
        parts, pos = [], a
        k = max(_bis.bisect_right(s_starts, a) - 1, 0)
        while pos < b:
            while k < len(spans) and spans[k][1] <= pos:
                k += 1
            if k < len(spans) and spans[k][0] < b:
                ss, se, ps, pe = spans[k]
                if ss > pos:                        # plain chars before it
                    parts.append(src[ps - (ss - pos):ps])
                    pos = ss
                if pos == ss and se <= b:           # the whole reference
                    parts.append(src[ps:pe])
                else:                               # only part of it kept
                    parts.append(shown[pos:min(se, b)])
                pos = min(se, b)
                k += 1
            else:                                   # plain chars to b
                if k > 0 and spans[k - 1][1] <= pos:
                    _ss, se, _ps, pe = spans[k - 1]
                    off = pe - se
                else:
                    off = 0
                parts.append(src[pos + off:b + off])
                pos = b
        return ''.join(parts)

    out, last = [], 0
    for i1, i2, j1, j2 in ops:
        out.append(emit(last, i1))
        out.append(edited[j1:j2])
        last = i2
    out.append(emit(last, len(shown)))
    return ''.join(out)
