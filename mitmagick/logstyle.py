# ── mitmagick/logstyle.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order).
#
# PURE (stdlib only, no Tk import, no names from other files): the startup
# splash (mitmagick/splash.py) also loads this file by path, before the
# package exists, so its log uses the very same colouring.
"""Log-line colouring shared by every log view: the startup splash, Settings ▸
Logs and the main window's status line.

A log line is ``[HH:MM:SS]  message``. The timestamp is drawn dim (palette key
``log_ts``) and the message by its KIND: ``err`` (failures), ``warn`` (things
skipped, missing, blocked, stopped), ``ok`` (finished, ready, saved, loaded) or
``info`` (everything else, the style's normal text colour). Continuation lines
(no timestamp — a traceback, a wrapped message) take the kind of the line above.
Each style defines ``log_ts / log_ok / log_warn / log_err`` in style.py."""
import re as _ls_re

LOG_KINDS = ('err', 'warn', 'ok', 'info')

_LOG_TS_RE = _ls_re.compile(r'^\[\d{2}:\d{2}:\d{2}\]')

# First rule that matches wins, in this order (an error that says "done" is
# still an error). Word-boundaried, case-insensitive.
_LOG_RULES = (
    ('err', _ls_re.compile(
        r"\b(errors?|fail(ed|s|ure)?|exception|traceback|could ?not|cannot|"
        r"can't|unable|denied|refused|timed? ?out|unavailable|crash(ed)?|"
        r"invalid|hijacked|unreachable|ERR)\b|^\s*\w*Error\b", _ls_re.I)),
    ('warn', _ls_re.compile(
        r"\b(warn(ing)?s?|missing|disabled|skip(ped|ping)?|not (installed|"
        r"found|running|set)|unusable|blocked|withheld|out of scope|"
        r"deprecated|retry(ing)?|stopped|cancel+ed|aborted|no match(es)?|"
        r"must be|ignored|changed to|intercepted)\b", _ls_re.I)),
    ('ok', _ls_re.compile(
        r"\b(ready|done|complete[d]?|success(ful(ly)?)?|OK|listening|saved|"
        r"loaded|installed|imported|exported|connected|passed|finished|"
        r"applied|launched|created|added|open(ed)?)\b", _ls_re.I)),
)


def log_kind(message):
    """'err' / 'warn' / 'ok' / 'info' for a log message (timestamp optional)."""
    msg = _LOG_TS_RE.sub('', message or '', count=1)
    for kind, rx in _LOG_RULES:
        if rx.search(msg):
            return kind
    return 'info'


def log_line_kinds(lines):
    """Yield (line, ts_len, kind) for each line: `ts_len` is the length of its
    leading timestamp (0 for a continuation line, which inherits the kind of
    the line above)."""
    kind = 'info'
    for line in lines:
        m = _LOG_TS_RE.match(line)
        if m:
            kind = log_kind(line)
            yield line, m.end(), kind
        else:
            yield line, 0, (kind if line.strip() else 'info')


def log_colors(palette):
    """{kind or 'ts': colour} from a style palette (C or a STYLES entry);
    'info' is the style's normal text colour."""
    fg = palette.get('black', '#000000')
    return {'ts': palette.get('log_ts', fg), 'ok': palette.get('log_ok', fg),
            'warn': palette.get('log_warn', fg),
            'err': palette.get('log_err', fg), 'info': fg}


def log_tag_setup(txt, palette):
    """Configure the 'log_ts' / 'log_<kind>' tags on Text `txt`."""
    for key, colour in log_colors(palette).items():
        txt.tag_configure('log_' + key, foreground=colour)


def log_insert(txt, text, palette, index='end'):
    """Insert log `text` into Text `txt` at `index`, coloured per line (the
    widget must be writable; tags are (re)configured from `palette`)."""
    log_tag_setup(txt, palette)
    lines = text.split('\n')
    for i, (line, ts_len, kind) in enumerate(log_line_kinds(lines)):
        if ts_len:
            txt.insert(index, line[:ts_len], ('log_ts',))
        txt.insert(index, line[ts_len:], ('log_' + kind,))
        if i < len(lines) - 1:
            txt.insert(index, '\n')
