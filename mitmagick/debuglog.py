# ── mitmagick/debuglog.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order).
#
# PURE (stdlib only, no Tk import, no names from other package files): loaded
# EARLY (right after logstyle) so every later file can log through it. It must
# never raise into its caller — a logging failure is itself swallowed and
# recorded, so instrumenting the app can never change the app's behaviour.
"""The verbose diagnostic channel behind the readable session log.

MitMagick has two log surfaces, on purpose:

* the **session log** — short, human-readable, coloured by kind — shown in the
  status bar and Settings ▸ Logs, written through ``app._status`` /
  ``logstyle.py``. It answers *"what is happening?"* at a glance.
* the **debug log** (this module) — the *"everything"* channel. Every operation
  attempted, its parameters, its outcome (success / failure / skipped), timings,
  and — crucially — every exception a ``try/except`` chooses to swallow. It is
  written to a dated file under ``~/.mitmagick/logs/`` and kept in an in-memory
  ring buffer so the UI (Settings ▸ Logs ▸ Verbose) can show it live.

Every subsystem calls the module-level helpers from any thread:

    dbg('relaying request', cat='proxy', method=m, url=u)      # DEBUG
    dbg_info('proxy listening on :8080', cat='proxy')          # INFO
    dbg_ok('scan complete', cat='scan', nodes=42)              # OK (success)
    dbg_warn('out of scope, blocked', cat='proxy', url=u)      # WARN
    dbg_err('bind failed', cat='proxy', port=8080, err=e)      # ERR
    try: ...
    except Exception: dbg_exc('relay failed', cat='proxy', url=u)  # ERR + traceback

``dbg_exc`` is for ``except`` blocks: call it instead of letting an error vanish.
It records the full traceback and the live exception, then returns, so the
``except`` keeps doing exactly what it did before (usually swallow / fall back).
Every helper accepts free-form ``key=value`` fields; they are appended to the
line as ``key=value`` so a line stays greppable.
"""
import atexit as _dl_atexit
import collections as _dl_collections
import os as _dl_os
import pathlib as _dl_pathlib
import sys as _dl_sys
import threading as _dl_threading
import time as _dl_time
import traceback as _dl_traceback
from datetime import datetime as _dl_datetime

# Where the files live. Computed from $HOME directly (not SETTINGS_DIR, which is
# defined in settings.py — loaded AFTER this module), so there is no load-order
# coupling. Env override for tests / headless runs.
_DL_DIR = _dl_pathlib.Path(
    _dl_os.environ.get('MITMAGICK_LOG_DIR')
    or (_dl_pathlib.Path.home() / '.mitmagick' / 'logs'))

# A line's level. 'ok' is a successful outcome; it maps onto logstyle's 'ok'
# colour when such a line is mirrored to the session log.
DEBUG_LEVELS = ('DEBUG', 'INFO', 'OK', 'WARN', 'ERR')

# Levels at or above this are written; below it are dropped. Overridable from
# the environment (MITMAGICK_LOG_LEVEL=DEBUG|INFO|OK|WARN|ERR). Default DEBUG —
# the whole point of this channel is to keep everything.
_DL_LEVEL_RANK = {name: i for i, name in enumerate(DEBUG_LEVELS)}


def _dl_fmt_fields(fields):
    """Render ``**fields`` as a trailing ``key=value`` string (space-joined).

    Each value is coerced to a short, single-line, greppable token: an
    exception becomes ``Type: message``; everything else is ``str()`` with
    newlines/tabs flattened and over-long values clipped. Never raises."""
    if not fields:
        return ''
    parts = []
    for key, val in fields.items():
        try:
            if isinstance(val, BaseException):
                text = f'{type(val).__name__}: {val}'
            else:
                text = str(val)
            text = text.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')
            text = ' '.join(text.split())
            if len(text) > 500:
                text = text[:497] + '…'
        except Exception:
            text = '<unprintable>'
        parts.append(f'{key}={text}')
    return '  ' + '  '.join(parts) if parts else ''


class _DebugLog:
    """The one verbose log sink. Thread-safe; append-only; self-healing.

    Writes each line to the current dated file AND to an in-memory ring buffer
    (so the UI can show recent history without reading the file). Any failure to
    open or write the file is itself swallowed and noted in the ring, so a
    read-only or missing log directory degrades to ring-only logging instead of
    breaking the app. Rotation is by calendar day (a new file per day) with a
    simple cap on how many day-files are kept."""

    KEEP_DAYS = 14          # day-files older than this are pruned on open
    RING_MAX = 8000         # lines kept in memory for the UI

    def __init__(self, directory=_DL_DIR, min_level='DEBUG'):
        self.dir = _dl_pathlib.Path(directory)
        self.min_rank = _DL_LEVEL_RANK.get(
            str(_dl_os.environ.get('MITMAGICK_LOG_LEVEL', min_level)).upper(),
            _DL_LEVEL_RANK['DEBUG'])
        self.enabled = _dl_os.environ.get('MITMAGICK_LOG_OFF') not in (
            '1', 'true', 'yes')
        self._lock = _dl_threading.RLock()
        self._ring = _dl_collections.deque(maxlen=self.RING_MAX)
        self._fh = None
        self._fh_day = None
        self._path = None
        self._fail_noted = False

    # ── file handling ────────────────────────────────────────────────
    def _today(self):
        return _dl_datetime.now().strftime('%Y%m%d')

    def _ensure_file(self):
        """(Re)open today's file if needed. Returns the handle or None. Rolls
        over at midnight and prunes old day-files on the first open of a day."""
        day = self._today()
        if self._fh is not None and self._fh_day == day:
            return self._fh
        # Day changed (or first open): close yesterday, open today.
        try:
            if self._fh is not None:
                self._fh.close()
        except Exception:
            pass
        self._fh = None
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            self._path = self.dir / f'mitmagick-{day}.log'
            self._fh = open(self._path, 'a', encoding='utf-8', buffering=1)
            self._fh_day = day
            self._prune()
        except Exception as exc:          # read-only dir, no HOME, …
            if not self._fail_noted:
                self._ring.append(
                    f'[{_dl_datetime.now():%H:%M:%S}] WARN  [debuglog] '
                    f'file logging unavailable  dir={self.dir}  '
                    f'err={type(exc).__name__}: {exc}')
                self._fail_noted = True
            self._fh = None
        return self._fh

    def _prune(self):
        """Delete day-files older than KEEP_DAYS. Best-effort, never raises."""
        try:
            files = sorted(self.dir.glob('mitmagick-*.log'))
            for old in files[:-self.KEEP_DAYS] if len(files) > self.KEEP_DAYS \
                    else []:
                try:
                    old.unlink()
                except Exception:
                    pass
        except Exception:
            pass

    # ── the write path ───────────────────────────────────────────────
    def write(self, level, msg, cat='', fields=None, exc_info=False):
        """Record one line. ``exc_info`` appends the current exception's full
        traceback as continuation lines (for ``dbg_exc``). Never raises."""
        try:
            level = (level or 'DEBUG').upper()
            if not self.enabled:
                return
            if _DL_LEVEL_RANK.get(level, 0) < self.min_rank:
                return
            now = _dl_datetime.now()
            head = f'[{now:%H:%M:%S.}{now.microsecond // 1000:03d}]'
            catpart = f' [{cat}]' if cat else ''
            body = f'{level:<4}{catpart} {msg}{_dl_fmt_fields(fields or {})}'
            line = f'{head} {body}'
            tb = ''
            if exc_info:
                etype, evalue, _etb = _dl_sys.exc_info()
                if etype is not None:
                    tb = _dl_traceback.format_exc().rstrip('\n')
            with self._lock:
                self._ring.append(line)
                if tb:
                    for tbline in tb.split('\n'):
                        self._ring.append(tbline)
                fh = self._ensure_file()
                if fh is not None:
                    fh.write(line + '\n')
                    if tb:
                        fh.write(tb + '\n')
        except Exception:
            # Logging must never break a caller — drop the line silently.
            pass

    # ── readers for the UI ───────────────────────────────────────────
    def text(self, limit=None):
        """The ring buffer as one string (oldest first); last ``limit`` lines
        if given."""
        with self._lock:
            lines = list(self._ring)
        if limit is not None and limit > 0:
            lines = lines[-limit:]
        return '\n'.join(lines)

    def path(self):
        """Path to today's file (opening it if needed), or None if unavailable."""
        with self._lock:
            self._ensure_file()
            return str(self._path) if self._fh is not None else None

    def clear(self):
        """Empty the in-memory ring (the files on disk are left intact)."""
        with self._lock:
            self._ring.clear()

    def close(self):
        """Close the open file handle (registered via atexit). Never raises."""
        with self._lock:
            try:
                if self._fh is not None:
                    self._fh.close()
            except Exception:
                pass
            self._fh = None
            self._fh_day = None

    def banner(self, text):
        """Write a visible session-separator banner (always, ignoring level)."""
        bar = '═' * 60
        self.write('INFO', bar, cat='session')
        self.write('INFO', text, cat='session')
        self.write('INFO', bar, cat='session')


# The process-wide singleton every helper writes to.
DBG = _DebugLog()
_dl_atexit.register(DBG.close)          # flush/close the file cleanly at exit


# ── module-level helpers (the public API every file uses) ─────────────
def dbg(msg, cat='', **fields):
    """Record a DEBUG line (fine-grained operational detail)."""
    DBG.write('DEBUG', msg, cat=cat, fields=fields)


def dbg_info(msg, cat='', **fields):
    """Record an INFO line (a normal, noteworthy operation)."""
    DBG.write('INFO', msg, cat=cat, fields=fields)


def dbg_ok(msg, cat='', **fields):
    """Record an OK line (an operation that succeeded / completed)."""
    DBG.write('OK', msg, cat=cat, fields=fields)


def dbg_warn(msg, cat='', **fields):
    """Record a WARN line (skipped / missing / blocked / retried)."""
    DBG.write('WARN', msg, cat=cat, fields=fields)


def dbg_err(msg, cat='', **fields):
    """Record an ERR line (a failure). Pass ``err=<exception>`` for the cause."""
    DBG.write('ERR', msg, cat=cat, fields=fields)


def dbg_exc(msg='', cat='', **fields):
    """Record an ERR line WITH the live exception's full traceback.

    Call it from inside an ``except`` block so an error the code swallows still
    leaves a complete trace in the debug log. Returns None and never raises, so
    the ``except`` keeps behaving exactly as before (it still swallows / falls
    back); only now the error is recorded."""
    etype, evalue, _tb = _dl_sys.exc_info()
    if evalue is not None and 'err' not in fields:
        fields['err'] = evalue
    DBG.write('ERR', msg or 'exception', cat=cat, fields=fields, exc_info=True)


def dbg_timer(msg, cat='', **fields):
    """Context manager / decorator timing a block, logging start and the
    elapsed time (and any exception) on exit.

        with dbg_timer('crawl', cat='scan', target=url):
            ...
    """
    return _DbgTimer(msg, cat, fields)


class _DbgTimer:
    def __init__(self, msg, cat, fields):
        self.msg, self.cat, self.fields = msg, cat, fields
        self.t0 = None

    def __enter__(self):
        self.t0 = _dl_time.monotonic()
        DBG.write('DEBUG', f'{self.msg}: start', cat=self.cat,
                  fields=self.fields)
        return self

    def __exit__(self, etype, evalue, tb):
        ms = int((_dl_time.monotonic() - (self.t0 or 0)) * 1000)
        fields = dict(self.fields, ms=ms)
        if etype is None:
            DBG.write('OK', f'{self.msg}: done', cat=self.cat, fields=fields)
        else:
            fields['err'] = evalue
            DBG.write('ERR', f'{self.msg}: failed', cat=self.cat,
                      fields=fields, exc_info=True)
        return False          # never suppress the exception


def debug_log_text(limit=None):
    """The verbose log (in-memory ring) as one string — for the UI."""
    return DBG.text(limit=limit)


def debug_log_path():
    """Path to today's verbose log file, or None if file logging is off."""
    return DBG.path()


def debug_log_clear():
    """Empty the in-memory verbose ring (files on disk are kept)."""
    DBG.clear()
