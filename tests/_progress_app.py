"""Shared harness for the threaded import/export ops (import_har, export_har,
_load_json, _save_json[_all]): they now run on a worker thread, marshal UI work
through app.ui_call / app._ui_sync, and report into a ProgressPopup.

wire(app)          gives a fake/stub app the real Tk root + ui queue the ops need
pump_until(app, c) drains app._ui_queue on THIS (Tk) thread + root.update(),
                   like app._drain_ui_queue, until c() is true
capture_popups()   context manager: records every ProgressPopup the ops create
                   (real widget, just tracked)"""
import contextlib
import inspect
import queue
import time
import types
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import root as _tk_root

ROOT = _tk_root()


# The real app helpers the threaded ops call back into; bound onto a fake app
# when it doesn't define its own.
_HELPERS = ('_ui_sync', '_apply_import_batch', '_load_json_reset',
            '_load_json_apply_tail', '_saved_what', '_op_warn')


def wire(app):
    for name in _HELPERS:
        if not hasattr(app, name) and hasattr(R.app, name):
            raw = inspect.getattr_static(R.app, name)
            setattr(app, name, getattr(R.app, name)
                    if isinstance(raw, staticmethod)
                    else types.MethodType(getattr(R.app, name), app))
    app.root = ROOT
    app._ui_queue = queue.Queue()
    app.ui_call = app._ui_queue.put
    app._shutting_down = False
    return app


def pump_until(app, cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        while True:
            try:
                fn = app._ui_queue.get_nowait()
            except queue.Empty:
                break
            fn()
        ROOT.update()
        if cond():
            return True
        time.sleep(0.01)
    return cond()


@contextlib.contextmanager
def capture_popups():
    made = []
    real = R.ProgressPopup

    class Tracked(real):
        def __init__(self, *a, **k):
            self.advances = []          # (msg, advance) for every log() call
            super().__init__(*a, **k)
            made.append(self)

        def log(self, msg, advance=1, tag=None):
            self.advances.append((str(msg), advance))
            return super().log(msg, advance, tag)
    with unittest.mock.patch.object(R, 'ProgressPopup', Tracked):
        try:
            yield made
        finally:
            for p in made:
                p.close()


def done(popups):
    """All created popups are finished AND closed (the popup always auto-closes
    shortly after finish/fail; a failure is closed via app._op_warn)."""
    return bool(popups) and all(getattr(p, '_closed', False) for p in popups)
