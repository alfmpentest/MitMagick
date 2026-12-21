"""One shared, withdrawn Tk root for every widget test module in the process.

Two `tk.Tk()` interpreters in one process break things quietly: images and
Variables created without a master go to `tkinter._default_root` (the first
interpreter), so e.g. GraphPanel's tree icons don't exist in a second root and
every Treeview insert fails (silently swallowed). Always get the root here:

    from _tk import tk, root, settle
    _root = root()          # None when there is no display

`settle()` drops Tk garbage on the MAIN thread: a GC pass that happens to run
on a proxy/HTTP worker thread and finalizes a leftover PhotoImage/Variable
blocks (PhotoImage.__del__ calls into Tcl off the main thread). Call it from
tearDown after destroying widgets.
"""
import _display  # noqa: F401  (first: keeps windows off the real screen)
import gc

try:
    import tkinter as tk
except Exception:              # pragma: no cover
    tk = None

_ROOT = None


def root():
    global _ROOT
    if _ROOT is None and tk is not None:
        try:
            _ROOT = tk._default_root or tk.Tk()
            _ROOT.withdraw()
        except Exception:      # no display
            _ROOT = None
    return _ROOT


def settle():
    """Collect garbage (Tk images/Variables included) on the calling — main —
    thread and let Tk process the resulting deletes."""
    gc.collect()
    if _ROOT is not None:
        try:
            _ROOT.update_idletasks()
        except Exception:
            pass


# ── guard: widget tests must never write the user's real settings file ──
import os as _os

_USER_SETTINGS = _os.path.expanduser('~/.mitmagick/settings.json')


def settings_stamp():
    try:
        st = _os.stat(_USER_SETTINGS)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None
