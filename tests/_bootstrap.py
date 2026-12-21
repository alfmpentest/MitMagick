"""Put the repo root on sys.path so `import mitmagick` works no matter what the
current directory is when the tests run. Import this first in every test module:

    from _bootstrap import mitmagick

Per the agreed resolution of blocker Q-IMP-1, `import mitmagick` must stay
side-effect-free (no Tk root, no network, no mainloop at import). If that ever
regresses, importing this module is where it will first blow up.

It also sandboxes the two things tests used to write into the REAL user-data
dir: popup geometry (every dialog saves its size on close → popups.json, and
the flush mkdirs SETTINGS_DIR) and the proxy CA (ProxyCA().available() mints
ca/mitmagick-ca.*). Writing either creates the user's real ~/.mitmagick — a
test run must never leave a CA or test state in the user's data dir. Both now
land in a per-process temp dir. SETTINGS_DIR itself is NOT patched (tests
assert its real value).
"""
import _display  # noqa: F401  (first: keeps windows off the real screen)
import atexit
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

# Sandbox the verbose debug log into a temp dir BEFORE importing mitmagick: its
# DBG singleton reads MITMAGICK_LOG_DIR once, at construction (import time). Left
# unset it would write ~/.mitmagick/logs/ and trip the real-data-dir tripwire.
_LOG_DIR = tempfile.mkdtemp(prefix='mitmagick-tests-log-')
os.environ.setdefault('MITMAGICK_LOG_DIR', _LOG_DIR)
atexit.register(shutil.rmtree, _LOG_DIR, True)

import mitmagick  # noqa: E402  (path must be set first)

TEST_DATA_DIR = Path(tempfile.mkdtemp(prefix='mitmagick-tests-'))
atexit.register(shutil.rmtree, TEST_DATA_DIR, True)


def _sandbox_user_data(ns, base):
    ns._POPUP_GEOM_FILE = base / 'popups.json'

    def _popup_geom_flush():
        """Test stand-in: same as the app's, but never mkdirs SETTINGS_DIR."""
        try:
            base.mkdir(parents=True, exist_ok=True)
            ns._POPUP_GEOM_FILE.write_text(json.dumps(ns._popup_geom_store()))
        except Exception:
            pass
    ns._popup_geom_flush = _popup_geom_flush
    ca = base / 'ca'
    ns.PROXY_CA_DIR = ca
    ns.PROXY_CA_CERT = ca / 'mitmagick-ca.crt'
    ns.PROXY_CA_KEY = ca / 'mitmagick-ca.key'


_sandbox_user_data(mitmagick, TEST_DATA_DIR)

# Tripwire: a test run must never create the real data dir (see above). Shout
# at exit if one did, so it is noticed before the user's first launch.
_REAL_DATA_DIR = Path.home() / '.mitmagick'
_REAL_DATA_DIR_EXISTED = _REAL_DATA_DIR.exists()


def _check_real_data_dir():
    if not _REAL_DATA_DIR_EXISTED and _REAL_DATA_DIR.exists():
        sys.stderr.write(
            '\n!!! TEST RUN CREATED %s — tests must never write the user\'s '
            'data dir. Find the test that writes it; do not ship. !!!\n'
            % _REAL_DATA_DIR)


atexit.register(_check_real_data_dir)

__all__ = ["mitmagick", "TEST_DATA_DIR"]
