"""Keep test windows off the user's screen.

Imported first by _bootstrap.py and _tk.py, so it runs before any Tk root (or
child process) exists. It starts a private, invisible X server (Xvfb) and points
DISPLAY at it; WAYLAND_DISPLAY is dropped so nothing a test starts can reach the
real desktop through Wayland either. Every window the suite opens — dialogs,
deiconified popups, the splash — lands there instead of on the user's monitors.

Two monitors are simulated (1920x1080 + 1366x768 side by side, as one 3286x1080
screen), so multi-monitor placement can be exercised.

Set MITMAGICK_TEST_REAL_DISPLAY=1 to run on the real display on purpose (e.g. to
watch a test). Without Xvfb installed (apt install xvfb) the tests run with no
display at all, and the widget tests skip themselves instead of showing windows.
"""
import atexit
import os
import shutil
import subprocess
import time

SCREEN = '3286x1080x24'


def _free_display() -> int:
    """A display number from 90 up that nothing listens on (abstract or file
    socket), so the user's own display (:0 on WSLg) is never shadowed."""
    try:
        with open('/proc/net/unix', encoding='ascii', errors='ignore') as f:
            used = f.read()
    except OSError:
        used = ''
    for n in range(90, 200):
        if (f'/tmp/.X11-unix/X{n}\n' not in used
                and not os.path.exists(f'/tmp/.X11-unix/X{n}')
                and not os.path.exists(f'/tmp/.X{n}-lock')):
            return n
    return 199


def _start():
    if os.environ.get('MITMAGICK_TEST_REAL_DISPLAY') == '1':
        return
    if os.environ.get('MITMAGICK_TEST_XVFB'):          # already set up (this process
        return                                         # or a parent test run)
    os.environ.pop('WAYLAND_DISPLAY', None)
    xvfb = shutil.which('Xvfb')
    if not xvfb:
        os.environ.pop('DISPLAY', None)                # never the real screen
        return
    n = _free_display()
    r, w = os.pipe()
    # -displayfd: Xvfb writes the display number to the pipe once it is ready.
    # Abstract socket only (-nolisten unix): on WSLg /tmp/.X11-unix is a
    # read-only mount, so Xvfb can't create its socket file there.
    proc = subprocess.Popen([xvfb, f':{n}', '-displayfd', str(w), '-screen', '0', SCREEN,
                             '-nolisten', 'tcp', '-nolisten', 'unix'], pass_fds=(w,),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.close(w)
    num = b''
    deadline = time.time() + 10
    while time.time() < deadline:
        ch = os.read(r, 1)
        if not ch or ch == b'\n':
            break
        num += ch
    os.close(r)
    if not num.strip().isdigit():
        proc.kill()
        os.environ.pop('DISPLAY', None)
        return
    os.environ['DISPLAY'] = ':' + num.decode().strip()
    os.environ['MITMAGICK_TEST_XVFB'] = os.environ['DISPLAY']

    def _stop():
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()
    atexit.register(_stop)


_start()
