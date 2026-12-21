"""Headless harness for the browser-launch / CA-trust flow (Firefox on WSL).

Scaffolding only: it fakes the environment and records what the app does, so
tests can assert on argv/env once the expected behaviour is agreed. Nothing is
launched and no trust store is touched (except `RealNssDb`, which only creates
a throwaway NSS db in a temp dir when NSS certutil is installed).

    from _browser_harness import BrowserLaunchHarness

    class FirefoxWsl(BrowserLaunchHarness, unittest.TestCase):
        def test_x(self):
            self.set_wsl(distro="Ubuntu-24.04", display=":0", wayland="wayland-0")
            self.app._launch_firefox("https://example.test", 8123)
            launch = self.launches[-1]      # Launch(argv, env, kwargs)
            ...
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick

App = mitmagick.app

# Real kernel strings, for /proc/version fakes.
PROC_VERSION_WSL2 = ("Linux version 6.18.33.2-microsoft-standard-WSL2 (root@f1bbfb02316b) "
                     "(gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.41) #1 SMP")
PROC_VERSION_WSL1 = "Linux version 4.4.0-22621-Microsoft (Microsoft@Microsoft.com) (gcc 5.4.0) #1"
PROC_VERSION_NATIVE = "Linux version 6.8.0-45-generic (buildd@lcy02-amd64-075) (gcc 13.2.0) #45"

# Env vars the launch path may read; all are cleared per test, then set explicitly.
GUI_ENV_KEYS = ("WSL_DISTRO_NAME", "WSL_INTEROP", "WSLENV", "DISPLAY",
                "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "PULSE_SERVER",
                "MOZ_ENABLE_WAYLAND", "MOZ_DISABLE_CONTENT_SANDBOX",
                "SNAP", "SNAP_NAME", "XCURSOR_THEME", "XCURSOR_SIZE", "XCURSOR_PATH")

Launch = namedtuple("Launch", "argv env kwargs")


def argv_of(call):
    a = call.args[0] if call.args else call.kwargs.get("args")
    return [str(x) for x in (a if isinstance(a, (list, tuple)) else [a])]


class FakeProc:
    """Stand-in for a Popen result. `returncode=None` = still running; an int
    simulates the browser dying right away (e.g. no display)."""

    def __init__(self, argv, returncode=None, stderr=b""):
        self.args = argv
        self.pid = 4242
        self.returncode = returncode
        self._stderr = stderr

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return self.returncode

    def communicate(self, input=None, timeout=None):
        return b"", self._stderr

    def kill(self):
        self.returncode = -9

    terminate = kill


class BrowserLaunchHarness:
    """Mixin for unittest.TestCase. Per test it provides:
      self.tmp        temp dir standing in for SETTINGS_DIR (~/.mitmagick)
      self.ca         a dummy CA cert at PROXY_CA_CERT
      self.profile    tmp/browser-profile
      self.which      {tool: path}, which is what shutil.which sees (edit freely)
      self.rc         {tool basename: returncode} for subprocess.run (default 0)
      self.runs       argv list of every subprocess.run
      self.launches   Launch(argv, env, kwargs) for every subprocess.Popen;
                      env is the explicit env= or, if none, a snapshot of os.environ
      self.popen_rc   returncode the next FakeProc reports (None = alive)
      self.popen_exc  exception Popen raises (e.g. FileNotFoundError)
      self.app        an App without Tk (_status is recorded in self.status)
      self.warnings / self.infos   messagebox.showwarning / showinfo mocks
    """

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="mitmagick-browser-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ca = self.tmp / "ca" / "mitmagick-ca.crt"
        self.ca.parent.mkdir()
        self.ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        self.sys_dst = self.tmp / "sys" / "mitmagick-ca.crt"
        self.profile = self.tmp / "browser-profile"
        self.which = {"firefox": "/usr/bin/firefox", "certutil": "/usr/bin/certutil",
                      "sudo": "/usr/bin/sudo", "pkexec": "/usr/bin/pkexec"}
        self.rc = {}
        self.runs = []
        self.launches = []
        self.popen_rc = None
        self.popen_exc = None
        self.proc_version = PROC_VERSION_NATIVE

        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in GUI_ENV_KEYS:
            os.environ.pop(k, None)

        patches = [
            mock.patch.object(mitmagick, "SETTINGS_DIR", self.tmp),
            mock.patch.object(mitmagick, "PROXY_CA_CERT", self.ca),
            mock.patch.object(mitmagick, "PROXY_CA_SYS_DST", self.sys_dst),
            mock.patch.object(mitmagick.shutil, "which",
                              side_effect=lambda n, *a, **k: self.which.get(n)),
            mock.patch.object(mitmagick.subprocess, "run", side_effect=self._fake_run),
            mock.patch.object(mitmagick.subprocess, "Popen", side_effect=self._fake_popen),
            mock.patch.object(mitmagick.sys, "platform", "linux"),
            mock.patch.object(mitmagick.messagebox, "showwarning"),
            mock.patch.object(mitmagick.messagebox, "showinfo"),
            mock.patch.object(mitmagick.Path, "read_text", self._fake_read_text()),
        ]
        self.mocks = {}
        for p in patches:
            self.mocks[p.attribute] = p.start()
            self.addCleanup(p.stop)
        self._patch_open()
        self.warnings = self.mocks["showwarning"]
        self.infos = self.mocks["showinfo"]

        self.app = App.__new__(App)          # no Tk; just the methods
        self.status = []
        self.app._status = self.status.append
        self.app.root = None

    # ── environment ──────────────────────────────────────────────────
    def set_wsl(self, distro="Ubuntu-24.04", display=":0", wayland="wayland-0",
                version=PROC_VERSION_WSL2, interop=True):
        """WSL2 + WSLg as it looks on the user's box. Pass display=None /
        wayland=None to simulate WSLg missing."""
        self.proc_version = version
        if distro:
            os.environ["WSL_DISTRO_NAME"] = distro
        if interop:
            os.environ["WSL_INTEROP"] = "/run/WSL/1_interop"
        if display:
            os.environ["DISPLAY"] = display
        if wayland:
            os.environ["WAYLAND_DISPLAY"] = wayland
            os.environ["XDG_RUNTIME_DIR"] = "/run/user/1000"

    def set_native_linux(self, display=":0"):
        self.proc_version = PROC_VERSION_NATIVE
        if display:
            os.environ["DISPLAY"] = display

    def set_snap_firefox(self):
        """Ubuntu's `firefox` is a snap wrapper; a snap can't read hidden dirs
        in $HOME (like ~/.mitmagick) and keeps its own NSS db."""
        self.which["firefox"] = "/snap/bin/firefox"

    # ── fakes ────────────────────────────────────────────────────────
    def _fake_run(self, *a, **kw):
        argv = argv_of(mock.call(*a, **kw))
        self.runs.append(argv)
        tool = argv[0].rsplit("/", 1)[-1]
        return mock.Mock(returncode=self.rc.get(tool, 0), stdout=b"", stderr=b"")

    def _fake_popen(self, *a, **kw):
        argv = argv_of(mock.call(*a, **kw))
        env = dict(kw["env"]) if kw.get("env") is not None else dict(os.environ)
        self.launches.append(Launch(argv, env, {k: v for k, v in kw.items() if k != "env"}))
        if self.popen_exc is not None:
            raise self.popen_exc
        return FakeProc(argv, returncode=self.popen_rc)

    def _fake_read_text(self):
        real = Path.read_text
        harness = self

        def read_text(path, *a, **kw):
            if str(path) == "/proc/version":
                return harness.proc_version
            return real(path, *a, **kw)
        return read_text

    def _patch_open(self):
        import builtins
        real_open = builtins.open
        harness = self

        def fake_open(file, *a, **kw):
            if str(file) == "/proc/version":
                import io
                mode = a[0] if a else kw.get("mode", "r")
                data = harness.proc_version
                return io.BytesIO(data.encode()) if "b" in mode else io.StringIO(data)
            return real_open(file, *a, **kw)
        p = mock.patch("builtins.open", fake_open)
        p.start()
        self.addCleanup(p.stop)

    # ── convenience ──────────────────────────────────────────────────
    def tools_run(self):
        return [argv[0].rsplit("/", 1)[-1] for argv in self.runs]

    def user_js(self):
        return (self.profile / "user.js").read_text()

    def warning_text(self):
        args = self.warnings.call_args
        if args is None:
            return ""
        return " ".join(str(x) for x in list(args.args) + list(args.kwargs.values()))


class RealNssDb:
    """A throwaway NSS db driven by the REAL certutil, to check the import argv
    actually works (no browser involved). Use with `skip_unless_nss()`, and NOT
    inside a BrowserLaunchHarness test (that mocks subprocess/shutil.which)."""

    def __init__(self):
        self.certutil = shutil.which("certutil")
        self.dir = Path(tempfile.mkdtemp(prefix="mitmagick-nss-"))
        subprocess.run([self.certutil, "-N", "--empty-password", "-d", f"sql:{self.dir}"],
                       check=True, capture_output=True, timeout=15)

    def nicknames(self):
        r = subprocess.run([self.certutil, "-L", "-d", f"sql:{self.dir}"],
                           capture_output=True, text=True, timeout=15)
        return r.stdout

    def cleanup(self):
        shutil.rmtree(self.dir, True)


def skip_unless_nss():
    return unittest.skipUnless(shutil.which("certutil"),
                               "NSS certutil not installed (apt install libnss3-tools)")
