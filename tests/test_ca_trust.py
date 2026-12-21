"""Firefox CA trust for the proxy (Linux + WSL).

MitMagick opens Firefox in its OWN profile (~/.mitmagick/browser-profile), so a CA
imported into the user's everyday profile never applies there. The app must:
import the CA into that profile's NSS db (certutil, libnss3-tools); otherwise
rely on the system store (security.enterprise_roots.enabled) when the CA is
already there; otherwise try a non-interactive system install (sudo -n, then
pkexec); and only warn when all of that fails.

Everything external is mocked: no process is launched and no store is touched.
"""
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick

App = mitmagick.app

WHICH = {"certutil": "/usr/bin/certutil", "sudo": "/usr/bin/sudo",
         "pkexec": "/usr/bin/pkexec", "firefox": "/usr/bin/firefox"}


def _argv(call):
    a = call.args[0] if call.args else call.kwargs.get("args")
    return [str(x) for x in (a if isinstance(a, (list, tuple)) else [a])]


class CaTrust(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mitmagick-ca-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        ca = self.tmp / "ca" / "mitmagick-ca.crt"
        ca.parent.mkdir()
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        self.sys_dst = self.tmp / "sys" / "mitmagick-ca.crt"
        self.profile = self.tmp / "browser-profile"
        self.profile.mkdir()
        self.which = dict(WHICH)
        self.rc = {}                  # tool basename → return code (default 0)
        self.calls = []

        def fake_run(*a, **kw):
            c = mock.call(*a, **kw)
            self.calls.append(_argv(c))
            tool = _argv(c)[0].rsplit("/", 1)[-1]
            return mock.Mock(returncode=self.rc.get(tool, 0), stdout=b"", stderr=b"")

        patches = [
            mock.patch.object(mitmagick, "SETTINGS_DIR", self.tmp),
            mock.patch.object(mitmagick, "PROXY_CA_CERT", ca),
            mock.patch.object(mitmagick, "PROXY_CA_SYS_DST", self.sys_dst),
            mock.patch.object(mitmagick.shutil, "which",
                              side_effect=lambda n, *a, **k: self.which.get(n)),
            mock.patch.object(mitmagick.subprocess, "run", side_effect=fake_run),
            mock.patch.object(mitmagick.subprocess, "Popen"),
            mock.patch.object(mitmagick.sys, "platform", "linux"),
            mock.patch.object(mitmagick.messagebox, "showwarning"),
            mock.patch.object(mitmagick.messagebox, "showinfo"),
        ]
        self.mocks = {}
        for p in patches:
            self.mocks[p.attribute] = p.start()
            self.addCleanup(p.stop)
        self.app = App.__new__(App)          # no Tk; just the methods
        self.status = []
        self.app._status = self.status.append
        self.app.root = None

    def ensure(self):
        self.app._ensure_firefox_ca_trust(self.profile)

    @property
    def warned(self):
        return self.mocks["showwarning"].called

    def tools(self):
        return [c[0].rsplit("/", 1)[-1] for c in self.calls]

    def test_nss_import_into_mitmagick_profile(self):
        self.ensure()
        nss = [c for c in self.calls if c[0] == "/usr/bin/certutil"]
        self.assertEqual(len(nss), 1, self.calls)
        argv = nss[0]
        self.assertEqual(argv[1:4], ["-A", "-n", "MitMagick Proxy CA"])
        self.assertEqual(argv[argv.index("-d") + 1], "sql:%s" % self.profile)
        self.assertEqual(argv[argv.index("-i") + 1], str(mitmagick.PROXY_CA_CERT))
        self.assertIn("C,,", argv)
        self.assertFalse(self.warned)
        self.assertNotIn("sudo", self.tools(), "no sudo when NSS import works")

    def test_nss_fails_but_system_store_has_ca(self):
        self.rc["certutil"] = 255
        self.sys_dst.parent.mkdir()
        self.sys_dst.write_text("x")
        self.ensure()
        self.assertFalse(self.warned)
        self.assertNotIn("sudo", self.tools())
        self.assertNotIn("pkexec", self.tools())

    def test_no_certutil_installs_via_sudo_n(self):
        del self.which["certutil"]
        self.ensure()
        sudo = [c for c in self.calls if c[0].endswith("sudo")]
        self.assertTrue(sudo, self.calls)
        self.assertEqual(sudo[0][:2], ["sudo", "-n"],
                         "must be non-interactive (no hidden password prompt)")
        self.assertIn("update-ca-certificates", " ".join(sudo[0]))
        self.assertIn(str(self.sys_dst), " ".join(sudo[0]))
        self.assertFalse(self.warned)

    def test_sudo_needs_password_then_pkexec(self):
        del self.which["certutil"]
        self.rc["sudo"] = 1
        self.ensure()
        self.assertEqual([t for t in self.tools() if t in ("sudo", "pkexec")],
                         ["sudo", "pkexec"])
        self.assertFalse(self.warned)

    def test_warns_when_nothing_works(self):
        self.rc.update(certutil=255, sudo=1, pkexec=126)
        self.ensure()
        self.assertTrue(self.warned)
        args = self.mocks["showwarning"].call_args
        text = " ".join(str(a) for a in list(args.args) + list(args.kwargs.values()))
        self.assertIn(str(mitmagick.PROXY_CA_CERT), text, "user needs the CA path")
        self.assertTrue("libnss3-tools" in text or "certutil" in text, text)

    def test_warns_when_no_tools_at_all(self):
        self.which = {"firefox": "/usr/bin/firefox"}
        self.ensure()
        self.assertTrue(self.warned)
        self.assertEqual(self.calls, [])

    def test_profile_prefs(self):
        """user.js routes both schemes through the proxy and lets Firefox read
        the system store (enterprise roots) — needed for the sudo/pkexec path."""
        with mock.patch.object(App, "_ensure_firefox_ca_trust"):
            self.app._launch_firefox("", 8123)
        prefs = (self.tmp / "browser-profile" / "user.js").read_text()
        for pref in ('"network.proxy.type", 1', '"network.proxy.http_port", 8123',
                     '"network.proxy.ssl_port", 8123',
                     '"security.enterprise_roots.enabled", true'):
            self.assertIn(pref, prefs)
        argv = _argv(mitmagick.subprocess.Popen.call_args)
        self.assertIn("--profile", argv)
        self.assertEqual(argv[argv.index("--profile") + 1],
                         str(self.tmp / "browser-profile"))


if __name__ == "__main__":
    unittest.main()
