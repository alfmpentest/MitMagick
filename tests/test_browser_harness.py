"""Self-tests for tests/_browser_harness.py (the headless Firefox/WSL scaffold).

These only check that the harness fakes the environment and records launches
correctly. Behaviour of the WSL launch fix is asserted elsewhere once agreed.
"""
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick
from _browser_harness import (BrowserLaunchHarness, RealNssDb, skip_unless_nss,
                              PROC_VERSION_WSL2)


class HarnessSelfTest(BrowserLaunchHarness, unittest.TestCase):
    def test_wsl_env_is_faked(self):
        self.set_wsl()
        self.assertEqual(Path("/proc/version").read_text(), PROC_VERSION_WSL2)
        with open("/proc/version") as f:
            self.assertIn("microsoft", f.read().lower())
        self.assertTrue(mitmagick._media_is_wsl())
        self.assertEqual(os.environ["WSL_DISTRO_NAME"], "Ubuntu-24.04")
        self.assertEqual(os.environ["DISPLAY"], ":0")

    def test_native_by_default_and_env_cleared(self):
        self.assertFalse(mitmagick._media_is_wsl())
        self.assertNotIn("WSL_DISTRO_NAME", os.environ)
        self.assertNotIn("DISPLAY", os.environ)

    def test_wslg_missing(self):
        self.set_wsl(display=None, wayland=None)
        self.assertNotIn("DISPLAY", os.environ)
        self.assertNotIn("WAYLAND_DISPLAY", os.environ)

    def test_popen_is_recorded_with_env_snapshot(self):
        self.set_wsl()
        with mock.patch.object(mitmagick.app, "_ensure_firefox_ca_trust"):
            self.assertTrue(self.app._launch_firefox("https://example.test", 8123))
        self.assertEqual(len(self.launches), 1)
        launch = self.launches[0]
        self.assertEqual(launch.argv[0], "/usr/bin/firefox")
        self.assertEqual(launch.env.get("WSL_DISTRO_NAME"), "Ubuntu-24.04")
        self.assertIn("network.proxy.http_port", self.user_js())

    def test_popen_failure_modes(self):
        self.popen_rc = 1
        proc = mitmagick.subprocess.Popen(["firefox"])
        self.assertEqual(proc.poll(), 1)
        self.popen_exc = FileNotFoundError("firefox")
        with self.assertRaises(FileNotFoundError):
            mitmagick.subprocess.Popen(["firefox"])
        self.assertEqual(len(self.launches), 2)

    def test_run_is_recorded_and_rc_configurable(self):
        self.rc["certutil"] = 255
        r = mitmagick.subprocess.run(["/usr/bin/certutil", "-L"])
        self.assertEqual(r.returncode, 255)
        self.assertEqual(self.tools_run(), ["certutil"])

    def test_no_firefox(self):
        del self.which["firefox"]
        self.assertIsNone(mitmagick.find_browser("firefox"))

    def test_snap_firefox(self):
        self.set_snap_firefox()
        self.assertEqual(mitmagick.find_browser("firefox"), "/snap/bin/firefox")


@skip_unless_nss()
class RealNssImport(unittest.TestCase):
    def setUp(self):
        self.db = RealNssDb()
        self.addCleanup(self.db.cleanup)

    def test_temp_db_is_usable(self):
        self.assertIsInstance(self.db.nicknames(), str)

    @unittest.skipUnless(mitmagick.CRYPTO_AVAILABLE, "cryptography not installed")
    def test_install_ca_into_nss_profile_real(self):
        """The app's real certutil argv imports a freshly minted CA (ProxyCA)."""
        ca_dir = self.db.dir.parent / (self.db.dir.name + "-ca")
        self.addCleanup(shutil.rmtree, ca_dir, True)
        ca_cert = ca_dir / "mitmagick-ca.crt"
        with mock.patch.object(mitmagick, "PROXY_CA_DIR", ca_dir), \
             mock.patch.object(mitmagick, "PROXY_CA_CERT", ca_cert), \
             mock.patch.object(mitmagick, "PROXY_CA_KEY", ca_dir / "mitmagick-ca.key"):
            mitmagick.ProxyCA()._generate()
        self.assertTrue(ca_cert.exists())
        self.assertNotIn("MitMagick Proxy CA", self.db.nicknames())
        self.assertTrue(mitmagick.install_ca_into_nss_profile(self.db.dir, ca_cert))
        self.assertIn("MitMagick Proxy CA", self.db.nicknames())


if __name__ == "__main__":
    unittest.main()
