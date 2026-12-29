"""Checks on install.sh. The whole script is never executed (it runs apt/sudo
unconditionally); only bash -n plus the self-contained blocks — section 3
(install the code into ~/.mitmagick, run with SCRIPT_DIR = this repo) and the
alias helper — are cut out and run with HOME pointed at a temp dir.

- Packages behind the Firefox-on-WSL launch (a real firefox-esr .deb instead
  of the snap, NSS certutil for the CA import), Mozilla APT repo pinned above
  the snap.
- Pure rename: same installer as before under the name MitMagick — install dir
  ~/.mitmagick, mitmagick-icons/mitmagick-ico.png, `mitmagick` alias (added
  once, never stacked), mitmagick.desktop (Name=MitMagick). No migration and no
  clean-up of anything from the previous name (the repo-wide check that the old
  name is gone lives in test_no_old_name.py)."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


class InstallScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "install.sh").read_text()

    def apt_pkgs(self):
        m = re.search(r'^APT_PKGS="([^"]*)"', self.src, re.M)
        self.assertIsNotNone(m, "APT_PKGS not found")
        return m.group(1).split()

    def test_packages(self):
        pkgs = self.apt_pkgs()
        for pkg in ("firefox-esr", "libnss3-tools"):
            self.assertIn(pkg, pkgs)

    def test_mozilla_repo_pinned_above_snap(self):
        self.assertIn("https://packages.mozilla.org/apt", self.src)
        self.assertIn("signed-by=", self.src)
        self.assertRegex(self.src, r"Pin: origin packages\.mozilla\.org")
        prio = re.search(r"Pin-Priority: (\d+)", self.src)
        self.assertIsNotNone(prio)
        self.assertGreaterEqual(int(prio.group(1)), 1000)

    def test_pip_never_upgrades_what_is_already_installed(self):
        # A re-run must not bump shared libraries Kali's own tools pin
        # (cryptography 50 → 51 broke mitmproxy / pyopenssl / sslyze).
        pip_lines = [l for l in self.src.splitlines()
                     if l.strip().startswith("$PIP install")]
        self.assertTrue(pip_lines)
        for line in pip_lines:
            self.assertNotIn("--upgrade", line)
            self.assertNotRegex(line, r"\s-U\b")
        self.assertIn('"cryptography>=41"', self.src)

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_bash_syntax(self):
        r = subprocess.run(["bash", "-n", str(REPO / "install.sh")],
                           capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr)


def _block(src, start, end):
    """The install.sh text from the line containing `start` up to (not
    including) the line containing `end`."""
    i = src.index(start)
    i = src.rfind('\n', 0, i) + 1
    return src[i:src.index(end, i)]


_PRELUDE = """set -u
c_info() { :; }; c_ok() { :; }; c_warn() { echo "WARN $*"; }
INSTALL_DIR="$HOME/.mitmagick"
"""


class InstallRename(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "install.sh").read_text()

    def test_paths(self):
        self.assertIn('INSTALL_DIR="$HOME/.mitmagick"', self.src)
        self.assertIn('ICONS_DIR="$INSTALL_DIR/mitmagick-icons"', self.src)
        self.assertIn('ICON_PATH="$ICONS_DIR/mitmagick-ico.png"', self.src)
        self.assertIn('DESKTOP_FILE="$DESKTOP_DIR/mitmagick.desktop"', self.src)
        self.assertIn('cp -f "$SCRIPT_DIR/mitmagick.py"', self.src)
        self.assertIn('MITMAGICK_ICON_OUT', self.src)

    def test_desktop_entry(self):
        entry = _block(self.src, "[Desktop Entry]", "EOF\n")
        self.assertRegex(entry, r"(?m)^Name=MitMagick$")
        self.assertRegex(entry, r"(?m)^Icon=\$ICON_PATH$")
        self.assertRegex(entry, r'(?m)^Exec=python3 "\$INSTALL_DIR/mitmagick\.py"$')

    def test_pure_rename_no_migration_or_cleanup(self):
        """The installer only installs: no move of an old dir, and nothing
        outside ~/.mitmagick (INSTALL_DIR) gets deleted except the Firefox
        policy key and an empty/broken websocat download it just wrote itself."""
        self.assertNotRegex(self.src, r"(?m)^\s*mv\b")
        for line in self.src.splitlines():
            code = line.split('#', 1)[0]
            for target in re.findall(r'rm -[rf]+ ("[^"]*"|\S+)', code):
                self.assertRegex(target,
                                 r'INSTALL_DIR/|MOZ_KEY'
                                 r'|^/usr/local/bin/websocat$',
                                 'unexpected removal: ' + line)

    def test_installs_only_never_starts_a_service(self):
        """No service is enabled or started, and one that a package or the
        Ollama installer started is turned off — only if this run installed it."""
        code = '\n'.join(l for l in self.src.splitlines()
                         if not l.lstrip().startswith(('#', 'c_info', 'echo')))
        self.assertNotRegex(code, r'systemctl (enable|start|restart)|ollama serve'
                                  r'|service \w+ start|strata launch')
        self.assertIn('[ -n "$HAD_TOR" ] || service_off tor', code)
        self.assertIn('[ -n "$HAD_OLLAMA" ] || service_off ollama', code)
        self.assertLess(code.index('HAD_OLLAMA='), code.index('apt-get update'))

    def test_user_facing_text(self):
        self.assertIn('MitMagick installed.', self.src)
        self.assertRegex(self.src, r"search 'MitMagick'")
        self.assertRegex(self.src, r"Run from a new terminal:\s+mitmagick")


@unittest.skipUnless(shutil.which("bash"), "bash not available")
class _Sandbox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "install.sh").read_text()

    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)

    def bash(self, script):
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        r = subprocess.run(["bash", "-c", _PRELUDE + script], env=env,
                           capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout


class InstallCodeSandbox(_Sandbox):
    """Section 3 (install the code) run for real against a temp HOME, with
    SCRIPT_DIR = this repo."""

    def install(self):
        block = _block(self.src, "# ── 3. Install MitMagick", "# ── 4. Launcher icon")
        return self.bash('SCRIPT_DIR="%s"\n' % REPO + block)

    def test_fresh_install_has_the_code(self):
        self.install()
        new = self.home / ".mitmagick"
        self.assertTrue((new / "mitmagick.py").is_file())
        self.assertTrue((new / "mitmagick" / "__init__.py").is_file())
        self.assertTrue((new / "mitmagick" / "app.py").is_file())
        self.assertFalse((new / "mitmagick" / "__pycache__").exists())
        self.assertTrue((new / "mitmagick-icons" / "mitmagick-ico.png").is_file())
        self.assertTrue((new / "merlin-assets").is_dir())
        # Only code/assets — no user data is shipped.
        for p in ("settings.json", "session.db", "ca", "media", "popups.json"):
            self.assertFalse((new / p).exists(), p)

    def test_reinstall_keeps_user_data_and_replaces_package(self):
        self.install()
        new = self.home / ".mitmagick"
        (new / "settings.json").write_text('{"font_size": 9}')
        (new / "ca").mkdir()
        (new / "ca" / "mitmagick-ca.crt").write_text("crt")
        (new / "mitmagick" / "stale_module.py").write_text("x")
        self.install()
        self.assertEqual((new / "settings.json").read_text(), '{"font_size": 9}')
        self.assertTrue((new / "ca" / "mitmagick-ca.crt").exists())
        self.assertFalse((new / "mitmagick" / "stale_module.py").exists())


class InstallAliasSandbox(_Sandbox):
    USER = "export EDITOR=vim\nalias ll='ls -l'\n"

    def alias(self, rc=".bashrc"):
        block = _block(self.src, "ALIAS_CMD=", "SHELL_NAME=")
        self.bash(block + f'add_alias "$HOME/{rc}" "alias mitmagick=\'$ALIAS_CMD\'"\n')
        return (self.home / rc).read_text()

    def test_alias_added_with_markers(self):
        (self.home / ".bashrc").write_text(self.USER)
        rc = self.alias()
        self.assertTrue(rc.startswith(self.USER), "user's own lines lost")
        self.assertEqual(rc.count("# >>> mitmagick alias >>>"), 1)
        self.assertEqual(rc.count("# <<< mitmagick alias <<<"), 1)
        self.assertIn("alias mitmagick='python3", rc)
        self.assertIn('/.mitmagick/mitmagick.py', rc)

    def test_rerun_never_stacks(self):
        (self.home / ".bashrc").write_text(self.USER)
        self.alias()
        self.alias()
        rc = self.alias()
        self.assertEqual(rc.count("alias mitmagick="), 1)
        self.assertIn("alias ll='ls -l'", rc)

    def test_missing_rc_created(self):
        rc = self.alias(".zshrc")
        self.assertEqual(rc.count("alias mitmagick="), 1)


if __name__ == "__main__":
    unittest.main()
