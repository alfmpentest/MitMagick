#!/usr/bin/env python3
"""MitMagick — launcher.

The program now lives in the ``mitmagick/`` package: per-concern source files
(``style.py``, ``scan.py``, ``proxy.py``, ``wizard.py``, ``app.py``, …) assembled
into one namespace by ``mitmagick/__init__.py``. This thin entry point just starts
it — so ``python3 mitmagick.py`` keeps working exactly as before.

(The ``mitmagick/`` package directory beside this file wins the ``import mitmagick``
name resolution, so this module stays ``__main__`` and imports the package.)

Startup shows a splash (``mitmagick/splash.py``) immediately — before the slow
package import — with a live boot log, a loading bar and a status box. On success
it shows a green check and opens the main window 1.5 s later; on error it shows
the traceback and a red X and stays open until the user closes it.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# Rough count of boot() steps (package modules + libraries + app build), only
# used to scale the loading bar; the bar fills completely on success anyway.
_EXPECTED_STEPS = 48


def _load_splash():
    """Load mitmagick/splash.py by path as `mitmagick_splash` WITHOUT importing
    the package (its __init__ is the slow part the splash is covering)."""
    path = os.path.join(_HERE, 'mitmagick', 'splash.py')
    spec = importlib.util.spec_from_file_location('mitmagick_splash', path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['mitmagick_splash'] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    """Show the splash, load the package, build the app, then run it."""
    if '--gen-icons' in sys.argv:
        import mitmagick
        files = mitmagick.generate_node_icons(force=True)
        print(f'Wrote {len(files)} node icon(s) to {mitmagick._node_icon_dir()}')
        for f in files:
            print('  ' + f)
        return

    try:
        splash_mod = _load_splash()
        splash = splash_mod.Splash(
            icon_path=os.path.join(_HERE, 'mitmagick-icons', 'mitmagick-ico.png'),
            expected_steps=_EXPECTED_STEPS)
    except Exception as e:          # no display / Tk problem: start without it
        print(f'MitMagick: startup splash unavailable ({e})', file=sys.stderr)
        import mitmagick
        mitmagick.app().run()
        return

    try:
        import mitmagick   # the mitmagick/ package (assembles the per-concern modules)
        # Make sure the node-icon PNGs exist so nodes always render as images
        # (never a fallback marker); writes only the missing ones.
        splash_mod.boot('Checking node icons…')
        try:
            mitmagick.generate_node_icons(force=False)
        except Exception as e:
            splash_mod.boot(f'  node icons not generated: {e}', advance=0)
        the_app = mitmagick.app(root=splash.root)
    except Exception as e:
        splash.fail(e)
        splash.root.mainloop()       # stays open until the user closes it (exit)
        return

    def _show_main():
        root = the_app.root
        root.deiconify()
        root.lift()
        try:
            root.focus_force()
        except Exception:
            pass

    splash.success(on_done=_show_main)
    # Hand the boot log to Settings ▸ Logs (oldest first, before the app's own).
    try:
        the_app._log_lines.extendleft(reversed(splash.lines))
    except Exception:
        pass
    the_app.run()


if __name__ == '__main__':
    main()
