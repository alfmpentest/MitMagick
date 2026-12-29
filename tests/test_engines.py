"""Turning the local AI engines on and off (engines.py) and the Wizard
popup's ON/OFF button. llama-server and `ollama serve` are run for real on free ports; the
user's own servers and the Ollama system service are never touched."""
import os
import shutil
import socket
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root

_root = _tk_root()
_G = R.engine_label.__globals__
REAL = _bootstrap.REAL_ENGINES
C = _G['C']


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class RealEngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.models = self.tmp / 'models'
        p = mock.patch.dict(_G, REAL, GGUF_MODELS_DIR=self.models,
                            ENGINE_LOG_DIR=self.tmp / 'logs')
        p.start()
        self.addCleanup(p.stop)
        self.host = 'http://localhost:%d' % free_port()

    def gguf(self, path):
        p = self.models / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b'GGUF')

    def test_local_port(self):
        f = R.engine_local_port
        self.assertEqual(f('http://localhost:8081'), 8081)
        self.assertEqual(f('127.0.0.1:9'), 9)
        for remote in ('http://10.0.0.9:11434', 'http://x:bad', ''):
            self.assertIsNone(f(remote), remote)

    def test_model_list(self):
        self.gguf('A-GGUF/A-Q4_K_M.gguf')
        self.gguf('A-GGUF/mmproj-A.gguf')
        self.gguf('B-GGUF/Q4/B-00001-of-00002.gguf')
        self.gguf('B-GGUF/Q4/B-00002-of-00002.gguf')
        self.assertEqual({p.name for p in R.local_gguf_models()},
                         {'A-Q4_K_M.gguf', 'B-00001-of-00002.gguf'})

    def test_no_model_and_not_installed(self):
        with mock.patch.dict(_G, _find_program=lambda n: '/bin/' + n):
            ok, msg = _G['engine_start']('llamacpp', self.host)
        self.assertFalse(ok)
        self.assertIn('Install model', msg)
        with mock.patch.dict(_G, _find_program=lambda n: None):
            ok, msg = _G['engine_start']('strata', self.host)
        self.assertFalse(ok)
        self.assertIn('not installed', msg)

    def test_port_in_use(self):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            s.listen()
            with mock.patch.dict(_G, engine_running=lambda *a, **k: False):
                ok, msg = _G['engine_start'](
                    'llamacpp', 'http://127.0.0.1:%d' % s.getsockname()[1])
        self.assertFalse(ok)
        self.assertIn('already used', msg)

    @unittest.skipUnless(shutil.which('llama-server'), 'no llama-server')
    def test_llama_server_on_reload_off(self):
        self.gguf('A-GGUF/A-Q4_K_M.gguf')
        self.addCleanup(lambda: _G['engine_stop']('llamacpp', self.host))
        ok, msg = _G['engine_start']('llamacpp', self.host, 4096)
        self.assertTrue(ok, msg)
        self.assertEqual(R.openai_list_models(self.host), ['A-Q4_K_M.gguf'])
        self.assertFalse(_G['engine_running']('ollama', self.host))
        self.gguf('B-GGUF/B-Q4_K_M.gguf')               # a new download
        self.assertTrue(_G['engine_reload']('llamacpp', self.host))
        self.assertIn('B-Q4_K_M.gguf', R.openai_list_models(self.host))
        ok, msg = _G['engine_stop']('llamacpp', self.host)
        self.assertTrue(ok, msg)
        self.assertFalse(_G['engine_running']('llamacpp', self.host))

    @unittest.skipUnless(shutil.which('ollama'), 'no ollama')
    def test_ollama_without_systemd_on_off(self):
        env = {'OLLAMA_MODELS': str(self.tmp / 'om'), 'HOME': str(self.tmp)}
        with mock.patch.dict(_G, _ollama_service=lambda: False), \
                mock.patch.dict(os.environ, env):
            self.addCleanup(lambda: [os.kill(p, 15) for p in _G['_listener_pids'](
                R.engine_local_port(self.host), 'ollama')])
            ok, msg = _G['engine_start']('ollama', self.host)
            self.assertTrue(ok, msg)
            self.assertFalse(_G['engine_running']('llamacpp', self.host))
            ok, msg = _G['engine_stop']('ollama', self.host)
        self.assertTrue(ok, msg)

    def test_ollama_service_uses_systemctl(self):
        calls, state = [], {'on': False}

        def run(cmd, timeout):
            calls.append(cmd)
            if cmd[1] in ('start', 'stop'):
                state['on'] = cmd[1] == 'start'
            return 0, ''
        with mock.patch.dict(_G, _run_quiet=run, _ollama_service=lambda: True,
                             _find_program=lambda n: n,
                             engine_running=lambda *a, **k: state['on']):
            self.assertTrue(_G['engine_start']('ollama', self.host)[0])
            self.assertTrue(_G['engine_stop']('ollama', self.host)[0])
        self.assertIn(['systemctl', 'start', 'ollama.service'], calls)
        self.assertIn(['systemctl', 'stop', 'ollama.service'], calls)

    def test_strata_launch_and_stop(self):
        self.gguf('A-GGUF/A-Q4_K_M.gguf')
        self.gguf('B-GGUF/B-Q4_K_M.gguf')
        calls, state = [], {'on': False}

        def run(cmd, timeout):
            calls.append(cmd)
            state['on'] = '--stop' not in cmd
            return 0, ''
        with mock.patch.dict(_G, _run_quiet=run, _find_program=lambda n: n,
                             engine_running=lambda *a, **k: state['on']):
            self.assertTrue(_G['engine_start'](
                'strata', self.host, 8192, ('A-Q4_K_M.gguf',))[0])
            self.assertTrue(_G['engine_stop']('strata', self.host)[0])
        self.assertTrue(calls[0][3].endswith('A-Q4_K_M.gguf'))
        self.assertEqual(calls[1], ['strata', 'launch', '--stop'])


class PowerButtonTest(unittest.TestCase):
    """The button and Manage AI's Apply, over fake engines (all work run at once, no threads)."""

    def setUp(self):
        self.on = {'ollama'}
        self.log = []

        def start(e, h, *a):
            self.log.append(('start', e))
            self.on.add(e)
            return True, ''

        def stop(e, h):
            self.log.append(('stop', e))
            self.on.discard(e)
            return True, ''

        class Now:
            def __init__(self, target, **_k):
                self.start = target
        box = types.SimpleNamespace(post=lambda f: f())
        rec = {'host': 'h', 'engine': 'x', 'ok': True, 'msg': '', 'models': []}
        for p in (mock.patch.dict(
                _G, engine_running=lambda e, h, **k: e in self.on,
                engine_start=start, engine_stop=stop,
                claude_logged_in=lambda: self.logged_in,
                test_engine=lambda e, h: (dict(rec, host=h, engine=e), ''),
                set_ollama_test=lambda rec: None),
                mock.patch.object(_G['UiInbox'], 'of', lambda _w: box),
                mock.patch.object(_G['threading'], 'Thread', Now)):
            p.start()
            self.addCleanup(p.stop)
        self.logged_in = True
        self.settings = {}
        _G['AI_TESTED'].update(ollama=None, claude=None)
        self.addCleanup(_G['AI_TESTED'].update, ollama=None, claude=None)

    def bar(self):
        b = R.EnginePowerBar(_root, _root, lambda: self.settings)
        self.addCleanup(b.destroy)
        return b

    def shown(self, b):
        return (b.btn.cget('text'), b.btn.cget('bg'), str(b.btn.cget('state')),
                b.label.cget('text'))

    def dialog(self):
        d = R.AISettingsDialog(_root, self.settings, self.settings.update)
        d.withdraw()
        self.addCleanup(d.destroy)
        return d

    def pick(self, btn, value):
        btn._dd_var.set(value)
        btn._dd_command(value)

    def test_click_toggles(self):
        b = self.bar()
        self.assertEqual(self.shown(b), ('ON', C['ok'], 'normal', 'Ollama online'))
        self.assertEqual(self.log, [])                      # opening does nothing
        b.btn.invoke()
        self.assertEqual(self.shown(b),
                         ('OFF', C['err'], 'normal', 'Server offline'))
        b.btn.invoke()
        self.assertEqual(self.shown(b)[3], 'Ollama online')
        self.assertEqual(self.log, [('stop', 'ollama'), ('start', 'ollama')])
        self.assertTrue(_G['AI_TESTED']['ollama']['ok'])    # models listed

    def test_names_the_engine(self):
        self.on = {'llamacpp', 'strata'}
        for key, name in (('llamacpp', 'llama.cpp'), ('strata', 'Strata')):
            self.settings = {'ollama_engine': key}
            self.assertEqual(self.shown(self.bar())[3], name + ' online')

    def test_claude_is_blocked(self):
        self.settings = {'ai_provider': 'claude'}
        b = self.bar()
        self.assertEqual(self.shown(b),
                         ('OFF', C['btn'], 'disabled', 'Claude online'))
        self.logged_in = False
        b.refresh()
        self.assertEqual(self.shown(b)[3], 'Server offline')

    def test_remote_host_is_blocked_but_its_state_shown(self):
        self.settings = {'ollama_host': 'http://10.0.0.9:11434'}
        self.assertEqual(self.shown(self.bar()),
                         ('OFF', C['btn'], 'disabled', 'Ollama online'))

    def test_failure_is_shown_and_state_kept(self):
        errors = []
        b = self.bar()
        with mock.patch.dict(_G, engine_stop=lambda e, h: (False, 'no')), \
                mock.patch.object(_G['messagebox'], 'showerror',
                                  lambda t, m, **k: errors.append(m)):
            b.btn.invoke()
        self.assertEqual(errors, ['no'])
        self.assertEqual(self.shown(b)[0], 'ON')

    def test_top_left_of_the_wizard_and_not_in_manage_ai(self):
        from test_wizard_disable import _agent, _Stub
        w = R.WizardAssistantDialog(_root, _agent(), _Stub(),
                                    character_enabled=False)
        self.addCleanup(w.destroy)
        w.geometry('900x500')
        w.update()
        self.assertLess(w.power.btn.winfo_rootx() - w.winfo_rootx(), 20)
        self.assertLess(w.power.btn.winfo_rooty() - w.winfo_rooty(), 20)
        self.assertGreater(w.power.label.winfo_rootx(), w.power.btn.winfo_rootx())
        self.assertFalse(hasattr(self.dialog(), '_power_btn'))

    def test_changed_engine_stops_the_old_one_on_apply(self):
        d, b = self.dialog(), self.bar()
        self.pick(d._engine_btn, 'llama.cpp')
        self.assertEqual(self.log, [])                      # only picked
        d._apply()
        self.assertEqual(self.log, [('stop', 'ollama')])
        b.refresh(changed=True)                             # what the app does
        self.assertEqual(self.shown(b)[3], 'Server offline')

    def test_claude_stops_it_on_ok(self):
        d = self.dialog()
        self.pick(d._provider_btn, 'Claude')
        self.assertEqual(self.log, [])
        d._ok()
        self.assertEqual(self.log, [('stop', 'ollama')])

    def test_cancel_or_unchanged_apply_stops_nothing(self):
        self.on.add('strata')                               # started by hand
        d = self.dialog()
        self.pick(d._engine_btn, 'llama.cpp')
        self.pick(d._engine_btn, 'Ollama')
        d._apply()
        self.pick(d._provider_btn, 'Claude')
        d.destroy()                                         # Cancel
        self.assertEqual(self.log, [])


if __name__ == '__main__':
    unittest.main()
