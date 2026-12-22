"""The Claude (CLI) Wizard backend — drives `claude -p` as a PERSISTENT headless
session (no API key: it rides the CLI's own login). Unit-tested with the
subprocess mocked, so no real `claude` is ever spawned.

Covered: the argv per turn (--session-id first, --resume after; model flag only
when not 'default'; the pure-chat sandbox), the stateless→stateful prompt
mapping (first turn seeds context, later turns send only the question), live
stream-json token parsing + the authoritative result, graceful errors, and the
Test Connection ping.
"""
import io
import json
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R

claude_cli = R.claude_cli
_G = claude_cli.chat_stream.__globals__
subprocess = _G['subprocess']


def _events(text='hello wizard'):
    """stream-json lines like the real CLI emits: an init, a text_delta, the
    whole assistant block, then the success result."""
    return [
        json.dumps({'type': 'system', 'subtype': 'init'}),
        json.dumps({'type': 'stream_event', 'event': {
            'type': 'content_block_delta',
            'delta': {'type': 'text_delta', 'text': text}}}),
        json.dumps({'type': 'assistant',
                    'message': {'content': [{'type': 'text', 'text': text}]}}),
        json.dumps({'type': 'result', 'subtype': 'success',
                    'is_error': False, 'result': text}),
    ]


class _Stdin:
    def __init__(self):
        self.data = ''

    def write(self, s):
        self.data += s

    def close(self):
        pass


class FakeProc:
    def __init__(self, lines):
        self.stdout = iter(ln + '\n' for ln in lines)
        self.stdin = _Stdin()
        self.stderr = io.StringIO()
        self._alive = True

    def wait(self, timeout=None):
        self._alive = False
        return 0

    def poll(self):
        return None if self._alive else 0

    def terminate(self):
        self._alive = False

    def kill(self):
        self._alive = False


def _fake_popen(lines):
    holder = {}

    def _popen(args, **kw):
        holder['args'] = list(args)
        holder['cwd'] = kw.get('cwd')
        holder['proc'] = FakeProc(lines)
        return holder['proc']

    return _popen, holder


class ArgsTest(unittest.TestCase):
    def test_first_turn_session_id_then_resume(self):
        c = claude_cli(model='sonnet')
        a1 = c._args('SYSTEM', None)
        self.assertIn('--session-id', a1)
        self.assertIn(c.session_id, a1)
        self.assertNotIn('--resume', a1)
        self.assertIn('--model', a1)
        self.assertIn('sonnet', a1)
        self.assertIn('--append-system-prompt', a1)
        for flag in ('--safe-mode', '--output-format', 'stream-json',
                     '--include-partial-messages', '--disallowedTools'):
            self.assertIn(flag, a1)
        for tool in ('Bash', 'Edit', 'Write', 'Read', 'WebFetch'):
            self.assertIn(tool, a1)       # every file/exec tool denied
        c._started = True
        a2 = c._args('SYSTEM', None)
        self.assertIn('--resume', a2)
        self.assertNotIn('--session-id', a2)

    def test_default_model_omits_flag(self):
        self.assertNotIn('--model', claude_cli(model='default')._args('', None))

    def test_model_override_wins(self):
        a = claude_cli(model='default')._args('', 'opus')
        self.assertIn('--model', a)
        self.assertIn('opus', a)


class TurnPromptTest(unittest.TestCase):
    def test_first_turn_seeds_all_prior_context(self):
        c = claude_cli()
        msgs = [{'role': 'system', 'content': 'persona'},
                {'role': 'user', 'content': 'KB grounding'},
                {'role': 'assistant', 'content': 'noted'},
                {'role': 'user', 'content': 'How do I test SQLi?'}]
        p = c._turn_prompt(msgs)
        self.assertIn('KB grounding', p)
        self.assertIn('How do I test SQLi?', p)
        self.assertIn('(Earlier you replied) noted', p)
        self.assertNotIn('persona', p)    # system → --append-system-prompt

    def test_later_turns_send_only_the_question(self):
        c = claude_cli()
        c._started = True
        msgs = [{'role': 'user', 'content': 'old'},
                {'role': 'assistant', 'content': 'a'},
                {'role': 'user', 'content': 'the new question'}]
        self.assertEqual(c._turn_prompt(msgs), 'the new question')

    def test_system_text_is_only_the_head(self):
        # Raw model: no bundled persona, only a system message the caller sent.
        self.assertEqual(claude_cli()._system_text(
            [{'role': 'system', 'content': 'HEAD'}]), 'HEAD')
        self.assertEqual(claude_cli()._system_text(
            [{'role': 'user', 'content': 'q'}]), '')


class ChatStreamTest(unittest.TestCase):
    def test_streams_tokens_and_returns_result(self):
        popen, holder = _fake_popen(_events('hello wizard'))
        toks = []
        with mock.patch.dict(_G, {'claude_cli_available': lambda: True}), \
                mock.patch.object(subprocess, 'Popen', popen):
            out = claude_cli(model='sonnet').chat_stream(
                [{'role': 'user', 'content': 'hi there'}], on_token=toks.append)
        self.assertEqual(out, 'hello wizard')
        self.assertEqual(''.join(toks), 'hello wizard')
        self.assertEqual(holder['proc'].stdin.data, 'hi there')  # prompt on stdin

    def test_marks_started_so_next_turn_resumes(self):
        popen, _ = _fake_popen(_events())
        c = claude_cli()
        with mock.patch.dict(_G, {'claude_cli_available': lambda: True}), \
                mock.patch.object(subprocess, 'Popen', popen):
            c.chat_stream([{'role': 'user', 'content': 'hi'}])
        self.assertTrue(c._started)

    def test_error_result_surfaced_as_bracketed_text(self):
        popen, _ = _fake_popen(
            [json.dumps({'type': 'result', 'is_error': True, 'result': 'nope'})])
        with mock.patch.dict(_G, {'claude_cli_available': lambda: True}), \
                mock.patch.object(subprocess, 'Popen', popen):
            out = claude_cli().chat_stream([{'role': 'user', 'content': 'hi'}])
        self.assertIn('AI error', out)
        self.assertIn('nope', out)

    def test_missing_cli_reports_gracefully(self):
        toks = []
        with mock.patch.dict(_G, {'claude_cli_available': lambda: False}):
            out = claude_cli().chat_stream(
                [{'role': 'user', 'content': 'hi'}], on_token=toks.append)
        self.assertIn('Claude CLI not found', out)
        self.assertEqual(toks, [out])


class PingTest(unittest.TestCase):
    def test_ping_ok(self):
        res = types.SimpleNamespace(
            returncode=0, stderr='',
            stdout=json.dumps({'is_error': False, 'result': 'OK',
                               'modelUsage': {'claude-sonnet-5-5': {}}}))
        with mock.patch.dict(_G, {'claude_cli_available': lambda: True}), \
                mock.patch.object(subprocess, 'run', lambda *a, **k: res):
            out = claude_cli.ping(model='sonnet')
        self.assertTrue(out['ok'])
        self.assertIn('claude-sonnet-5-5', out['msg'])
        self.assertEqual(out['models'][0], 'default')

    def test_ping_missing_cli(self):
        with mock.patch.dict(_G, {'claude_cli_available': lambda: False}):
            out = claude_cli.ping()
        self.assertFalse(out['ok'])
        self.assertIn('not found', out['msg'])


if __name__ == '__main__':
    unittest.main()
