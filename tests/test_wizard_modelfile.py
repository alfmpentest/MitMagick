"""Any Ollama model picked in Manage AI runs as the Wizard: the instruction file
(Modelfile.wizard-ai) supplies the SYSTEM prompt and PARAMETERs on every
request, so a plain base model (e.g. qwen3:4b) gets the same persona and
settings as the built wizard-ai model. The knowledge base is injected by the
Wizard popup itself, so it is model-independent."""
import os
import tempfile
import unittest

from _bootstrap import mitmagick as R

MF = '''FROM qwen3-coder:30b
# a comment
SYSTEM """You are the Wizard.
Line two."""
PARAMETER temperature 0.65
PARAMETER top_k 60
PARAMETER num_ctx 8192
PARAMETER stop "<|im_end|>"
PARAMETER stop "<|endoftext|>"
'''


class ParseTest(unittest.TestCase):
    def test_system_and_typed_options(self):
        system, opts = R.parse_wizard_modelfile(MF)
        self.assertEqual(system, 'You are the Wizard.\nLine two.')
        self.assertEqual(opts, {'temperature': 0.65, 'top_k': 60,
                                'num_ctx': 8192,
                                'stop': ['<|im_end|>', '<|endoftext|>']})
        self.assertIsInstance(opts['top_k'], int)

    def test_bundled_file_parses(self):
        system, opts = R.load_wizard_modelfile()
        self.assertTrue(system.startswith('You are the Wizard'))
        self.assertIn('num_ctx', opts)

    def test_missing_file_is_empty(self):
        self.assertEqual(R.load_wizard_modelfile('/nonexistent/Modelfile'),
                         ('', {}))


class RequestTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        with os.fdopen(fd, 'w') as f:
            f.write(MF)
        self.addCleanup(os.remove, self.path)

    def test_any_model_gets_persona_and_params(self):
        for model in ('qwen3:4b', 'wizard-ai'):
            ai = R.ollama(model=model, temperature=0.3, modelfile=self.path)
            mdl, msgs, opts = ai.request([{'role': 'user', 'content': 'hi'}])
            self.assertEqual(mdl, model)
            self.assertEqual(msgs[0], {'role': 'system', 'content':
                                       'You are the Wizard.\nLine two.'})
            self.assertEqual(msgs[1]['content'], 'hi')
            self.assertEqual(opts['temperature'], 0.3)   # Manage AI wins
            self.assertEqual(opts['num_ctx'], 8192)

    def test_model_override_and_existing_system_kept(self):
        ai = R.ollama(model='wizard-ai', modelfile=self.path)
        own = [{'role': 'system', 'content': 'x'}, {'role': 'user', 'content': 'y'}]
        mdl, msgs, _o = ai.request(own, model='qwen3:4b')
        self.assertEqual(mdl, 'qwen3:4b')
        self.assertEqual(msgs, own)

    def test_file_edit_is_picked_up(self):
        ai = R.ollama(modelfile=self.path)
        st = os.stat(self.path)
        with open(self.path, 'w') as f:
            f.write('SYSTEM "Changed."\n')
        os.utime(self.path, (st.st_atime, st.st_mtime + 5))
        _m, msgs, _o = ai.request([])
        self.assertEqual(msgs[0]['content'], 'Changed.')


if __name__ == '__main__':
    unittest.main()
