"""Install-list fit marks with SSD offload: with the Strata engine, an MoE model
(name tagged -A<N>B, N billion active parameters) too big for VRAM + RAM is
rated '◔' (runs with the experts streamed from the SSD, slow) when its active
weights fit in VRAM + RAM. Other engines and dense models keep ✗."""
import unittest
from unittest import mock

import _bootstrap
from _bootstrap import mitmagick as R

_G = R.gguf_fit.__globals__
GTX = {'gpu': 'NVIDIA GeForce GTX 1650', 'vendor': 'nvidia', 'vram_gb': 4.0,
       'ram_gb': 15.5, 'gpus': []}
TINY = dict(GTX, vram_gb=0.0, ram_gb=2.0)
Q = 'UD-Q4_K_M'
MOE = ('Qwen4-35B-A3B', 56376690560)


class MoeNameTest(unittest.TestCase):
    def test_active_params_from_name(self):
        self.assertEqual(R.gguf_active_params('Qwen4-35B-A3B'), 3e9)
        self.assertEqual(R.gguf_active_params('Qwen4-35B-A3B (O)'), 3e9)
        self.assertEqual(R.gguf_active_params('Qwen3-235B-A22B-Instruct'), 22e9)
        self.assertEqual(R.gguf_active_params('gpt-oss-20b-A3.6B'), 3.6e9)
        self.assertIsNone(R.gguf_active_params('Qwen3-8B'))
        self.assertIsNone(R.gguf_active_params('Kimi-K2.5'))


class SsdFitTest(unittest.TestCase):
    def test_strata_moe_too_big_runs_from_ssd(self):
        self.assertEqual(R.gguf_label(*MOE, Q, GTX, engine='strata'),
                         '◔ 35 GB · Qwen4-35B-A3B')

    def test_other_engines_keep_too_big(self):
        for eng in (None, 'ollama', 'llamacpp'):
            self.assertEqual(R.gguf_label(*MOE, Q, GTX, engine=eng),
                             '✗ 35 GB · Qwen4-35B-A3B', eng)

    def test_dense_model_keeps_too_big_on_strata(self):
        self.assertEqual(R.gguf_label('Llama-3.1-70B', 70553706496, Q, GTX,
                                      engine='strata'),
                         '✗ 44 GB · Llama-3.1-70B')

    def test_active_weights_must_fit_memory(self):
        self.assertEqual(R.gguf_label(*MOE, Q, TINY, engine='strata'),
                         '✗ 35 GB · Qwen4-35B-A3B')

    def test_fitting_models_keep_their_mark_on_strata(self):
        self.assertEqual(R.gguf_label('Qwen3-8B', 8190735360, Q, GTX,
                                      engine='strata'), '◐ 5.1 GB · Qwen3-8B')
        self.assertEqual(R.gguf_label('Qwen3-0.6B', 751632384, Q, GTX,
                                      engine='strata'), '✓ 0.5 GB · Qwen3-0.6B')

    def test_catalog_rows_follow_the_engine(self):
        repos = [('unsloth/Qwen4-35B-A3B-GGUF', MOE[1])]
        strata, _d = R.gguf_catalog_sections(repos, Q, GTX, engine='strata')
        ollama, _d = R.gguf_catalog_sections(repos, Q, GTX, engine='ollama')
        self.assertIn('◔ 35 GB · Qwen4-35B-A3B', strata)
        self.assertIn('✗ 35 GB · Qwen4-35B-A3B', ollama)


class SsdWarningTest(unittest.TestCase):
    def setUp(self):
        R.gguf_catalog_sections([('unsloth/Qwen4-35B-A3B-GGUF', MOE[1])], Q, GTX)

    def _warns(self, engine):
        with mock.patch.dict(_G, free_disk_gb=lambda p: 500.0):
            return R.install_warnings('Qwen4-35B-A3B', Q, engine,
                                      dict(GTX, gpu='NVIDIA GeForce RTX 4060'))

    def test_strata_warns_slow_not_wont_load(self):
        w = ' '.join(self._warns('strata'))
        self.assertIn('SSD', w)
        self.assertNotIn('will not load', w)

    def test_llamacpp_still_wont_load(self):
        self.assertIn('will not load', ' '.join(self._warns('llamacpp')))


if __name__ == '__main__':
    unittest.main()
