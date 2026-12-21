"""The Fuzzing and Tech Scan defaults are the lists the common tools use (see
mitmagick/wordlists/README.md), with the small built-ins only as a fallback."""
import os
import threading
import time
import unittest

from _bootstrap import mitmagick as R


class BundledListsTest(unittest.TestCase):
    def test_directory_default_is_seclists_common(self):
        self.assertEqual(len(R.FUZZ_DIRS), 4751)
        for word in ('.git/HEAD', 'admin', 'robots.txt', 'wp-admin'):
            self.assertIn(word, R.FUZZ_DIRS)
        self.assertEqual(R.fuzz_words_from_text(''), R.FUZZ_DIRS)

    def test_subdomain_default_is_the_top_5000_in_popularity_order(self):
        self.assertEqual(len(R.SUBDOMAIN_WORDLIST), 5000)
        self.assertEqual(R.SUBDOMAIN_WORDLIST[:2], ('www', 'mail'))
        self.assertEqual(R.SUBDOMAIN_BRUTE_N['Normal'], 5000)
        self.assertLess(R.SUBDOMAIN_BRUTE_N['Stealth'], 5000)

    def test_tech_paths_are_the_corpus_then_quickhits(self):
        paths = R._FP_COMMON_PATHS
        self.assertEqual(paths[:len(R.FP_DB['paths'])],
                         list(dict.fromkeys(R.FP_DB['paths'])))
        self.assertIn('/.git/config', paths)
        self.assertGreater(len(paths), 2500)
        self.assertTrue(all(p.startswith('/') and p.isascii() for p in paths))
        self.assertEqual(len(paths), len(set(paths)))

    def test_tech_ports_are_nmaps_top_1000_plus_the_corpus(self):
        ports = R._FP_COMMON_PORTS
        self.assertGreaterEqual(len(ports), 1000)
        for p in (21, 22, 80, 443, 3306, 3389, 8080):
            self.assertIn(p, ports)
        for p in R.FP_DB['ports']:
            self.assertIn(int(p), ports)
        self.assertEqual(R._FP_PORT_SERVICE[22], 'ssh')
        self.assertEqual(R.tech_ports_from_text(R.default_tech_ports_text()), ports)

    def test_a_missing_file_falls_back(self):
        self.assertEqual(R.bundled_wordlist('nope.txt', ('a', 'b')), ('a', 'b'))

    def test_every_list_is_plain_text_with_its_source_noted(self):
        d = R.resource_path('mitmagick', 'wordlists')
        with open(os.path.join(d, 'README.md'), encoding='utf-8') as f:
            readme = f.read()
        for name in ('directories.txt', 'subdomains.txt', 'tech-paths.txt',
                     'tech-ports.txt'):
            self.assertIn(name, readme)
            with open(os.path.join(d, name), 'rb') as f:
                f.read().decode('ascii')


class PoolTest(unittest.TestCase):
    def test_probes_run_bounded_and_all_of_them(self):
        live, peak, done = [0], [0], []
        lock = threading.Lock()

        def fn(i):
            with lock:
                live[0] += 1
                peak[0] = max(peak[0], live[0])
            time.sleep(0.001)
            with lock:
                live[0] -= 1
                done.append(i)
        R._fp_pool(fn, range(500))
        self.assertEqual(sorted(done), list(range(500)))
        self.assertLessEqual(peak[0], R._FP_WORKERS)


if __name__ == '__main__':
    unittest.main()
