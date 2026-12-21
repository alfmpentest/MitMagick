"""Scan Results colour scheme: title / sections / labels / numbers / run states /
status-code classes / hints get their roles, the tags are set on every tab in
the active style's colours, and a style switch recolours them."""
import types
import unittest
from datetime import datetime, timedelta

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _roles(text):
    lines = text.split('\n')
    return [(role, lines[ln - 1][a:b].strip())
            for role, ln, a, b in R.scan_result_spans(text)]


class Spans(unittest.TestCase):
    def test_summary_roles(self):
        now = datetime.now()
        t = '\n'.join([
            'Browser scan — example.com', '',
            'Status:     Complete',
            'Duration:   1m 10s',
            'Nodes found: 3   (browse them in the Site Structure)',
            '  By status:  2xx 2 · 404 1 · 5xx 4',
            '  Errors:     2'])
        r = _roles(t)
        self.assertEqual(r[0], ('title', 'Browser scan — example.com'))
        self.assertIn(('label', 'Status:'), r)
        self.assertIn(('ok', 'Complete'), r)
        self.assertIn(('number', '1m'), r)
        self.assertIn(('number', '10s'), r)
        self.assertIn(('dim', '(browse them in the Site Structure)'), r)
        self.assertIn(('ok', '2xx'), r)
        self.assertIn(('warn', '404'), r)
        self.assertIn(('err', '5xx'), r)
        self.assertIn(('err', '2'), r)                  # Errors: value

    def test_states(self):
        for state, role in (('Running', 'warn'), ('Stopped', 'warn'),
                            ('Failed', 'err'), ('Complete', 'ok')):
            r = _roles('T\nStatus:     %s' % state)
            self.assertIn((role, state), r, state)

    def test_tech_roles(self):
        t = R.tech_result_text('h', '── TLS ──\n  • DNS:x\n  Missing: CSP\n'
                                    '  (error: timed out)')
        r = _roles(t)
        self.assertIn(('section', '── TLS ──'), r)
        self.assertIn(('bullet', '•'), r)
        self.assertIn(('err', 'CSP'), r)
        self.assertIn(('err', '(error: timed out)'), r)

    def test_empty_hint_is_dim(self):
        t = R.scan_summary_text('browser', 'h', [])
        r = _roles(t)
        self.assertEqual(r[0][0], 'title')
        self.assertTrue(all(role == 'dim' for role, _ in r[1:]), r)

    def test_every_style_has_distinct_state_colours(self):
        for style in R.STYLE_NAMES:
            cols = R.scan_result_colors(R.STYLES[style])
            self.assertEqual(set(cols), set(R.SCAN_RESULT_ROLES), style)
            self.assertEqual(len({cols[k][0] for k in ('ok', 'warn', 'err')}),
                             3, style)


@unittest.skipIf(_root is None, 'no display for Tk')
class Dialog(unittest.TestCase):
    def tearDown(self):
        R.restyle_app(_root, 'Classic')
        self.win.destroy()
        settle()

    def test_tabs_coloured_and_restyled(self):
        run = {'state': 'complete', 'started': datetime.now() - timedelta(seconds=5),
               'ended': datetime.now()}
        self.win = R.ScanResultsDialog(
            _root, lambda: ['h'],
            lambda kind, host: R.scan_summary_text(kind, host, [], run))
        self.win.update()
        txt = self.win.texts['browser']
        self.assertTrue(txt.tag_ranges('sr_title'))
        self.assertTrue(txt.tag_ranges('sr_ok'))
        R.restyle_app(_root, 'Cyberpunk')
        self.win.update()
        self.assertEqual(str(txt.tag_cget('sr_ok', 'foreground')),
                         R.STYLES['Cyberpunk']['log_ok'])
        self.assertEqual(str(txt.tag_cget('sr_section', 'foreground')),
                         R.STYLES['Cyberpunk']['syntax']['keyword'])


if __name__ == '__main__':
    unittest.main()
