"""Proxy intercept panel: Response Headers + Response Body are editable ONLY
while a response is intercepted (flow.phase == 'response'); read-only on the
initial build, the empty state, a held request and a held WS frame. Read-only
swallows edit keys / paste / cut / middle-click but lets Ctrl-C and navigation
through; programmatic set_content / fill_body still refresh the boxes. Request
boxes stay editable; response edits still reach _edited_head_body."""
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _ev(widget, keysym, ctrl=False):
    return types.SimpleNamespace(widget=widget, keysym=keysym,
                                 state=0x4 if ctrl else 0, char=keysym)


def _flow(phase):
    f = R.ProxyFlow('POST', 'http', 'a.test', 80, '/x',
                    {'Host': 'a.test', 'Content-Type': 'text/plain'}, b'req=1')
    f.phase = phase
    if phase == 'response':
        f.status, f.reason = 200, 'OK'
        f.resp_headers = {'Content-Type': 'text/plain'}
        f.resp_body = b'hello'
    return f


@unittest.skipIf(_root is None, 'no display for Tk')
class RespEditable(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.p = R.ProxyPanel(self.frame, controller=unittest.mock.Mock())
        self.p.pack()
        _root.update_idletasks()

    def tearDown(self):
        self.p._current = None
        self.p._ws_current = None
        self.frame.destroy()
        settle()

    def _boxes(self):
        return (self.p.resp_txt, self.p.resp_body_txt)

    def _blocked(self, box):
        """What the bound guards do for typing / paste / cut / middle-click,
        and for Ctrl-C + arrow navigation."""
        g, b = self.p._resp_ro_guard, self.p._resp_ro_block
        edits = [g(_ev(box, 'x')), g(_ev(box, 'BackSpace')),
                 b(_ev(box, 'paste')), b(_ev(box, 'cut')), b(_ev(box, 'b2'))]
        passes = [g(_ev(box, 'c', ctrl=True)), g(_ev(box, 'Left')),
                  g(_ev(box, 'End'))]
        return edits, passes

    def _assert_ro(self, ro):
        for box in self._boxes():
            self.assertIs(box._resp_readonly, ro)
            self.assertTrue(box._resp_ro_bound)
            self.assertTrue(box.bind('<Key>'))
            for seq in ('<<Paste>>', '<<Cut>>', '<Button-2>'):
                self.assertTrue(box.bind(seq), seq)
            edits, passes = self._blocked(box)
            self.assertEqual(edits, ['break'] * 5 if ro else [None] * 5)
            self.assertEqual(passes, [None] * 3)       # copy / nav always pass
        for box in (self.p.req_txt, self.p.body_txt):  # request side editable
            self.assertFalse(getattr(box, '_resp_readonly', False))

    def test_initial_build_read_only(self):
        self._assert_ro(True)

    def test_transitions(self):
        self.p.show_item(_flow('request'))
        self._assert_ro(True)
        self.p.show_item(_flow('response'))
        self._assert_ro(False)
        self.p.show_item(_flow('request'))
        self._assert_ro(True)
        self.p.show_item(_flow('response'))
        self.p.show_item(None)                         # empty state
        self._assert_ro(True)

    def test_ws_frame_read_only(self):
        self.p.show_item(_flow('response'))
        self._assert_ro(False)
        trap = R._WSTrap('←', 'wss://a.test/ws',
                         {'opcode': 0x1, 'opcode_name': 'text'}, b'frame')
        self.p.show_ws_trap(trap)
        self._assert_ro(True)

    def test_programmatic_fill_while_read_only(self):
        self.p.show_item(_flow('request'))             # read-only now
        self.p.resp_txt.set_content('HTTP/1.1 418 Teapot')
        self.assertEqual(self.p.resp_txt.get('1.0', 'end-1c'),
                         'HTTP/1.1 418 Teapot')
        self.p.show_item(_flow('response'))            # refresh via fill_body
        self.assertIn('200', self.p.resp_txt.get('1.0', 'end-1c'))
        self.assertEqual(self.p.resp_body_txt.get('1.0', 'end-1c'), 'hello')
        self.p.show_item(_flow('request'))             # cleared while RO
        self.assertEqual(self.p.resp_body_txt.get('1.0', 'end-1c'), '')

    def test_response_edit_reaches_forward(self):
        self.p.show_item(_flow('response'))
        self.p.resp_body_txt.delete('1.0', 'end')
        self.p.resp_body_txt.insert('1.0', 'EDITED')
        head, body = self.p._edited_head_body()
        self.assertIn('200', head)
        self.assertEqual(body({'Content-Type': 'text/plain'}), b'EDITED')

    def test_request_edit_in_request_phase(self):
        self.p.show_item(_flow('request'))
        self.p.body_txt.delete('1.0', 'end')
        self.p.body_txt.insert('1.0', 'req=2')
        head, body = self.p._edited_head_body()
        self.assertTrue(head.startswith('POST /x'))
        self.assertEqual(body({'Content-Type': 'text/plain'}), b'req=2')


if __name__ == '__main__':
    unittest.main()
