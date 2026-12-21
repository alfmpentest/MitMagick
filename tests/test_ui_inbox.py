"""Worker threads never touch Tk: results come back through a UiInbox drained
on the UI thread; once the widget is destroyed posts are dropped (a plain flag).
Repeater closed mid-send → no 'main thread is not in main loop'."""
import threading
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()


def pump(cond, secs=3.0):
    end = time.monotonic() + secs
    while not cond() and time.monotonic() < end:
        _root.update()
        time.sleep(0.01)
    return cond()


@unittest.skipIf(_root is None, 'no display')
class Inbox(unittest.TestCase):
    def test_post_from_thread_runs_on_ui_thread(self):
        f = R.tk.Frame(_root)
        box = R.UiInbox.of(f)
        ran = []
        t = threading.Thread(target=lambda: box.post(
            lambda: ran.append(threading.current_thread() is threading.main_thread())))
        t.start()
        t.join()
        self.assertTrue(pump(lambda: ran))
        self.assertEqual(ran, [True])
        self.assertIs(R.UiInbox.of(f), box)
        f.destroy()
        settle()

    def test_closed_after_destroy_drops_posts(self):
        f = R.tk.Frame(_root)
        box = R.UiInbox.of(f)
        f.destroy()
        self.assertTrue(box.closed)
        ran = []
        box.post(lambda: ran.append(1))
        pump(lambda: False, 0.15)
        self.assertEqual(ran, [])
        settle()


@unittest.skipIf(_root is None or not R.REQUESTS_AVAILABLE, 'display / requests')
class RepeaterClosedMidSend(unittest.TestCase):
    def test_no_tk_from_worker(self):
        node = R.ProxyHistoryDialog._node_from_record(
            {'method': 'POST', 'url': 'http://h.test/x', 'req_headers': {},
             'req_body': 'a=1', 'status': 200, 'reason': 'OK',
             'resp_headers': {}, 'resp_body': ''})
        dlg = R.RequestEditorDialog(_root, node)
        _root.update()
        gate, done = threading.Event(), threading.Event()
        errors = []

        def fake_send(*a, **k):
            gate.wait(5)
            return None, '[Send error: x]'

        orig_hook = threading.excepthook
        threading.excepthook = lambda args: errors.append(args.exc_value)
        try:
            with mock.patch.object(R, 'send_raw_request',
                                   side_effect=lambda *a, **k: (fake_send(), done.set())[0]):
                dlg._send_http()
                _root.update()
                dlg.destroy()                       # closed while in flight
                gate.set()
                self.assertTrue(done.wait(5))
                time.sleep(0.1)
                pump(lambda: False, 0.2)
        finally:
            threading.excepthook = orig_hook
            settle()
        self.assertEqual(errors, [])


class Labels(unittest.TestCase):
    def test_xml_svg_html_labels(self):
        self.assertEqual(R._pretty_label('xml', 'application/xml', '<r/>'), 'XML')
        self.assertEqual(R._pretty_label('xml', 'image/svg+xml', '<svg/>'), 'SVG/XML')
        self.assertEqual(R._pretty_label('xml', '', '<?xml version="1.0"?><svg/>'),
                         'SVG/XML')
        self.assertEqual(R._pretty_label('html', 'text/html', '<p>'), 'HTML')

    def test_leading_comment_does_not_make_xml_html(self):
        self.assertEqual(R.detect_lang('', '<!-- gen --><root><a/></root>'), 'xml')
        self.assertEqual(R.detect_lang('', '<!-- x --><html></html>'), 'html')


if __name__ == '__main__':
    unittest.main()
