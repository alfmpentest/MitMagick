"""app.import_har() replace-vs-merge branch logic (graph-only), driven headless.

import_har is an `app` method; the replace/merge prompt stays on the Tk thread,
then the parse + apply runs on a worker reporting into a ProgressPopup. We call
it with a FAKE self (wired to the real Tk root + ui queue via _progress_app) and
a monkeypatched messagebox.askyesnocancel, then pump the queue until it ends.

Branches under test:
  Yes    → graph_panel.clear() + session.clear_nodes(), then import (replace)
  No     → no clear, additive merge
  Cancel → abort before importing
  empty graph → no prompt shown at all, import proceeds
Scope is graph-only; proxy history store is exercised via a fake too.
"""
import os
import unittest

from _bootstrap import mitmagick
from _progress_app import wire, pump_until, capture_popups, done

SAMPLE_HAR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "fixtures", "sample.har")
import_har = mitmagick.app.import_har        # unbound method


class FakeGraph:
    def __init__(self, nodes=None):
        self.nodes = list(nodes or [])
        self.added = []
        self.cleared = False

    def clear(self):
        self.cleared = True
        self.nodes = []

    def add_node(self, node):
        self.added.append(node)
        self.nodes.append(node)


class FakeSession:
    def __init__(self):
        self.clear_nodes_called = 0
        self.nodes_put = 0
        self.history_put = 0

    def clear_nodes(self):
        self.clear_nodes_called += 1

    def put_node(self, node):
        self.nodes_put += 1

    def put_history(self, rec):
        self.history_put += 1


class FakeVar:
    def set(self, v):
        pass


class FakeApp:
    """Minimal stand-in exposing exactly what import_har touches."""
    def __init__(self, graph_nodes=None):
        self.graph_panel = FakeGraph(graph_nodes)
        self.session = FakeSession()
        self.proxy_panel = None
        self.count_var = FakeVar()
        self._statuses = []

    def _status(self, msg):
        self._statuses.append(msg)

    def _har_graph_add(self, node):
        # import_har hands each node to _har_graph_add (the dup/revisit rule,
        # covered in test_dup_nodes.HarImportDupTest); only the branch logic is
        # under test here, so record the node as the real one would.
        self.graph_panel.add_node(node)
        self.session.put_node(node)


class ImportHarBranch(unittest.TestCase):
    def setUp(self):
        self._orig_ask = mitmagick.messagebox.askyesnocancel

    def tearDown(self):
        mitmagick.messagebox.askyesnocancel = self._orig_ask

    def _run(self, answer, graph_nodes):
        calls = {"n": 0}

        def fake_ask(*a, **k):
            calls["n"] += 1
            return answer
        mitmagick.messagebox.askyesnocancel = fake_ask
        app = wire(FakeApp(graph_nodes=graph_nodes))
        with capture_popups() as pops:
            import_har(app, path=SAMPLE_HAR)
            if answer is not None:
                self.assertTrue(pump_until(app, lambda: done(pops)))
                self.assertEqual(pops[0].state, 'ok')
            else:
                self.assertEqual(pops, [])        # cancelled before the popup
        return app, calls["n"]

    def test_yes_replaces(self):
        app, asked = self._run(True, graph_nodes=[mitmagick.SiteNode("pre://x")])
        self.assertEqual(asked, 1)
        self.assertTrue(app.graph_panel.cleared)
        self.assertEqual(app.session.clear_nodes_called, 1)
        self.assertEqual(len(app.graph_panel.added), 3)  # sample.har = 3 entries

    def test_no_merges(self):
        app, asked = self._run(False, graph_nodes=[mitmagick.SiteNode("pre://x")])
        self.assertEqual(asked, 1)
        self.assertFalse(app.graph_panel.cleared)
        self.assertEqual(app.session.clear_nodes_called, 0)
        self.assertEqual(len(app.graph_panel.added), 3)  # merged in

    def test_cancel_aborts(self):
        app, asked = self._run(None, graph_nodes=[mitmagick.SiteNode("pre://x")])
        self.assertEqual(asked, 1)
        self.assertFalse(app.graph_panel.cleared)
        self.assertEqual(len(app.graph_panel.added), 0)  # nothing imported
        self.assertEqual(app.session.history_put, 0)

    def test_empty_graph_no_prompt(self):
        # graph empty → the replace/merge question is never asked; import proceeds.
        def boom(*a, **k):
            raise AssertionError("askyesnocancel must not be called on empty graph")
        mitmagick.messagebox.askyesnocancel = boom
        app = wire(FakeApp(graph_nodes=[]))
        with capture_popups() as pops:
            import_har(app, path=SAMPLE_HAR)
            self.assertTrue(pump_until(app, lambda: done(pops)))
        self.assertEqual(len(app.graph_panel.added), 3)
        self.assertFalse(app.graph_panel.cleared)


if __name__ == "__main__":
    unittest.main()
