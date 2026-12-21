"""Phase-1: SQLite SessionStore round-trip (feature #10, §4).

Includes the export_json() -> import_json() regression backend explicitly asked
for. All stores use a TEMP db path — never the real ~/.mitmagick/session.db.
"""
import os
import tempfile
import unittest

from _bootstrap import mitmagick

SessionStore = mitmagick.SessionStore
SiteNode = mitmagick.SiteNode
Context = mitmagick.Context
User = mitmagick.User
ReplacerRule = mitmagick.ReplacerRule
BreakpointRule = mitmagick.BreakpointRule


def history_rec(i, **extra):
    rec = {"id": i, "method": "GET", "url": f"https://ex.com/{i}",
           "status": 200, "req_body": "", "resp_body": "hello",
           "tags": [], "note": "", "flag": ""}
    rec.update(extra)
    return rec


class SessionStoreBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mitmagick-test-")
        self.db = os.path.join(self.tmp, "session.db")
        self.store = SessionStore(self.db)
        # Guard: we must never touch the user's real session DB.
        self.assertNotEqual(os.path.abspath(self.store.path),
                            os.path.abspath(str(mitmagick.SESSION_DB_FILE)))

    def tearDown(self):
        try:
            self.store.close()
        finally:
            import shutil
            shutil.rmtree(self.tmp, ignore_errors=True)

    def _populate(self, store):
        store.put_history(history_rec(1))
        store.put_history(history_rec(2, tags=["auth"], note="n", flag="red"))
        n = SiteNode("https://ex.com/a", "page")
        n.status_code = 200
        store.put_node(n)
        store.put_context(Context(name="prod", include_regex=[r"ex\.com"],
                                  users=[User(name="alice")]))
        store.put_replacer(ReplacerRule(target="resp_body", match="x",
                                        replacement="y"))
        store.put_breakpoint(BreakpointRule(method="POST", url_regex="/login"))
        store.set_meta("active_context_id", "ctx-1")
        store.set_meta("forced_user_id", "usr-1")


class StoreCrud(SessionStoreBase):
    def test_schema_version_stamped(self):
        self.assertEqual(self.store.SCHEMA_VERSION, 1)
        v = self.store._conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(v, 1)

    def test_history_crud_and_ordering(self):
        self.store.put_history(history_rec(2))
        self.store.put_history(history_rec(1))
        recs = self.store.load_history()
        self.assertEqual([r["id"] for r in recs], [1, 2])  # sorted by id
        self.store.delete_history(1)
        self.assertEqual([r["id"] for r in self.store.load_history()], [2])
        self.store.clear_history()
        self.assertEqual(self.store.load_history(), [])

    def test_update_annotation(self):
        self.store.put_history(history_rec(5))
        self.store.update_annotation(5, {"tags": ["sqli"], "note": "poc",
                                         "flag": "green"})
        rec = self.store.load_history()[0]
        self.assertEqual(rec["tags"], ["sqli"])
        self.assertEqual(rec["note"], "poc")
        self.assertEqual(rec["flag"], "green")

    def test_update_annotation_noop_when_record_absent(self):
        # Must not raise and must not create a phantom record.
        self.store.update_annotation(999, {"tags": ["x"]})
        self.assertEqual(self.store.load_history(), [])

    def test_node_round_trip(self):
        n = SiteNode("https://ex.com/a", "endpoint")
        n.status_code = 201
        self.store.put_node(n)
        loaded = self.store.load_nodes()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0].url, "https://ex.com/a")
        self.assertEqual(loaded[0].node_type, "endpoint")
        self.assertEqual(loaded[0].status_code, 201)

    def test_node_keyed_by_url_upserts(self):
        n = SiteNode("https://ex.com/a", "page")
        self.store.put_node(n)
        n2 = SiteNode("https://ex.com/a", "endpoint")
        self.store.put_node(n2)
        self.assertEqual(len(self.store.load_nodes()), 1)

    def test_context_replacer_breakpoint_round_trip(self):
        self._populate(self.store)
        ctxs = self.store.load_contexts()
        self.assertEqual(len(ctxs), 1)
        self.assertEqual(ctxs[0].name, "prod")
        self.assertEqual(len(ctxs[0].users), 1)
        self.assertEqual(self.store.load_replacer()[0].target, "resp_body")
        self.assertEqual(self.store.load_breakpoints()[0].method, "POST")

    def test_meta(self):
        self.store.set_meta("k", "v")
        self.assertEqual(self.store.get_meta("k"), "v")
        self.assertEqual(self.store.get_meta("missing", "d"), "d")

    def test_load_all(self):
        self._populate(self.store)
        alld = self.store.load_all()
        self.assertEqual(len(alld["history"]), 2)
        self.assertEqual(len(alld["nodes"]), 1)
        self.assertEqual(len(alld["contexts"]), 1)
        self.assertEqual(alld["active_context_id"], "ctx-1")
        self.assertEqual(alld["forced_user_id"], "usr-1")


class StorePersistenceAndSnapshot(SessionStoreBase):
    def test_reopen_same_file_keeps_data(self):
        self._populate(self.store)
        self.store.close()
        reopened = SessionStore(self.db)
        try:
            self.assertEqual(len(reopened.load_history()), 2)
            self.assertEqual(len(reopened.load_contexts()), 1)
        finally:
            reopened.close()

    def test_snapshot_is_independent_copy(self):
        self._populate(self.store)
        dest = os.path.join(self.tmp, "snap.db")
        self.assertTrue(self.store.snapshot(dest))
        self.assertTrue(os.path.exists(dest))
        snap = SessionStore(dest)
        try:
            self.assertEqual(len(snap.load_history()), 2)
        finally:
            snap.close()
        # Mutating the snapshot must not affect the live store.
        snap2 = SessionStore(dest)
        snap2.clear_history()
        snap2.close()
        self.assertEqual(len(self.store.load_history()), 2)


class StoreJsonRoundTrip(SessionStoreBase):
    def test_export_import_round_trips_identically(self):
        self._populate(self.store)
        exported = self.store.export_json()

        db2 = os.path.join(self.tmp, "other.db")
        other = SessionStore(db2)
        try:
            other.import_json(exported, replace=True)
            self.assertEqual(other.export_json(), exported)
        finally:
            other.close()

    def test_export_has_version_and_sections(self):
        exported = self.store.export_json()
        self.assertEqual(exported["version"], SessionStore.SCHEMA_VERSION)
        for key in ("history", "nodes", "contexts", "replacer", "breakpoints",
                    "active_context_id", "forced_user_id"):
            self.assertIn(key, exported)

    def test_import_replace_clears_first(self):
        self._populate(self.store)
        self.store.import_json({"history": [history_rec(99)]}, replace=True)
        recs = self.store.load_history()
        self.assertEqual([r["id"] for r in recs], [99])
        self.assertEqual(self.store.load_contexts(), [])

    def test_import_merge_keeps_existing(self):
        self.store.put_history(history_rec(1))
        self.store.import_json({"history": [history_rec(2)]}, replace=False)
        self.assertEqual([r["id"] for r in self.store.load_history()], [1, 2])


if __name__ == "__main__":
    unittest.main()
