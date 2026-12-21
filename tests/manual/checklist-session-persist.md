# Manual checklist — Session persistence (feature #10)

SQLite round-trip / export↔import / snapshot logic is unit-tested
(`../test_session_store.py`). Here we verify the end-to-end app lifecycle.

> **Back up `~/.mitmagick/session.db` before this pass.**

## Autosave + reload
1. Fresh session: proxy some traffic, create a context+user, add a Replacer
   rule and a breakpoint, annotate a couple of history rows.
2. Confirm `~/.mitmagick/session.db` exists and grows (WAL files
   `session.db-wal` may appear).
3. Quit the app normally → relaunch → history, nodes/graph, contexts, users,
   Replacer rules, breakpoints, active-context + forced-user selection are ALL
   restored.
4. Hard-kill the app mid-session (not a clean quit) → relaunch → the last
   autosaved state is intact (crash safety / WAL).

## Snapshot ("Save As") + reload
5. File ▸ Save As (snapshot) to `mysave.db` → file written.
6. Make further changes in the live session.
7. Load the snapshot `mysave.db` → state matches step 5, NOT the later changes;
   the live DB is unaffected by loading a snapshot.

## JSON export/import (must still work — regression)
8. Export session to JSON → file written.
9. Clear/new session, import that JSON → full state restored identically.
10. An OLD (pre-SQLite) exported JSON still imports (backward compatibility).
11. Export → import into a fresh session → re-export → the two JSON exports are
    equivalent (matches the unit round-trip, verified by hand here end-to-end).

## Clean shutdown — no crash dialog (app `_shutdown`)
12. Close the app via the window's X button → it exits with NO crash/error
    dialog and no Tcl traceback in the terminal (regression for the always-on-close Tcl_AsyncDelete crash: `_shutdown`
    now `root.quit()` + `root.withdraw()` instead of `root.destroy()` before
    `os._exit(0)`). Verify under WSL (WSLg) and plain Linux, with the Wizard open and a
    scan/proxy running (live after()-loops + daemon threads) — the exact
    condition that used to trigger it.
13. Quit via File ▸ Exit (and after a long session with proxy + fingerprint
    pool active) → same: clean exit, geometry saved, DB intact on relaunch, no
    dialog, no hang. (Teardown order — geometry save, _fp_pool.shutdown,
    proxy.stop, browser terminate, scanner.stop, drv.quit — is unchanged.)
