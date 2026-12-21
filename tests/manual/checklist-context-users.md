# Manual checklist — Contexts / Users / Force-User (feature #9)

Model logic (`Context.in_scope`, `User`, round-trips, session config) is
unit-tested in `../test_context_user.py`. Here we verify the management dialog
and the selectors wired through `app.py`.

## Context management dialog
1. Create a context "Prod" with include regex `^https://ex\.com/` → saved;
   appears in the context selector.
2. Add an exclude regex `/logout` → editing persists; reopen dialog shows both.
3. Set the context auth to Bearer + a token → saved on the context (not global).
4. Edit session config: method = header, add a session token name, edit the
   csrf field list → persists across dialog close/reopen.
5. Delete a context → removed from selector; its users go with it.

## Users within a context
6. Add users "alice" and "bob", each with their own credentials → both listed.
7. Toggle bob's "enabled" off → bob no longer selectable as forced user.
8. Rename a user → reflected in the force-user selector.

## Force-User mode
9. Select context "Prod" in the context selector → `active_context_id` updates
   (verify it survives a restart — see session-persist checklist).
10. Enable Force-User and pick "alice" → outgoing proxy/replay/fuzz traffic
    carries alice's credentials (inspect a request in proxy history).
11. Switch forced user to bob → subsequent traffic switches to bob's creds.
12. Turn Force-User off → traffic reverts to the context/default auth.

## Scope enforcement
13. With "Prod" active, a URL matching the exclude regex is treated out of
    scope (not crawled / flagged), one matching include is in scope, and a
    totally unrelated host is out of scope.
