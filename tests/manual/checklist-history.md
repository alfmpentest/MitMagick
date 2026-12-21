# Manual checklist — History: tags/notes/flags, filter, search, diff (features #5–8)

Annotation data model is unit-tested (`../test_annotation.py`); filter matcher
in `../test_filters.py`. Here we verify the History popup UI.

## Annotations (#5)
1. Right-click a history row → set a flag colour → row shows that colour;
   choices match HISTORY_FLAGS (red/orange/yellow/green/blue/purple + clear).
2. Add tags "auth","xss" to a row → tags shown; adding a duplicate tag doesn't
   create a second copy.
3. Add a note → note indicator appears; reopening shows the note text.
4. Clear a flag / remove a tag → reflected immediately.
5. Annotations survive app restart (persisted to the DB — see session-persist).

## Rich filter (#6)
6. Filter by method (e.g. POST only) → table narrows to POST rows.
7. Filter by status range `400-499` → only 4xx shown.
8. Filter by MIME / host / tag / flag / has-note each narrow correctly.
9. Combining two filters is AND (both must hold); clearing all filters restores
   the full list.

## Full-text regex search (#7)
10. Search a regex that matches text in a REQUEST body only → that item is
    found/highlighted.
11. Search a regex matching a RESPONSE body only → found.
12. A pattern in neither → no matches, no error.
13. Invalid regex → surfaced inline (e.g. field goes red / message), no crash.
14. A binary/image response body is skipped safely (no garbled match / freeze).

## Two-message diff (#8)
15. Select exactly two rows → "compare" view opens side-by-side.
    (Fixtures `../fixtures/diff_request_a.txt` / `_b.txt` are a known pair:
    b adds an `X-Requested-With` header and flips `remember` false→true.)
16. Added/removed/changed lines are visually distinguished for request line,
    headers, and body.
17. Comparing a row with itself → empty/"identical" diff.
