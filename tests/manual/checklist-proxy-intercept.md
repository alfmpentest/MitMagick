# Manual checklist — Proxy: WS/SSE intercept, breakpoints, Replacer (features #1–3)

Frame/SSE parse, breakpoint `.matches()` and Replacer rule shape are (or will be)
unit-tested. Here we verify the live proxy UI once the features land.

## Setup
1. Point a browser at the proxy (port from Settings ▸ Proxy, default 8080),
   install/trust the CA → HTTPS pages load through the proxy.

## WebSocket + SSE intercept/edit/replay/fuzz (#1)
2. Open a page using a WebSocket → WS frames appear in the proxy view with
   direction (sent/received) and opcode.
3. Pause on a WS frame, edit its payload, forward → the edited payload reaches
   the server (observe app behavior change).
4. Replay a WS frame → a NEW connection is opened (per contract §5), not a reuse
   of the live socket; replayed frame is sent.
5. Fuzz a WS message with a short payload list → each payload sent on its own
   replay connection.
6. Open an SSE (`text/event-stream`) endpoint → events parsed into
   event/data/id fields; multiline `data:` reassembled; comment lines ignored.
7. Edit + replay an SSE request → new connection, event stream re-read.

## Conditional breakpoints (#2)
8. Add a breakpoint: method=POST AND url_regex=`/login` → only matching flows
   pause; a GET or a non-/login POST passes straight through.
9. Add a header-regex breakpoint and a body-regex breakpoint → each pauses only
   on a matching flow.
10. `on` = response → breaks on the response phase, not the request.
11. Disable the rule → no flows pause. Re-enable → pausing resumes.
12. An invalid regex in a rule → that rule simply never fires; proxy keeps
    working (no crash, matches unit "fails-closed" behavior).

## Replacer global rewrite rules (#3)
13. Add a rule: target req_header, match `User-Agent`, replacement `recon/1` →
    every proxied request's UA is rewritten (check in history).
14. Body-substitution rule (literal) and a regex rule with a backref →
    response/request body rewritten as configured.
15. A rule scoped by url_regex only applies to matching URLs.
16. After a body rewrite, Content-Length is correct (server doesn't choke /
    truncate).
17. Disable a rule → rewrites stop. Rule ordering: two rules touching the same
    field apply in list order.

## HAR import / export (#4)  — Proxy panel ▸ Options ▾ ▸ HAR group
18. Import HAR (`tests/fixtures/sample.har`) → history + graph populate; with a
    non-empty graph the replace/merge/cancel prompt appears (branch logic is
    unit-tested in `../test_import_har_branch.py`).
19. Export HAR with non-empty history → asksaveasfilename(.har) → a valid
    HAR 1.2 file is written (open it: `log.version` == "1.2", creator
    "MitMagick", one entry per history row). Status line confirms.
20. Export HAR with EMPTY history → a showinfo ("nothing to export") appears and
    NO file is written.
21. Round-trip: Export HAR → clear/new session → Import that exported file →
    method/url/status/headers/bodies match the originals (pure round-trip is
    unit-tested in `../test_build_har.py`; this confirms the GUI wiring + file).
