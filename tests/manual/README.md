# Manual GUI test checklists

MitMagick is a Tk app; the dialog/overlay behavior that can't be driven headless
is verified by hand against these checklists. Unit-testable logic lives in
`../` (see `../TEST_PLAN.md` for the unit-vs-manual split per feature).

## How to run a pass

1. Launch the app from the repo root (e.g. `./install.sh` deps first, then the
   normal entry point).
2. Work through the relevant `checklist-*.md`, one numbered step at a time.
3. For each step record **PASS / FAIL / N/A** and, on FAIL, what you saw.
4. File FAILs back to the owning session (backend/frontend) via the PM with the
   checklist id + step number.

Each step is written as **action → expected result**. "DB" refers to
`~/.mitmagick/session.db`; back it up before a destructive step.

## Checklists

| File | Feature | Owner surface |
|------|---------|---------------|
| `checklist-auth.md` | #11 Auth (NTLM, mTLS + existing) | Auth dialog |
| `checklist-context-users.md` | #9 Contexts/Users/Force-User | Context mgmt dialog + selectors |
| `checklist-history.md` | #5–8 History tags/notes/flags, filter, search, diff | History popup |
| `checklist-session-persist.md` | #10 autosave/snapshot/reload | app lifecycle |
| `checklist-proxy-intercept.md` | #1–3 WS/SSE intercept, breakpoints, Replacer | Proxy panel |
| `checklist-ws-live-intercept.md` | #1 live WS-frame pause/edit/forward/drop | Proxy panel (WS) |
| `checklist-discovery.md` | #12–13 robots/sitemap/VCS seeds, anti-CSRF | Scan flow |
| `checklist-fuzzer.md` | #14 generators/processors (GUI wiring) | Fuzzer dialog |
| `checklist-reports.md` | #15 HTML/MD/XML-JSON export | Report dialog |
| `checklist-media-syntax.md` | Media display, Show-media toggle, syntax highlighting | Proxy/Fuzzer/Repeater/History |

## Scripted helpers

Some checklist steps are automated against the real widgets/proxy (results in
`RESULTS-*.md`):

- `gui_smoke_media_syntax.py` — needs a display: `xvfb-run -a python3 tests/manual/gui_smoke_media_syntax.py [shot_dir]`
- `e2e_proxy_media_capture.py` — real InterceptProxy + local upstream, no GUI.
