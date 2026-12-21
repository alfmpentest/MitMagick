# Results — checklist-media-syntax.md (pass 1, 2026-10-22, QA)

Scripted pass against the real Tk widgets under Xvfb plus the real proxy
(no human at the screen). Re-run both with:

    xvfb-run -a python3 tests/manual/gui_smoke_media_syntax.py [shot_dir]   # 37 checks
    python3 tests/manual/e2e_proxy_media_capture.py                          # 17 checks

Result: **54/54 scripted checks PASS**. Unit suite 487/487 green.

| Step | Result | How verified |
|------|--------|--------------|
| A1 toggle in Options ▾ | PASS (code + rows) | `build_codec_menus(show_media=True)` in Proxy (proxy.py), Repeater + Fuzzer (dialogs.py); `media_toggle_rows()` in History `_history_options`; row label ☑/☐ asserted |
| A2 all four panels | PASS (code) | same as A1 |
| A3 state shared | PASS | after toggle, toolkit rows and History rows both read ☐ |
| A4 persists | PASS | settings.json gets `"show_media": false` (temp settings dir); live-app settings sync unit-tested (`set_live_app`) |
| A5 default | PASS | fresh profile → True |
| B6 PNG renders | PASS | MediaView mapped, 1 PhotoImage |
| B7 GIF animates + stops | PASS | 2 frames cycle; jobs cancelled on non-media row, toggle off and `<Destroy>` |
| B8 SVG | PASS | shown, no crash |
| B9/B10 audio/video Open | PASS | ♪ Audio / ▶ Video card; ▶ Open → `open_external(temp file)` with right ext + bytes (mocked) |
| B11 wrong ctype | PASS | PNG as text/plain shown; also via proxy |
| B12 data: URI | PASS | widget + proxy capture |
| B13 gzip image | PASS | e2e: `Content-Encoding: gzip` → decoded resp_bytes |
| B14 big image / resize | PASS | 800×600 scaled 264→125 px wide after resize |
| B fallback | PASS | undecodable webp stub → details card; HTML error page as image/png → text |
| C15/C16 OFF/ON | PASS | OFF hides + no animation; ON re-renders the current row |
| D17 restart | PASS (store) | captured records survive SessionStore close/reopen; full app restart NOT RUN |
| D18 HAR export/import | PASS | e2e records through build_har/parse_har |
| E19–E22 colours | PASS | headers, JSON key≠value, JS `var`/`foo`/string/comment, HTML attrs |
| E23 re-highlight on edit | PASS | not painted at 100 ms, painted after the ~300 ms debounce; Content-Type edit re-lexes body |
| E24 large bodies | PASS | >300k chars: no colouring (0.06 s); 240k JSON: 0.27 s |
| E25 tag priority | PASS | `sel` and a raised search tag stay above `syn_*` after repaint |
| F26 Encode/Decode | PASS (selection) | `_menu_selection` returns the plain text; dialog not opened |
| F28 copy plain | PASS | selection text has no markup |
| F27 Show-Images popup | PASS (N/A → inline) | popup removed by design; no 'Show Images' row left, inline viewer covers it (B6/B12) |
| F29 fuzzer `§FUZZn§` | PASS | markers in header + JSON/form/JS body survive the repaint and are found by `FuzzerDialog._MARK_RE`; dropdown click still for a human |

## Notes (not bugs)
- `detect_lang('text/plain', '{...}')` sniffs → json (by design: JSON-as-text APIs).
- Audio cards show Duration for WAV/MP3 since backend added `media_duration` (unit-tested in `Duration`).
- Key events only reach a Text box with focus. The harness focuses before
  `<KeyRelease>`, as a typing user would.

## Still needs a human at the screen
The real Options ▾ popup look/click in each of the 4 windows, a full app
restart with an image row, the Fuzzer Positions dropdown click, and real OS-player launch (wslview /
xdg-open) on this machine.

## Doc drift (not owned by QA — reported)
`README.md` lines 17, 35, 191, 208 still describe the removed **Show Images**
popup; `mitmagick/__init__.py:48` comment says "Show-Images".
