# MitMagick tests

Owned by the Quality Analyst. See `TEST_PLAN.md` for the full per-feature plan.

## Running

No third-party deps required — the suite uses the stdlib `unittest` runner
(pytest is not installed in this environment; if it gets added later it can run
these same `TestCase`s unchanged).

```sh
# from the repo root
python3 -m unittest discover -s tests -p "test_*.py" -v
```

`tests/_bootstrap.py` puts the repo root on `sys.path` and does `import mitmagick`.
Every test imports `from _bootstrap import mitmagick`.

Widget tests get the Tk root from `tests/_tk.py` (`root()`, never `tk.Tk()`: a second interpreter silently breaks images/Variables) and call `settle()` in tearDown; QA widget modules also assert at tearDownModule that `~/.mitmagick/settings.json` was not modified (`settings_stamp()`) (gc on the main thread, so a stray PhotoImage isn't finalised on a proxy worker thread and hang it).

## Headless contract (blocker Q-IMP-1)

The whole unit suite relies on `import mitmagick` being **side-effect-free**: no Tk
root, no network, no mainloop at import. This is verified to hold today (imports
with `$DISPLAY` unset, `tkinter._default_root` stays `None`). If a future change
breaks it, `_bootstrap` import fails first and every test errors — that's the
signal to push the offending module-level side effect behind a function.

Testable logic should take **plain data**, not live Tk widgets, so it can be
called as `mitmagick.<name>(...)` headless.

## Current coverage (807 tests, all green)

Regression baseline (pre-existing code):

| File | Covers | Feature |
|------|--------|---------|
| `test_show_404.py` | 404 probes kept as nodes but reported as misses, Filter ▸ By status code ▸ 404 toggle, count/report/Wizard exclusions | Site Structure 404s |
| `test_structure_filters.py` | Options ▸ Filter ▸ By type / By status code sub-menus and View ▸ Show duplicates in both the Site Structure and Node Inspector menus; per-graph status filter | Site Structure filters |
| `test_scan_results.py` | Scan Results popup: Browser / Fuzzing / Tech tabs, Domain ▾ on the tab line, per-scan summaries, run status; Browser/Fuzzing scans start no tech scan | Scan Results |
| `test_export_tech.py` | Export current site / Export all sites save the tech scan results (tech-only hosts too) and scan run status; Import site(s) restores them | Export / Import |
| `test_scan_delay.py` | per-request Delay spinbox (float) in fuzzer/browser, delay overrides mode pacing | Scan delay |
| `test_tech_scan_manage.py` | Manage tech-scan payloads reach the probes, popup gathers, single-choice controls are circles | Tech-scan payloads / circle indicators |
| `test_safety_list.py` | blacklist/whitelist matching, scan gates, Safety tab and browser-scan Type | Safe-path lists |
| `test_fuzz_combinations.py` | subfolder × extension path generation, budgets, real HTTP probing, Manage fuzzer-scan controls | Fuzzing scan combinations |
| `test_history_layout.py` | History popup: quarter-screen minimum, annotation row and controls stay visible at it in every style and font size | Proxy History layout |
| `test_styles.py` | style table, contrast, live switching and its round trip to Classic, Interface picker | Settings ▸ Interface ▸ Style |
| `test_kb_portswigger.py` | knowledge base: the PortSwigger base loads (practice sections pruned), per-request relevant() search (content, budget), compact index, Wizard context carries the hits; bundled data: every lab has its solution, cheat-sheet lists payload-only (no dups/blank/CR), PS- copies in XSS/SQLi/SSRF/Open redirect | knowledge base |
| `test_wizard_modelfile.py` | any Ollama model runs as the Wizard: Modelfile.wizard-ai SYSTEM + PARAMETERs sent with every request, Manage AI temperature wins, file edits picked up | model choice |
| `test_wizard_disable.py` | Manage AI ▸ Wizard Enable/Disable: empty character place, plain text box, live toggle | Wizard without the character |
| `test_auth_mutations.py` | existing 6 auth modes via `scan._auth_mutations` | #11 baseline (before NTLM/mTLS) |
| `test_sitenode_roundtrip.py` | `SiteNode.to_dict`/`from_dict` JSON round-trip | #10 (JSON must not regress) |
| `test_proxy_parse.py` | `_read_http_message` Content-Length + chunked | #1–4 proxy foundation |
| `test_raw_http.py` | `helper.parse_raw_request/response`, split/combine body | #1,#13,#14 replay/fuzz foundation |
| `test_filters.py` | `helper._make_int_matcher`, `_passes_filters` | #6 rich-filter foundation |

Phase-1 landed callables (see `../docs/backend-contracts.md`):

| File | Covers | Feature |
|------|--------|---------|
| `test_credential.py` | `blank_credential`/`normalize_credential`, `CREDENTIAL_TYPES/FIELDS` (+ntlm/mtls, legacy `scheme`) | #11 §1 |
| `test_context_user.py` | `Context.in_scope`/`.user`, `User`/`Context` round-trip, `blank_session_config` | #9 §2/§2a |
| `test_breakpoint_rule.py` | `BreakpointRule.matches` (phase/method/url/header/body, AND, bad-regex, round-trip) | #2 |
| `test_replacer_rule.py` | `ReplacerRule` shape/targets/round-trip (apply-engine not landed) | #3 |
| `test_annotation.py` | `blank_annotation`/`annotation_of`/`HISTORY_FLAGS` | #5 |
| `test_session_store.py` | `SessionStore` CRUD/snapshot/`export_json`↔`import_json` round-trip (temp DB only) | #10 §4 |
| `test_fuzz.py` | `fuzz_process_payload` + `fuzz_gen_number_range/bruteforce/regex` | #14 |
| `test_replacer_engine.py` | `apply_replacers` (header set/add/delete, body/firstline, url-gate, phase, fail-closed, no-mutate) + `_raw_header_block` | #3 |
| `test_breakpoint_gate.py` | `InterceptProxy._should_break` + `apply_replacer` in-place (no network, `port=0`) | #2 |
| `test_reports.py` | `report_build` summary + HTML/MD/XML/JSON exporters (determinism, escaping, empty, fingerprint shapes) | #15 |
| `test_history.py` | `history_matches_filter`/`history_filter`/`history_search`/`history_search_haystack`/`history_diff` | #5–8 |
| `test_har.py` | `parse_har` (dict/JSON/bytes, Host synth, status 0→None, tolerance, unique int ids) + `sample.har`/`malformed.har` | #4 (HAR) |
| `test_discovery.py` | `parse_robots`/`parse_sitemap`(+gzip)/`parse_git_config`/`parse_git_index`(DIRC)/`parse_svn_entries` | #6/#12 |
| `test_media.py` | `detect_media`/sniff/ext/kind, data: URIs, `write_temp`/`open_external`, `media_record_fields`, `resp_bytes` via SessionStore/HAR/SiteNode, `show_media` setting | #17 |
| `test_media_preview.py` | inline previews (pure): `media_tool`/`media_probe`/`media_preview`/argv builders/`media_preview_file`, size/frame/pixel caps, missing-tool + no-Pillow fallbacks, corrupt media (real files generated with ffmpeg) | #17 |
| `test_media_view.py` | Response Body `MediaView`/`_MediaPlayer` under Xvfb: raw-text toolbar row, card layout, GIF stepping, video play/pause/seek, no orphan ffmpeg/ffplay (pgrep), fallbacks, LRU cache | #17 |
| `test_proxy_graph_qa.py` | proxy → Site Structure edge cases with real Firefox header shapes: plain HTTP (no Sec-Fetch-*), parent cycles (graph cleared / proxy started mid-session), off-scope Referer, scan↔browse `/b` vs `/b/` merge, redirects (http→https, ports), scanning gate, response headers, resp_bytes, `norm_url` | proxy graph |
| `test_tree_order.py` | Site Structure render: arrival order (roots + siblings, not alphabetical), nesting under an already-inserted parent, child-before-parent, parent cycle; end-to-end via the proxy feed (Referer chain, revisit, stable rebuild) and the scanner feed (entrance → landing → crawl order) | proxy graph |
| `test_stable_hscroll.py` | horizontal scrollbar sized to the longest line of the whole text: constant thumb while scrolling vertically, position kept through short lines, edits/undo re-measured, every text box wired | Text boxes |
| `test_disassemble.py` | WebAssembly .wasm → WAT disassembler (static, never runs it): full listing (types/imports/exports/func bodies/data), control-flow nesting + locals, ASCII strings surface a hidden flag, section summary + Identify, malformed/truncated tolerated; the Disassembler dialog mirrors the Deobfuscator (view dropdown, Identify, Disassemble button, input|output panes, notes, Options, Send to Graph); Send to Disassembler present in Site Structure / Node Inspector / History and warns on non-wasm | WASM disassembler |
| `test_encrypt.py` | Options ▸ Encrypt: every hash generator against hashcat's published example hashes, and the popup (one hash per line, wordlist + cap, greyed options, skipped texts) |
| `test_codec_xor.py` | Encode/Decode parameterised codings: XOR with a repeating multi-byte key (numbers / big hex number / text), Caesar·ROT-N letter shift (=ROT13 at 13); the parameter is one inline text line under Coding, enabled only when such a coding is picked; worked picoCTF XOR-8 example, warns on empty key / bad shift | Encode/Decode |
| `test_proxy_graph_edges.py` | Site Structure parent edge cases: SSO cross-host hop walks back to the same-host ancestor; SPA pushState route → placeholder node (reused, updated in place); Referrer-Policy origin/strict-origin/no-referrer fallback to the last page (header + meta, gated on a declared policy, typed URL stays root); GET vs POST same URL = two nodes (`url [POST]`); scanner records the separate login page between entrance and landing | proxy graph |
| `test_composite_key_urls.py` | guard for the `url [METHOD]` node key: `SiteNode.wire_url` = req_url; Set Shell under a POST node and the scanner's unsent-POST auto-probe (whitelist / destructive check / `_replay`) never see ' [POST]' | proxy graph |
| `test_ai_badges.py` | status-bar badges: `ai_badge_state` OFF/ERR/OK + colour (app start & untested host → OFF, failed test → ERR, passed → OK, saved result seeded at start); Manage AI: saved result shown on reopen, host edit → 'Not tested', model dropdown filled from the test, missing library → ERR, no provider picker / Claude fields; live badge text '<Label>: OK/ERR'; Claude backend removed (no names, retired settings keys dropped on load) | AI config |
| `test_version.py` | v1.0 on the About page + HAR `creator.version`; no leftover 2.x version in README/install.sh/mitmagick/*.py | version |
| `test_body_fidelity_qa.py` | byte-faithful bodies end to end: History box char count = bytes, read_body exact (images, gzip-decoded request, latin-1, >2 MB, literal ␀), History → Repeater send byte-exact on the wire (local echo server) | body fidelity |
| `test_body_views_qa.py` | Options ▸ View Decompress/Pretty-print bodies across Proxy/History/Repeater/Fuzzer/Inspector: live re-render + notes, unedited sends byte-exact for every toggle combo (Repeater, Fuzzer, intercept), compressed-view edits not double-gzipped, Content-Encoding removed/changed, Inspector image/gzip/latin-1 nodes (settings patched in memory) | body views |
| `test_unformat_qa.py` | edits in a pretty-printed body mapped back to the original layout (`_unformat_edit`): unit cases, seeded JSON property fuzz, end to end through Repeater / Proxy intercept / Fuzzer with gzip + Decompress on/off | pretty edits |
| `test_syntax.py` | `highlight_spans` invariants + per-lang (JS/JSON/HTML/XML/HTTP/form), `detect_lang`, `SYNTAX_COLORS`, cap + perf | #18 |
| `test_proxy_capture.py` | real InterceptProxy HTTP/HTTPS → History record; held port → start() fails; self-probe, `start_any`, app `_start_proxy`/`_open_browser`/`_proxy_node` | #19 port collision (WSL) |
| `test_ca_trust.py` | `_ensure_firefox_ca_trust` Linux/WSL: NSS → system store → sudo -n/pkexec → warning | #19 |
| `test_browser_harness.py` | self-tests of `_browser_harness.py` (headless WSL/WSLg env, Popen/run recorder); real NSS `install_ca_into_nss_profile` import (skips without certutil) | #19 |
| `test_install_script.py` | `install.sh` static checks: APT_PKGS has firefox-esr + libnss3-tools, Mozilla repo signed-by + pin ≥1000, `bash -n` | #19 |
| `test_wscodec.py` | `ws_encode_frame`/`ws_decode_frame`/`ws_iter_frames` (mask, 16/64-bit len, partial) + `parse_sse`/`sse_iter_events` | #1 (codec) |
| `test_ws_payload.py` | `ws_payload_to_display`/`ws_display_to_payload` (hex/text round-trip) + `ws_frame_banner` | #1 (editor) |
| `test_ws_gate.py` | `ws_should_break` (no break-all) + `bytes_to_hex`/`hex_to_bytes` (strict) + threaded `intercept_ws_frame`/`resolve_ws` + `ws_replay` fail | #1 (live intercept) |
| `test_csrf.py` | `find_csrf_tokens` (input/meta, order-swap, custom names) + `csrf_body_has_token` + `csrf_refresh_body` (urlencoded/JSON) | #7/#13 |
| `test_auth_kwargs.py` | `auth_requests_kwargs` NTLM graceful-degrade + mTLS cert/key/CA/encrypted-warn + 6-types-transportless + `_clean_auth_kwargs` | #8/#11 |
| `test_proxy_post.py` | **integration:** plain-HTTP POST body survives client→proxy→origin (regression for the double-read fix) | proxy regression |
| `test_force_user.py` | `forced_auth_for` precedence/scope-gate/no-op + `select_context_credential` + `apply_credential` | #9 injection |
| `test_import_har_branch.py` | `app.import_har` replace/merge/cancel branch (fake self + monkeypatched messagebox, no Tk) | #4 HAR graph merge |
| `test_login_creds.py` | `scan._fill_and_submit` uses real creds when supplied, probe only as fallback (fake form/driver) | auth-scan creds fix |
| `test_build_har.py` | `build_har` (reverse of parse_har): `parse_har(build_har(recs))` round-trip preserves method/url/status/headers/bodies/httpVersion (HTTP/1.1+HTTP/2); empty/None tolerant; app_version in creator | #4 HAR export |
| `test_file_picker.py` | MitMagick file picker (replaces Tk's file dialog in every `filedialog.ask*`): filetype parsing/matching, dotfiles hidden, preview, save extension, dir mode, Cancel returns ''/(); layout (Places · list · Preview side by side, path bar stays left of Filter, no type dropdown, Cancel rightmost); Options ▾ right of Filter: Manage places (Default category, create/edit/delete, several places selectable — Delete removes them all, Edit/Create warn, categories created/removed with their places, settings mocked) and Search (breadth-first filesystem name search revealing the hit); no cheat-sheet category is injected (cheat sheets live only in the Tips reader) | file picker |
| `test_rightclick_select.py` | Right-click selects like a left-click on every table (Treeview) and list (Listbox): an unselected item is selected (with its select event) before the right-click menu opens; an already-selected item keeps the multi-selection; file picker: place1 selected, right-click place2 → Edit edits place2 | right-click |
| `test_search_popup.py` | Options ▾ ▸ Search in every window (no inline search bars left); popup = text line + ◀ ▶ only; acts on the active widget (box → box / its req+resp group, table → selected rows / every row, Site Structure → selected / all nodes shown in the Node Inspector); nothing active → warning | Search popup |
| `test_fuzz_search_all.py` | `RowsSearchController`: Search all over every row's full content, Search over selected rows, ◀ ▶ through each hit in a row's boxes then the next row, rehighlight after reload | Search popup |

**SessionStore tests always use a temp DB path — never the real
`~/.mitmagick/session.db`; a setUp guard asserts this.**

## Fixtures (`tests/fixtures/`)

`sample.har`, `malformed.har`, `robots.txt`, `sitemap.xml`, `sitemap.xml.gz`,
`sitemap_index.xml`, `git_config`, `git_HEAD`, `svn_entries`, `wordlist.txt`,
`diff_request_a.txt`, `diff_request_b.txt`. Ready for the parsers to land.

## All features landed & unit-covered

Every feature in the batch (#1–#8 + Phase 1) now has unit coverage. What's left
is non-unit by nature:
- the **manual GUI checklists** (`tests/manual/`) — the human verification pass
  for dialogs, the live WS/HTTP intercept UI, and the NTLM/mTLS network legs.

Binary/control-char fixtures (`svn_entries`, `git_index`) are regenerated by
`fixtures/_gen_binary_fixtures.py` — run it if those parsers change shape.

### Split by nature
- **Pure/importable logic → unit tests** (this dir): parsers, matchers, rule
  engines, SQLite store, report/payload builders, WS codec + gate, CSRF,
  auth mappers.
- **Tk dialogs / live intercept / real network (NTLM/mTLS/WS relay) → manual
  checklists** (`tests/manual/`).

## Manual GUI checklists (`tests/manual/`)

The checklists cover the dialog/overlay legs that can't be driven headless —
Auth, Contexts/Users/Force-User, History (annotate/filter/search/diff), session
persistence, proxy intercept (WS/SSE/breakpoints/Replacer), discovery, fuzzer,
reports. Each step is written action → expected result. See
`manual/README.md`.

## Testability note (RESOLVED)

`InterceptProxy(port=0)` is import-safe, needs no network, and (since backend's
lazy-`ProxyCA` fix) has **no filesystem side effect on construction** — the CA in
`~/.mitmagick/ca/` is only minted on `.available()` / listener start. Verified:
constructing `ProxyCA` leaves `ca_cert` None and touches no files.
`test_breakpoint_gate.py` still builds one controller per class (cheap, fine).
