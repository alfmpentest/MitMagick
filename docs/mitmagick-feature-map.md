# Burp Suite → MitMagick feature map

Reference for rewriting `mitmagick_tips.json` (PortSwigger Web Security Academy
material) so every example uses MitMagick's real UI instead of Burp's. Every
path, label, tab and menu row below was grepped from the source — do not invent
UI. When a Burp feature has no MitMagick equivalent it says **absent**, with the
closest manual workflow.

## Conventions / where things live

- **Main window:** toolbar on top; body is **Site Structure** (tree, left) |
  **Proxy** (interceptor, right); **Node Inspector** spans the full width below.
- **House rule:** in every panel the **Options ▾** dropdown (top-right) and the
  **right-click menu** are the *same* menu. "Options ▾ ▸ X" and "right-click ▸ X"
  are interchangeable. Menus open submenus on hover.
- **Shared toolkit:** every Proxy / Repeater / Fuzzer / Node-Inspector / History
  Options ▾ carries **Encode**, **Decode**, **Sign**, **Crack**, **Encrypt** (the
  `tools_rows` section), operating on the panel's text boxes / selection.
- Toolbar reads: `[ Scan Results ]
  [ Scan Settings ▾ ]  Auth Scan ▭●  [ SCAN TARGET ] [ STOP ]  …  ⚙ Settings`,
  with **Collaborator** on the bottom toolbar.

---

## Proxy (intercept, history, breakpoints, match-and-replace)

| Burp | MitMagick | Path / labels |
|------|-----------|---------------|
| Proxy ▸ Intercept is on/off | **Intercept toggle** | **Proxy** panel toolbar: **`Intercept: ON`/`OFF`** button (green/red). Greyed while a scan runs — scanning and intercepting are mutually exclusive. |
| Forward / Drop | **▶ / ✕** | Proxy toolbar: **`▶`** forwards one step (request → send it and trap the response; response → deliver it), **`✕`** drops. Greyed while Intercept is OFF. |
| Intercept **responses** | **Yes, automatic** | No separate "intercept responses" switch. With Intercept ON, after you forward a trapped *request* the proxy traps its *response* in the same four boxes; forward again to deliver. The four boxes are **Request Headers / Request Body** over **Response Headers / Response Body**; edit anything before forwarding. |
| HTTP history | **History** | Proxy Options ▾ ▸ **History** (`Proxy` section) opens **Proxy History**. Logs *every* relayed transaction (trapped or not), tagged **P**roxy / **R**epeater / **F**uzzer / **S**can in the **Type** column. |
| Match and replace | **Replacer** | **Engine exists, no editor UI.** `ReplacerRule` rewrites first-line/headers/body on request and response (and WS text frames), persisted in the session, but **no dialog sets the rules** — nothing calls `set_replacer_rules` from the UI. Treat as **absent** for a user workflow; closest manual path is editing each trapped transaction by hand in the four boxes. |
| Proxy options / listener | **Manage proxy** | Proxy Options ▾ ▸ **Manage proxy** (`Manage` section). Listener defaults `127.0.0.1:8080`. Also here: **Add Headers**, **Send body as CRLF** toggle, system-proxy and **Manage Tor** rows, **Export CA cert… / Install into system trust**. |
| Open browser | **Open Browser** | Proxy Options ▾ ▸ **Open Browser** (`Proxy` section): launches a real browser (Firefox preferred) through the proxy with the CA trusted; visited pages are recorded into the graph by `Referer`. |
| — | **Save in Site Structure** | The live intercept panel has **no save-to-graph button**. Save a transaction via **Proxy History** Options ▾ ▸ **Save in Site Structure** (one row at a time), or the Repeater/Fuzzer **Save in Site Structure**. (A proxied-browser visit is auto-added by `Referer`.) |

**Breakpoints / intercept rules:** `BreakpointRule` exists (url_regex / body_regex,
per request/response phase) and gates HTTP and WebSocket interception, but — like
Replacer — **has no editor dialog** (nothing calls `set_breakpoints` from the UI).
So conditional breakpoints are **absent** as a user feature; the usable control is
the global **Intercept: ON/OFF** toggle.

**Raw vs pretty:** editors always show **raw HTTP**. There is no Burp-style
Pretty/Raw/Hex tab switch. Body *rendering* checkboxes live in every Options ▾ ▸
View section: **Decompress bodies**, **Pretty-print bodies**, **Decode HTML
entities** and **Decode text** (off → one char per byte), all display only, plus
**Show media** (render image/audio/video responses inline). Syntax colouring is
applied automatically (OWASP ZAP-style).

---

## Repeater

| Burp Repeater | MitMagick | Path / labels |
|---------------|-----------|---------------|
| Send request to Repeater | **Send to Repeater** | Node Inspector / Site Structure right-click ▸ **Send to Repeater**. Opens the **Repeater — <url>** window. |
| Edit & resend | **Send** | Repeater button bar: **`  Send  `**. Panes: request line+headers, **request body**, **response**. Toggle **Data In** (request that fetched the node + its response) / **Data Out** (requests the node can make). |
| Reset | **Reset to original** | Repeater Options ▾ ▸ **Reset to original** (`Manage`), or the **Reset to original** button. |
| Save result | **Save in Site Structure** | Repeater Options ▾ ▸ **Save in Site Structure** (`Save` section), or the **Save in Site Structure** button on the bar — saves the request/response as a new edited node. |
| Follow redirects | **Follow redirects** | Repeater Options ▾ ▸ **Follow redirects** toggle (`Request`). Also **Auto-refresh CSRF** on the Fuzzer. |
| Response timing (time-based blind) | **Time (ms)** | Shown bottom-right of the Repeater, in History's **Time (ms)** column, and the Fuzzer results (between Length and Payload) — the signal for `SLEEP(5)`-style timing. |
| Repeater **tabs** | **absent** | Each **Send to Repeater** opens a *separate* `Repeater — …` window; there is no tab strip. Multiple requests = multiple windows. |
| Send group **in parallel** (race conditions) / **in sequence** | **absent** | No group-send / single-packet-attack / tab-group feature. Closest: the **Fuzzer** with a small payload list fires many requests (paced by its **Delay** field), but there is no synchronized "last-byte" parallel send. State this plainly in race-condition tips. |

---

## Intruder → Fuzzer

| Burp Intruder | MitMagick Fuzzer | Path / labels |
|---------------|------------------|---------------|
| Open Intruder | **Send to Fuzzer** | Right-click / Options ▾ ▸ **Send to Fuzzer** (node, History row, or Proxy). Opens **Fuzzer — <url>**. |
| Positions | **§FUZZ§ markers** | Buttons **Insert §FUZZ§**, **Insert §SIGN§**, **Insert §COLLAB§**, **Clear positions**. Mark positions in the **Headers input** box *or* the **Body input** box (or the URL path, to brute-force endpoints). Multiple positions → `§FUZZ1§`, `§FUZZ2§`, … |
| Attack type | **Modes ▾** | **Modes ▾** dropdown: **Sniper**, **Cluster bomb**, **Pitchfork** (radio group). (Burp's "Battering ram" has **no equivalent**.) |
| Payload sets | **payload list + Load Wordlist…** | Per-position payload box (one per line); **Load Wordlist…** loads a file; **Clear wordlist**. |
| Payload *types* (generators) | **Generators ▾** | **Generators ▾**: **Number range…**, **Charset brute-force…**, **Regex expand…**, **CBC bit-flip (crypto)…**, **CBC blind sweep (crypto)…**, **From file (wordlist)…**. |
| Payload *processing* (encoding) | **Processors ▾** | **Processors ▾** root options **Encoder** / **Encrypter** / **Replacer**, plus a **Manage** section (**Chain manager**, Clear encoders / encrypters / replacers). Each §FUZZn§ position carries an ordered chain of transforms; a transform wraps the running value as `prefix+value+suffix` and runs ONE mode — an **encoder** (URL special / all-bytes, Base64, Base64 URL-safe, Hex, Octal escape, HTML entities, Unicode `\uXXXX`, Uppercase, Lowercase) or an **encrypter** (MD5, SHA-1, SHA-256, SHA-512), so the prefix/suffix are encoded/hashed by that transform too. **Encoder** / **Encrypter** add one transform (position + mode + prefix/suffix); the **Chain manager** selects a transform and moves it **▲ / ▼** (e.g. hash first, then wrap-and-base64) or **Remove**s it. To change a transform, remove it and add it again. **Replacer** slips a fixed request in between payloads. This is the **payload-encoding** feature. |
| Grep-Match / Grep-Extract | **Match/Filter (ffuf)** | **Match/Filter** row: **-mc** / **-ms** keep, **-fc** / **-fs** drop (status codes / byte sizes; lists+ranges `200,301,400-499`). There is **no grep-string column** — filtering is by status code and length only. |
| Results columns | — | Results table: **# · Status · Req. Size · Resp. Size · Time (ms) · Payload**. The **Payload** column shows the payload AS SENT — after the encoder/encrypter chain + any encode — not the raw wordlist entry. A payload counter sits left of the loading bar (`N payloads`, the TOTAL this run will send — set when the run starts, 0 by default). Columns can be shown/hidden per table in **Options ▾ ▸ View ▸ Columns ▸** (a ☑ per column; ticked = shown) — the same submenu is in the Proxy History and Collaborator tables. |
| Start / Stop | **Start / Stop** | Buttons. **Delay:** spinbox (seconds, decimals) paces requests. |
| Resource pool / throttle | **Delay** field | No resource pool; the **Delay** field is the pacing. |
| Macros / session handling | **absent** | No macro recorder or session-handling rules. **Auto-refresh CSRF** (Options ▾, Fuzzer and Repeater) re-fetches a fresh CSRF token per request — the only session-ish automation. For signed tokens use **Sign ▸ Load Wordlist** to pre-generate, or **§SIGN§** positions. |

---

## Collaborator / OAST

| Burp Collaborator | MitMagick | Path / labels |
|-------------------|-----------|---------------|
| Open Collaborator | **Collaborator** | **Collaborator** button, bottom toolbar. Title **Collaborator (OAST)**. |
| Poll for interactions | **Interactions list** | Streams **Type** (DNS / HTTP / HTTPS) · **Target** · **Source** IP · time. Select one → request/response panes, with a **Triggered by:** line naming the request that minted the payload. Options ▾ ▸ **View** ▸ **Reset view** re-centres the request/response resize bars (plus **Columns ▸** to show/hide table columns). |
| Copy to clipboard | **New payload** | **New payload** button mints a fresh host and copies it. **Start / Stop** runs the listeners. |
| Public Collaborator server | **Local / VPS modes** | Options ▾ ▸ Local (listeners on your machine, for LAN/lab targets, no VPS needed) or VPS (poll your own public box). **Manage domains**: Create / Edit / Delete base domains or `ip:port`. |
| Per-request correlation | **§COLLAB§ in Fuzzer** | Fuzzer **Insert §COLLAB§** mints a fresh host per request so a blind callback's **Triggered by:** names the firing request. |

> ⚠️ Tip-relevant caveat already in the README: PortSwigger Academy firewalls
> callbacks to its own server, so a self-hosted collaborator **won't reach those
> labs** — it's for real in-scope targets and your own VMs. Academy "Collaborator"
> lab steps should say this.

---

## Scanner (active / passive) → the scan engine (`scan.py`)

| Burp Scanner | MitMagick | Path / labels |
|--------------|-----------|---------------|
| Crawl / audit a target | **SCAN TARGET** | Set the target in **Scan Settings ▾ ▸ Set target ▸ Set target URL**, pick mode in **Scan Settings ▾**, click **SCAN TARGET**. |
| Scan configuration | **Scan Settings ▾** | Two always-active grouped choices — **Intensity** (Stealth / Normal / Aggressive) and **Type** (**Browser** crawl / **Fuzzing** path+subdomain brute-force / **Tech** fingerprint) — plus **Manage fuzzer-scan…**, **Manage browser-scan…**, **Manage tech-scan**. |
| Active vs passive | **Intensity + Type** | There is no single active/passive switch. Passive-ish = **Stealth** + **Tech**; active discovery = **Fuzzing** / **Aggressive**. The **Tech** scan only fingerprints, never exploits. |
| Scope | **Set scope** | **Scan Settings ▾ ▸ Set target ▸ Set scope**: `*` wildcard, comma/newline = OR. Out-of-scope requests are never sent by crawler or proxy. |
| Issues view | **Scan Results** + Wizard | **Scan Results** (toolbar) → tabs **Browser / Fuzzing / Tech** per **Domain ▾**. MitMagick does **not** emit Burp-style vuln "issues"; findings come from the **Wizard** (Analyze Node/History/Tech, Test Scheduler). |
| Live crawl map | **Site Structure** | Nodes stream into the tree during a scan. |

---

## Target / Site map → Site Structure + Node Inspector

| Burp Target | MitMagick | Path / labels |
|-------------|-----------|---------------|
| Site map tree | **Site Structure** | Left panel. Nested parent→child; icons **page / api / file / script / redirect / shell**. |
| Pick host | **Domain ▾** | Top-left dropdown (one host at a time). |
| Site-map filter | **Options ▾ ▸ Filter** | **Filter ▸ By type** (page/file/redirect/script/endpoint/shell) and **Filter ▸ By status code** (1xx/2xx/3xx/404/other 4xx/5xx/no response). Plus **Show duplicates**, **Expand all / Collapse all** (View). |
| Scope from site map | **Set scope** | (see Scanner). |
| Request/response for a node | **Node Inspector** | Select a node: URL, title, status, content-type, GET/POST params, request & response headers/bodies, and the requests it made. Tabs **Overview / Request / Response**. `status` is honest: real code, `ERROR — …`, or `NOT SENT — unsafe method`. |
| Passive scanner (Burp passive scan / ZAP passive rules) | **Possible Attack Surface** | **Present.** Node Inspector ▸ Overview: every lead one request/response pair shows, mapped to OWASP WSTG tests (all observable ones covered), CWE and source (ZAP passive rules, HUNT, Gf-Patterns, gitleaks, retire.js, PortSwigger). Never sends anything. See `docs/attack-surface-research.md`. |
| Engagement tools (search, find refs, discover content) | **mostly absent** | No "find references" / "discover content" engagement suite. Content discovery = the **Fuzzing** scan type or a URL-path **§FUZZ§** in the Fuzzer. Search = the **Search** box under the tree (◀ / ▶ step matches). |
| Add to scope / comments / highlights | **Flag / Tags / Note** | History rows carry **Flag**, **Tags**, **Note** (Apply). Nodes: **Rename** (Edit). |

---

## Decoder → Encode / Decode

| Burp Decoder | MitMagick **Encode / Decode** | Notes |
|--------------|-------------------------------|-------|
| Encode/Decode as … | Options ▾ ▸ **Encode** / **Decode** | Two workbench popups, a fixed direction each (no direction toggle): paste into Input, pick a coding, run. **Encode** lists the encodings; **Decode** lists the decodings (plus the decode-only JWT / Flask cookie / Unix timestamp) and **Identify Encoding**. |
| Codings | — | Base64, Base64 URL-safe, Base32, Base58, Base62, Base85/Ascii85, Hexadecimal, Hex (`\x`), URL, URL (all bytes %XX), Octal, HTML entities, HTML (`&#nnn;`), Unicode escape, Backslash escape, ASCII char codes, Quoted-printable, gzip, zlib, raw deflate, ROT13, Caesar/ROT-N, XOR (key), JSON pretty, JWT, Flask cookie, Unix timestamp (decode-only codings sit at the dropdown root — no section header). MD5 was dropped from here (use **Encrypt**). (Caesar and XOR take a key field in the popup, and the Coding dropdown is the same width as the XOR key box.) |
| Smart decode | **Identify Encoding** | Lists every coding the input can be (all codings above), readable decodes first among the base-N ones; fills in the Caesar shift / single-byte XOR key when one yields readable text. |

---

## Comparer → Compare Requests / Responses

| Burp Comparer | MitMagick | Path / labels |
|---------------|-----------|---------------|
| Compare two items | **Compare Requests / Compare Responses** | **Present.** In History *or* Fuzzer results: select two rows (Ctrl-click the second), then Options ▾ ▸ **Compare Requests** / **Compare Responses**. Also on the Node Inspector / Site Structure Options ▾ for two selected nodes. Opens a diff window (`Compare requests — #A vs #B`). |

---

## Sequencer

**Absent.** No token-randomness analysis tool. Closest: capture tokens via the
proxy/History and inspect manually; **Sign** forges tokens but does not measure
entropy.

---

## JWT / Sign / Crack / Encrypt (Burp: JWT Editor, Hashcat plugins)

| Need | MitMagick | Path / labels |
|------|-----------|---------------|
| Forge / tamper JWT (alg confusion, `alg:none`, RS→HS) | **Sign** | Options ▾ ▸ **Sign**. Methods: **JWT**, **RFC 9421**, **DPoP**, **SXG**, **HMAC Webhooks**; algorithms HS/RS/PS/ES 256-512, ES256K, EdDSA, `none`, … Edit header/claims, generate keypair, or paste a PEM public key as HMAC secret (RS→HS). **Load Wordlist** signs one token per secret for pasting into the Fuzzer. |
| Crack hashes | **Crack** | Options ▾ ▸ **Crack**: **Hashcat** (editable `-m`, **Dictionary** or **Brute-force mask**). Side-by-side half-width **Hash(es)** (left) and **Wordlist** (right) boxes, each with a **Load hash(es)…** / **Load wordlist…** button under it (plain or `.gz`, first 100k lines); the Dictionary attack tries the words in the Wordlist box. Cracked lines fill the **Result** box as **hash:password** or **password** (radio), **Copy output** bottom-right; **Identify Hash** uses `hashid`. |
| Generate hashes | **Encrypt** | Options ▾ ▸ **Encrypt**: the reverse of Crack. Hashes each line of the **Text(s)** box as any of Crack's types (salt / rounds / user / domain optional), in the format hashcat reads. **Load wordlist…** (beside `-m`) loads a file's first 10k words into the box; **Copy output** copies the results. |

---

## JS analysis: Deobfuscator / Disassembler / Console / Shell

| Need | MitMagick | Path / labels |
|------|-----------|---------------|
| Deobfuscate JS | **Send to Deobfuscator** | Node Inspector / Site Structure / History Options ▾ ▸ **Send to Deobfuscator**. Pick a type (Auto-detect, Obfuscator.io, Dean Edwards packer, eval/Function, JSFuck, AAEncode, JJEncode, atob/fromCharCode, constant folding, hex/unicode escapes, URL, Base64, HTML entities, ROT13, rename `_0x`, beautify) → **Deobfuscate**. Static: never runs the code. Options ▸ **Save in Site Structure** keeps the result. |
| Disassemble (bytecode/wasm) | **Send to Disassembler** | Same menus ▸ **Send to Disassembler**. |
| JS console against a page | **Open Console** | Proxy Options ▾ ▸ **Open Console** (title **Console**): set the URL, type JS at the prompt, output (incl. async WebSocket replies) streams in — like the browser F12 console. Its headless browser **connects directly (no proxy, no HTTPS-Only upgrade)**, so its traffic does **not** appear in Proxy History; this is deliberate so WebSockets the proxied browser can't open still work here. |
| Interact with an uploaded web shell | **Set Shell / Open Shell** | Node Inspector / right-click ▸ **Set Shell** (in the **Tools** section) spawns a `shell` child node; **Open Shell** (shown only on shell nodes) opens the **Web Shell** terminal — type a command, Enter sends `…/shell.jpg?<param>=<command>`, raw response printed. **URL Encode Commands** toggle. |

---

## The browser

| Burp embedded browser | MitMagick | Path / labels |
|-----------------------|-----------|---------------|
| Open browser (pre-configured proxy) | **Open Browser** | Proxy Options ▾ ▸ **Open Browser** — real Firefox/Chromium through the proxy, CA trusted, dedicated profile. Opens the selected node's URL, else Target URL. Visited pages recorded into the graph. |
| Open a node in a browser | **Open in Browser** | Node Inspector Options ▾ ▸ **Open in Browser** (`Open` section). The node's saved request **cookies are seeded into the proxy for that host**, so an authenticated node (e.g. a brute-forced session cookie) opens to its real page instead of a login redirect; the browser's own cookies for other names are kept, the node's win on conflicts, and a node with no cookies clears the seed. |

---

## WebSockets

| Burp WebSockets | MitMagick | Path / labels |
|-----------------|-----------|---------------|
| WebSockets history | **In Proxy History** | WS/SSE frames are logged into the **same Proxy History** table (not a separate tab), method column **`WS→` / `WS←` / `SSE→` / `SSE←`**, the opcode in the reason, the frame text as the body. So "WebSockets history" = History filtered/searched for WS rows. |
| Intercept a WS message | **WS trap — gated by breakpoints (no UI)** | With **Intercept: ON**, a text/binary frame is paused *only if an enabled `BreakpointRule` matches* (`ws_should_break`); with no rules, **all WS frames pass through**. Because there is **no breakpoint editor UI**, a user **cannot currently turn on per-frame WS interception** from the GUI — treat as **absent** for Academy steps. When a frame does trap, the **WebSocket Frame Interceptor** window shows it with **Forward / Drop / Forward all (stop intercepting stream)**. |
| Send WS message to Repeater / resend | **absent** | `ws_replay()` exists in `proxy.py` but is **not wired to any UI** — no "send to Repeater" for a WS frame and no resend button. State WS message replay as absent. |
| Handshake / Reconnect | **absent** | No handshake-editor or reconnect control. The browser (Open Browser) re-establishes a socket on reload. |

---

## Extensions / BApp Store / Montoya API

**Absent.** MitMagick has no extension/plugin system, no BApp store, and no
Montoya-style API. Any Academy step that says "use this extension" must be mapped
to a built-in (Sign, Crack, Deobfuscator, Fuzzer processors, Collaborator) or
marked as not applicable. The Wizard (AI) is the extensibility story: **Analyze
Node / History / Tech** and the **Test Scheduler**.

---

## CSRF PoC generator

**Absent.** No "generate CSRF PoC" tool. Closest manual workflow: copy the
request from the Node Inspector / Repeater and hand-write an HTML form; the
**Open Browser** path can then be used to fire it against the target.

---

## Quick "does it exist?" index (for backend's audit)

- WS frames in History: **yes** (`WS→/←` rows, same table).
- Turn on WS interception: **no usable UI** (breakpoint rules have no editor).
- WS → Repeater / resend: **no** (`ws_replay` not wired up).
- Repeater parallel/sequence group send (race): **no**; no Repeater tabs either.
- Intercept responses: **yes**, automatic after forwarding the request (no separate toggle).
- Raw vs pretty editor view: raw only; **Decompress / Pretty-print / Decode HTML entities / Decode text / Show media** render checkboxes under Options ▸ View.
- History filters: **status code** and **MIME/type**-ish via the filter row? → filter row keys are **Method / Status / Tag / URL~** + click-sort + Search; **no MIME filter**.
- Fuzzer payload encoding: **yes** (Processors ▾); grep/match columns: status+length only (**-mc/-ms/-fc/-fs**), no grep string; macros/session handling: **no** (only Auto-refresh CSRF).
- CSRF PoC generator: **no**. Comparer: **yes** (Compare Requests/Responses). Content discovery apart from Fuzzing scan: **no** (URL-path §FUZZ§ in Fuzzer is the alternative).
- Match-and-replace (Replacer) & conditional breakpoints: **engine only, no editor UI** → treat as absent for users.
