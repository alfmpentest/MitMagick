# MitMagick

**Browser-driven web reconnaissance + intercepting proxy for pentests, bug bounties, and lab/CTF study.**

MitMagick drives a real browser to *navigate a target like a user would* — following links, clicking controls, watching the traffic the page actually makes — and lays out what it finds as an interactive **Site Structure tree**: pages, scripts, files, redirects, and **API endpoints**. It also bundles an **OWASP ZAP-style HTTP/HTTPS intercepting proxy** — open a browser through it, trap requests *and* responses, edit them, and forward or drop. On top of that it adds technology fingerprinting, subdomain discovery, an animated AI assistant, built-in **Repeater** and **Fuzzer** tools, and a security toolkit (Encode/Decode, token **Sign**ing, hash **Crack**ing) — all in a single Windows-95-styled GUI.

> ⚠️ **Authorized use only.** MitMagick actively crawls, probes, intercepts, and (in Aggressive mode) fuzzes targets, and its toolkit forges tokens and cracks hashes. Only run it against systems you own or are explicitly authorized to test (your own labs, CTFs, or in-scope bug-bounty programs).

---

## Highlights

- **Intercepting proxy (HTTP + HTTPS)** — a built-in ZAP-style proxy (default `127.0.0.1:8080`). Flip **Intercept ON** and trap each request and response in a repeater-style 4-box editor: **▶** forward one step, **✕** drop. A **History** popup logs every relayed transaction — scope-filtered, searchable, sortable (incl. request/response size), with right-click **Send to Repeater** / **Send to Fuzzer** / **Save in Site Structure** and JSON export. HTTPS is decrypted with an auto-generated CA (per-host certs minted on the fly). Click **Open Browser** to launch your system browser through the proxy (CA auto-trusted) — it opens on the currently-selected node's URL. Out-of-scope requests are never sent.
- **User-like crawling** — a real browser (Chrome-first, Firefox fallback via Selenium) renders JavaScript, follows links, and clicks non-destructive controls so SPAs reveal their routes and API calls. The browser presents a normal (non-headless) User-Agent so WAF/CDN bot filters don't blanket-block the crawl. **Proxied manual browsing builds the same hierarchical graph** — each request you make through *Open Browser* becomes a node, nested by its `Referer` exactly like the crawler nests by navigation.
- **API endpoint discovery** — passively from live XHR/fetch + JS/response-body mining, and actively via spec/well-known probing (and a comprehensive wordlist in Aggressive mode). Real data endpoints are labeled `api`; binary downloads are correctly labeled `file`.
- **Browser & Fuzzing scan types** — pick **Browser** (crawl like a user) or **Fuzzing** (path-wordlist directory/endpoint discovery, no browser) in the Scan Settings dropdown; either intensity (Stealth/Normal/Aggressive) applies. Both build the **same graph**, so a crawl and a fuzz complement each other — fuzzing grafts unlinked dirs (like an `/images/` upload target) onto the crawled map.
- **Built-in security tooling** — every Proxy / Repeater / Fuzzer / Node-Inspector **Options ▾** menu carries **Encoder** and **Decoder** (Base64 / Hex / URL / Octal workbenches — a popup each, the Decoder one with **Identify Encoding**), **Signer** (forge JWT, RFC 9421 HTTP Message Signatures, DPoP, SXG, or HMAC-webhook signatures with real crypto — any algorithm, with batch wordlists), **Cracker** (drive **hashcat** over captured hashes — any type, any attack mode — plus one-shot **Identify Hash**), **Encrypter** (generate hashes of any of those types), **CSRFer** (build a Cross-Site Request Forgery PoC — pick GET/POST, a target URL, query params, body and a **content type** chosen from a dropdown of the three enctypes a cross-site form can actually send, **Generate** the auto-submitting `<form>` HTML, then copy or save it for an exploit server; the right-click **Send to CSRFer** seeds all of that from a captured request — the body shown exactly as it rode on the wire (one line, `name=value&name=value`) — ready for you to click **Generate**), and the **Send-to tools opened empty** — **Repeater**, **Fuzzer**, **Deobfuscator**, **Disassembler**, **Clickjacker**, **DOMer**, **Console**, **Sheller** and **Metachanger** each start blank (no transaction needed), so they're reachable from any menu without first right-clicking a request (the right-click **Send** section still seeds them from the selected transaction), plus a **☑ Show media** toggle (render image / GIF / audio / video responses, incl. embedded `data:` URIs, inline in the Response Body box). Request/response boxes get ZAP-style syntax colouring. Right-click anywhere in a panel to open the same menu.
- **Web shell tooling** — mark any node as an uploaded **web shell** (file/path + command parameter) and drive it from a built-in **Web Shell terminal**: a bold, green-on-black console that sends `?param=<command>` and parses the response. Optional URL-encoding on the wire only.
- **POST/parameter recovery + safe auto-probing** — for non-GET endpoints, MitMagick recovers the **request body and parameters**: it parses any OpenAPI/Swagger spec it finds into a fuzzable body template, submits benign **search/filter** forms during the crawl so the real body is captured from live traffic, and mines JS **source maps** for endpoints and body shapes. Endpoints whose path is on the **safe-path whitelist** (read/query verbs by default) and not destructive are **auto-probed**; destructive paths are **never auto-sent** — they're seeded as ready-to-edit requests in the Repeater. See [Safe-path list](#safe-path-list).
- **Authenticated scans** — switch **Auth scan** ON (Scan Settings ▸ Manage browser-scan / fuzzer-scan) and MitMagick pauses when it hits a login wall, shows you the exact request it's about to send, and lets you supply the credential (Bearer / Basic / API key / Cookie / Custom header / Form login). It's then reused for every request to that host.
- **Subdomain discovery** — passive (links, traffic, JS) plus certificate-transparency (crt.sh) in Aggressive mode, each subdomain getting its own graph and a full crawl. Discovery is **unbounded**; the only limiter is the **Max concurrent browsers** setting, which throttles how many crawl at once while the rest queue.
- **Tech fingerprinting** — servers, frameworks, CMSs, CDNs, WAFs, analytics, and more, with optional `whatweb` / `nmap` / `wafw00f` probes; run as its own **Tech** scan type.
- **The Wizard** — an animated Office-Assistant-style **Merlin** companion (opened from **Guidance ▸ AI-Helper ▸ Wizard** in every Options ▾ menu) that chats in a playful-but-precise *"wizardy"* voice, powered by a local **Ollama** model (any standard model you pick) or by the **Claude Code** CLI. Three **Analyze** buttons (Node / History / Tech, each with a target dropdown for one item or **ALL**) stream a security breakdown into the chat, and a **Test Scheduler** lets the AI propose and track the likeliest-vuln tests per node.
- **Repeater & Fuzzer** — edit and resend any captured request, with a dedicated **Body** box (and a split request/response view) so multipart/JSON bodies are easy to craft; mark `§FUZZ§` positions (in the request *or* body) and run wordlists with ffuf-style match/filter. Mark `§SERV§` positions too: each send mints a fresh **Servitor** (OAST) host so blind out-of-band callbacks correlate back to the exact request. The Fuzzer's **Modes ▾ ▸ Parallel** fires a batch of requests simultaneously for **race-condition** testing — thread-pool, HTTP/1.1 last-byte sync, or the HTTP/2 **single-packet attack**. The Repeater is **unified**: a WebSocket transaction opens it in **WS mode** — edit the full handshake (`Host`, `Origin`, cookies, `X-Forwarded-For`, …), connect, and send/receive frames interactively.
- **Attack wordlists** — MitMagick bundles the real **SecLists**, **PayloadsAllTheThings**, **FuzzDB**, **Assetnote** and **jailbreak_llms** wordlists, plus curated **XSS**, **SQL injection** and **URL validation bypass** cheat-sheet payloads (`PS-` files, also in a new **Server-Side ▸ SSRF** folder), organised and offered as read-only **Places** sections in **every** file picker (the left panel, beside your own places and the Kali/SecLists folders). The **Recon & Enum.** section holds content-discovery lists (Subdomains/DNS, Directories/paths, Files, Words, API endpoints, Parameters) for the main window's **fuzzer-scan**; the rest are per-vulnerability payload sections — **Injection**, **Client-Side**, **Server-Side**, **Caching**, **Authentication & Session**, **Access Control & Logic**, **API**, **Web LLM**, **Evasion** — with a subsection (folder) per type (SQLi, NoSQLi, CMDi, SSTi, XXEi, LDAPi, XPathi, XSS, LFI, open redirect, file upload, JWT, GraphQL, prompt injection, …). Every folder holds the actual upstream lists specific to it — copied verbatim, every file prefixed with its source (`PATT-` / `SL-` / `FDB-` / `AN-` / `VZ-`). Only vulnerability types with a real, reliable upstream wordlist are included; technique- or logic-based classes with no genuine payload list (CSRF, clickjacking, CORS, IDOR, business logic, mass assignment, race conditions, request smuggling, deserialization, SSRF, prototype pollution, WebSockets) are covered in **Tips** instead, not with a fabricated list. Built by `build-attack-wordlists.py` into `mitmagick/wordlists/attacks/` (see that folder's `README.md`). The sections always appear — adding your own places never hides them.
- **Reports** — the **Report** button (toolbar) turns the current scan — graph nodes + proxy history + technology fingerprints — into a shareable document in **HTML**, **Markdown**, **XML** or **JSON** (stdlib only, no extra deps).
- **Servitor (OAST)** — a self-hosted out-of-band interaction server for detecting and exploiting **blind** vulnerabilities (blind SQLi / SSRF / XXE / RCE, DNS exfiltration). It captures **DNS + HTTP + HTTPS** callbacks a target makes to it and reads them in a Windows-95-styled popup (interactions list on the left, the proxy's request/response panes on the right). Runs **locally** by default — your own machine is the server, reachable on your LAN, no VPS or domain needed for lab/CTF targets — or points at **your own VPS** for internet targets (the popup polls it over an authenticated channel; everything is still read locally). Mint payload hosts with a click (copied to the clipboard) and drop them into any request, or let the Fuzzer's `§SERV§` marker mint and correlate them for you.
- **Tips** — a reading popup (the **Tips** entry in the **Guidance** section of every Options ▾ dropdown, beside **AI-Helper**) over 17 web-security Learning Paths, bundled offline in `mitmagick_tips.json` (links and third-party tool references removed; each worked solution is kept, worked through step by step and worded entirely in MitMagick terms). The tree keeps its own hierarchy — learning path ▸ section ▸ page, paths coloured by level — searchable through Options ▾ ▸ Search; the right pane renders the page in the active style's colours (headings, inline code, syntax-coloured code samples with the payload parts emphasised, Note/Tip/Warning boxes) or a path/section overview, with a **Search all:** bar over every page's text. The categories are listed alphabetically, with a **Cheat sheets** section pinned **first**: a curated, MitMagick-worded cheat sheet for every vulnerability class in the learning paths — SQLi, XSS, SSRF, XXE, command injection, SSTi, path traversal, NoSQLi, CSRF, JWT, prototype pollution, GraphQL, and the rest — with a **one-line description under every payload** explaining what it is; out-of-band payloads use MitMagick's own `§SERV§` OAST token, and no third-party tool is named (built by `build-cheat-sheets.py`). An **Examples** section is pinned **right after** the cheat sheets: every worked exercise, step by step, grouped by topic, each action written as a MitMagick operation (open the browser, Send to Repeater, mark `§FUZZ§`, …). These worked solutions are **consolidated** here — each exercise lives in this one browsable index, so a topic's theory page shows just its theory and the walk-throughs are all under **Examples** (built by `build-examples.py`). Keep it to local, personal use.
- **High-fidelity, de-noised map** — transport errors and `5xx`/unavailable upstreams are flagged on the node, while `401`/`403`/`404` stay as legitimate attack surface. Per-locale duplicate endpoints (`…/en/…`, `…/pt/…`) collapse into one representative node.
- **Anonymize requests (Settings ▸ Global)** — a global toggle, in a new **Global** tab (the first tab in **Settings**), that rewrites the *identifying* headers of **every** request MitMagick sends — the proxy relay, the crawl browser, the fingerprint/API probes, the Repeater / Fuzzer / Race / WebSocket sends, the raw sends, and the external CLI tools (`whatweb` / `httpx` / `nmap`) where they accept an override — so a tool fingerprint (sqlmap's default UA literally says `sqlmap`) never leaks. Two modes, picked by **Auto / Manual**: **Auto** picks a *random realistic browser identity at runtime* — **User-Agent**, matching **Accept-Language**, and (for Chromium identities) consistent **Sec-CH-UA** client hints, with Firefox/Safari identities correctly sending *no* client hints — rotated **per session** (one identity per run, like a `--random-agent`, with a **New identity** button) or **per request**; **Manual** pins your own values in per-header textlines (an empty field leaves that header at its default, untouched). Auto blocks the manual fields; Manual blocks the auto controls.
- **Resizable, remembered popups** — every popup is fully resizable and remembers its size + position between sessions (and edge-tiles like a normal window). **Export / import** saves a scan (all graphs + data) to JSON for offline review.

---

## Requirements

- **Linux** with a desktop (the GUI uses Tk). Built and tested on **Kali**.
- **or WSL** (Windows Subsystem for Linux) — see [Running under WSL](#running-under-wsl). Native Windows is not supported.
- **Python 3** with `tkinter`.
- A **browser + driver**: Google Chrome/Chromium (preferred — enables auth header injection) or Firefox/geckodriver. Selenium Manager fetches the matching driver automatically in most cases.
- **Python packages:** `selenium`, `requests`, `beautifulsoup4`, `cryptography` (HTTPS-interception CA **and** the Sign toolkit), `Pillow` (tree node icons + inline media viewer), `networkx`, `matplotlib`, `ollama` (see `requirements.txt`).
- **Optional CLI tools:** `certutil` (`libnss3-tools`) so the **Open Browser** Firefox profile can trust the proxy CA without sudo; **`hashcat`** + **`hashid`** for the **Cracker** tool (preinstalled on Kali); Tech Scan also shells out to `whatweb`, `nmap`, `wafw00f`, `httpx` when present.
- **Optional Python helpers:** `python-Wappalyzer`, `dnspython`, `python-whois`, `h2` (HTTP/2 — enables the Fuzzer's single-packet race attack), `PySocks` (routing through Tor), `requests-ntlm` (NTLM auth).
- **Optional CLI extras:** `tor` (the **Route through Tor** option), `rsvg-convert` (`librsvg2-bin`) so the inline media viewer can render SVG.
- **Optional:** [Ollama](https://ollama.com) (local) for the Wizard / AI analysis features.

---

## Installation

### One-shot installer (recommended on Kali)

```bash
git clone <this-repo> mitmagick && cd mitmagick
./install.sh
```

The installer installs system packages and the Python deps, installs the **Claude Code CLI** (optional — the Wizard's Claude backend; it's `curl -fsSL https://claude.ai/install.sh | bash`, skipped with a warning if it fails since Ollama is the default), copies MitMagick to `~/.mitmagick/`, adds a permanent **`mitmagick`** shell alias (and `~/.local/bin` to your `PATH` so `claude` is found), and adds a **MitMagick** entry to your applications menu. Open a new terminal (to pick up the alias) and run `mitmagick`. To use the Claude backend, run `claude` once to log in, then pick **Claude** in **Manage AI**.

### Manual install

```bash
sudo apt install -y python3 python3-pip python3-tk firefox-esr hashcat hashid
python3 -m pip install --break-system-packages -r requirements.txt
python3 mitmagick.py
```

### Running under WSL

MitMagick runs inside a Linux distro under **WSL2 + WSLg** (Windows 11, or Windows 10 with WSLg), which displays the Tk GUI and the browser windows on the Windows desktop. Install it inside the distro exactly as above (`./install.sh`), then launch it from the WSL shell with the **`mitmagick`** command. Media opened from the inline viewer (**▶ Open**) goes to the Windows default app via `wslview` when installed, else `explorer.exe`.

For full auth-header injection on browser navigation, also install Chrome/Chromium (`sudo apt install -y chromium`).

---

## Optional: AI setup

**The Wizard** — its chat, its **Analyze Node / History / Tech** buttons, and the Test Scheduler — runs on a local **Ollama** model (private, free), configured in **Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI**.

```bash
# install.sh installs the engines (Ollama, llama.cpp, Strata). For a manual install:
curl -fsSL https://ollama.com/install.sh | sh
```

`install.sh` only installs the engines and leaves the ones it installs switched off. Turn the selected one on or off with the **ON / OFF** button (green / red) at the top left of the **Wizard** popup; next to it the state reads e.g. **Ollama online** / **Claude online**, or **Server offline**. The engine itself is chosen in **Manage AI**. Changing to another **Engine**, or to **Claude**, turns the previous one off when you click **Apply** or **OK** (not on **Cancel**). Ollama is a system service, so your password may be asked for. The button is blocked for Claude and for a **Host** on another machine.

Models run **raw**: there is no Modelfile, persona or build script, so the model answers exactly as its publisher made it. To set one up, open **Manage AI**, pick a model under **Install** and click **Install model**. The list holds every Unsloth GGUF chat model on Hugging Face, one section per model; **(O)** marks a model's abliterated (uncensored) variant, and ✓ / ◐ / ✗ say whether it fits your GPU, needs RAM offload, or is too big. A log popup shows the install and has an **Abort** button. Then run **Test Connection** and pick the model as **Model**. The **Sampling** sliders (Temp, top_p, num_ctx) are the only settings sent with each chat. Everything is saved on **Apply** / **OK**. (The Wizard's knowledge base, the bundled Tips data, ships with the app and still grounds the model; `install.sh` carries it.) Change the host or model any time in **Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI**: pick **Local** as the **Provider**. The fields sit in a 2×2 grid: **Provider** and an **Install** cluster (a dropdown of popular models + an **Install model** button that pulls one straight onto the server — several GB; it joins the Model list once done) on the top line, then **Model** and **Host** on the next (model dropdown first, Host beside it, all fields the same width). Run **Test Connection** (its button sits at the **bottom-left corner**, on the same row as **Apply**); the **Model** dropdown lists the server's installed models **grouped by family** (e.g. `Qwen ▸ qwen3:4b`) — or reads **`ERR: not connected`** if the test fails. The dialog itself shows **no status text** — the result appears only in the status bar's badges (**OFF → ON → ERR**) and, on a failure, in the Model dropdown. The status bar carries two independent AI badges — **Local** on the left, **Claude** on its right — each reading **OFF** (grey) until that provider is tested, **ERR** (red) only after a test that failed, and **ON** (green) after one that passed. A result is **session-only** — every launch starts **OFF** until you test again (a saved result could be stale), and the Local badge also resets to untested when the host changes. If Ollama isn't running, the rest of MitMagick works normally — only the AI features are inert.

**Or use Claude instead of Ollama — no API key.** In **Manage AI**, set **Provider** to **Claude** to chat through the [Claude Code](https://claude.com/claude-code) CLI rather than a local model. It drives `claude` as a **persistent, headless session on the CLI's own login** (no Anthropic API key): the first turn fixes a session id, each later turn `--resume`s it, so context carries across the conversation. Pick a model in the **Model** dropdown — **Default** (let the CLI choose), or any released version grouped by family (**Opus ▸ Opus 5.5 ▸ Opus 5 ▸ Opus 4.8 ▸ …**, and likewise **Sonnet**, **Haiku**, **Fable**, **Mythos**) — and hit **Test Connection** to confirm the login with a tiny prompt. The session is **pure chat**: it runs in a neutral directory with every file/exec tool disabled, so the Wizard only reasons and advises and can never touch your machine. Requires Claude Code installed and signed in (`claude` on your PATH) — the **Log in to Claude** button sits at the right of the **Provider line** (shown when the provider is Claude) and starts the CLI sign-in (`claude auth login`) **silently**: no terminal opens, the CLI brings up your **browser** to sign in, then come back and **Test Connection**. The status bar's own **Claude** badge (right of the Local one) reads **OFF** until you run **Test Connection**, then **ON** or **ERR**.

---

## Running a scan

1. **Launch** MitMagick (`mitmagick`, the apps-menu entry, or `python3 ~/.mitmagick/mitmagick.py`).
2. **Set a target URL** in **Scan Settings ▾ ▸ Set target ▸ Set target URL** (e.g. `https://example.com`).
3. Pick a **Mode** (see below).
4. Click **SCAN TARGET** (or press Enter in the URL field).

MitMagick opens a browser, crawls the target, and streams nodes into the **Site Structure** tree as it finds them. Click any node to inspect it in the **Node Inspector** panel. Click **STOP** to end early.

The main window is laid out as **Site Structure** (tree, left) | **Proxy** (interceptor, right), with the **Node Inspector** spanning the full width below both.

### The toolbar

```
[ Scan Results ] [ Scan Settings ▾ ]  [ SCAN TARGET ] [ STOP ]  ▓▓▓░ status   [ Report ] ⚙ Settings
```

**Scan Settings ▾ ▸ Set target** sets the **target URL** and the **scope**, each in a small popup. The **scope** constrains both the crawl and the proxy: `*` is a wildcard and comma/newline separates OR'd patterns (e.g. `https://*.example.com/*`). Empty = no restriction. **Any request that doesn't match the scope is never sent** — by the crawler or the proxy. OK applies it to a running proxy at once.

The crawl is **unbounded** — there's no max-pages cap; it follows every in-scope page it finds. Throttle resource use via the **Max concurrent browsers** / **Max fingerprint workers** settings (see [Settings](#settings)).

> **Scanning and intercepting are mutually exclusive.** A scan and the proxy's **Intercept** can't run at once (the scanner and interceptor would fight over traffic). While a scan runs the **Intercept** toggle is greyed; while Intercept is ON the **SCAN TARGET** button is greyed (and turning Intercept on mid-scan stops the scan).

### Scan modes

The **Scan Settings ▾** dropdown holds two grouped choices that are **always both active** — an *intensity* and a *type* — plus a **Manage** section (**Manage fuzzer-scan…** chooses what to fuzz — **Subdomain** (`FUZZ.example.com`), **Directory** (`example.com/FUZZ`) or both (`FUZZ1.example.com/FUZZ2`: every subdomain found is directory-fuzzed too) — and edits the **Subdomain wordlist** and the **Directory wordlist** side by side, each with its own Load button under it (defaults: SecLists `subdomains-top1million-5000.txt` and `common.txt`, the lists gobuster/ffuf users start with — see `mitmagick/wordlists/README.md`), plus how many **Subfolders** to combine it into and the **Extensions** to try on every path (2 subfolders and `.phps` test `/a`, `/a.phps`, `/a/b` and `/a/b.phps`). **Mode** decides how it goes deeper: **Skip 404** (the default) only under paths that didn't answer 404, like ffuf's recursion, or **Full-sweep** for every combination, which finds `/a/b` even when `/a` is 404 but multiplies the requests by the wordlist's size at each level, **Manage browser-scan…** the concurrency limits and safe-path whitelist):

**Intensity** — how hard MitMagick hits the target:

| Mode | Footprint | What it adds |
|------|-----------|--------------|
| **Stealth** | Throttled, low-noise | Paces requests to slip under WAF/rate limits; passive tech probes only; **no** active API probing. |
| **Normal** | Balanced (default) | Steady footprint; standard tech probes; **high-signal API probing** (swagger/openapi, `/api` roots, health/actuator, `/.well-known`). |
| **Aggressive** | Maximum coverage | No throttle; every probe incl. `nmap`/WAF fingerprinting, crt.sh subdomain enumeration, and a **comprehensive API path wordlist**. |

**Type** — how MitMagick discovers:

| Type | What it does |
|------|--------------|
| **Browser** (default) | The full Selenium crawl — navigate the target like a user, following links and watching live traffic. |
| **Fuzzing** | **No browser.** Runs the path-wordlist pass (directory/endpoint discovery: `images`, `admin`, `uploads`, `api`, …) under the host root and any live bases, plus subdomain brute-forcing — finding things nothing links to. Paced by the chosen intensity. |

**The two types build the same graph.** Re-scanning a target you've already mapped **adds to** its graph instead of wiping it, so Browser and Fuzzing complement each other in either order (a Fuzzing pass never overwrites a richer browser-crawled node). To start over, use the tree's **Options ▸ Clear** first.

---

## Authenticated scans

Many API endpoints live behind a login. Switch **Auth scan** ON before starting — it's an **Auth scan: ON/OFF** toggle in **Scan Settings ▸ Manage browser-scan** (next to the safe-path list Type) and in **Manage fuzzer-scan** (at the right end of the Fuzz Subdomain/Directory line), one per scan type — and MitMagick handles it **reactively, per host**:

1. When a request hits an **auth wall** (HTTP `401`, a `403` advertising `WWW-Authenticate`, or a visible login form), the scan **pauses** and a popup appears.
2. The popup shows the **exact request it's about to send** (read-only) and updates live as you type.
3. Pick an **authentication type** and fill the fields — **Bearer token**, **HTTP Basic**, **Form login**, **API key**, **Custom header**, or **Cookie**.
4. Click **Apply & retry** — the credential is stored **for that host** and injected into every later request to it (probes, mined endpoints, replays, and — on Chrome — browser navigation). Or choose **Skip host** / **Continue unauthenticated**.

Credentials are **session-only** (never written to disk). HMAC-signed (e.g. AWS SigV4) and mTLS endpoints can't be re-authenticated for new requests.

> **Why Chrome?** Chrome's DevTools Protocol lets MitMagick inject auth headers into top-level browser navigations. Firefox can't, so on Firefox auth still works for the request/probe path and for cookie/form logins — just not header-injection on page loads.

---

## Safe-path list

MitMagick auto-probes discovered non-GET endpoints (sending them and recovering their parameters) — but only the ones it can prove are safe. The **safe-path whitelist** (in **Scan Settings ▸ Manage browser-scan**) is the allowlist that decides which paths qualify.

How it works when the whitelist is **ON** (the default):

- A discovered non-GET endpoint is **auto-probed** only when its path matches a whitelist rule **and** is not destructive. Required body fields are recovered from the server's validation errors; optional fields from source request-models.
- The textbox is pre-filled with **default read/query globs** (`*search*`, `*list*`, `*get*`, `*view*`, `*detail*`, `*count*`, `*status*`, …). One glob per line (`*` = wildcard), `#` for comments. **Reset** (bottom left) restores the defaults, **Load list…** (bottom left) appends paths from a file.
- **Destructive paths are always withheld** — `delete`/`remove`/`exec`/`run`/`logout`/`upload`/`install`/credential ops, and the `DELETE` method. They're seeded un-sent and surfaced in the inspector so you can fire them manually in the Repeater.
- **Override:** to deliberately auto-probe a destructive path, add its **exact path** (no `*`) to the whitelist.
- **Not gated:** passive GET reads and label-filtered control/navigation clicks happen everywhere regardless.

Turning the list **OFF** lets MitMagick auto-probe **every** non-destructive non-GET path it finds. Destructive paths stay withheld even then.

**Type:** the list can be a **Whitelist** (the default here: only what matches is auto-probed) or a **Blacklist** (everything is auto-probed except what matches; the destructive paths above stay withheld, and an exact path in a blacklist blocks it rather than overriding them). An edited list stays as typed when you switch; an untouched default becomes the other type's default. A plain word matches that whole word in the path or query (`logout` blocks `/admin/logout`, not `/catalogout`), and `*` makes a pattern.

**Manage tech-scan** (same Scan Settings menu) lists the only payloads the Tech Scan actively sends — the paths it requests when brute-forcing (`/.git/HEAD`, `/.env`, …) and the single benign string its WAF probe triggers with — both editable, both defaulting to the built-ins. The Tech Scan only fingerprints; it never exploits, and it does not identify your database by attacking it. By default the probe paths are SecLists `quickhits.txt` (after the fingerprint corpus's own) and the ports are nmap's default 1000 TCP ports; requests run 50 at a time unless a delay is set.

**Manage fuzzer-scan ▸ Safety** holds the same kind of list for the Fuzzing scan, starting as a **Blacklist** of words naming actions (`logout`, `delete`, `install`, …, but not `backup` or `admin`, which a fuzzer is there to find). It gates **every discovery request** the scan makes, GETs included, and the log reports how many it blocked. The target URL you scan is not gated.

---

## The Site Structure tree

Each scan builds a collapsible **tree** of what it found, nested by parent → child. Every row shows an **expand/collapse arrow**, a **type icon**, and the node's **name**. Node types: **page**, **api** (endpoint), **file**, **script**, **redirect**, and **shell** (a node you've marked as an uploaded web shell). Locale-duplicate endpoints (`…/en/…`, `…/pt/…`) collapse into one representative node.

Tree controls — dropdowns on **top**:

- **Domain ▾** — pick the host whose tree is shown (radio buttons: one domain at a time).
- **Options ▾** (top-right) — **View** (**Expand all** / **Collapse all**, **Show duplicates**), **Edit** (**Rename** — always listed; with zero or several nodes selected it warns instead, like Send to Fuzzer — plus the Delete rows), **Export / Import** (**Export current site**, **Export all sites**, **Import site(s)**), and **Filter ▸ By type** (page / file / redirect / script / endpoint / shell) and **Filter ▸ By status code** (1xx, 2xx, 3xx, 404, other 4xx, 5xx, no response). The Node Inspector's **Options ▾** and the right-click menu have the same Edit, Filter and Show duplicates rows.
- **Search** (Options ▾ ▸ Search) — **Search** looks inside the selected node(s), **Search all** inside every node (URL, title, request and response); each hit selects its node and is highlighted in the Node Inspector. **◀ / ▶** step through the matches (the line tints red when nothing matches).
- **Right-click** — right-click a **row** for its inspector tools (Send to Repeater/Fuzzer, Set/Open Shell, Delete Node — Delete is enabled only for nodes you created, plus the Encode/Decode/Sign/Crack toolkit), or empty space for the Options menu.

All dropdown menus open their submenu on hover and close when the pointer leaves them.

**Searching.** No window has a search bar of its own: every **Options ▾** menu of a window with something to search (Site Structure, Node Inspector, Proxy, History, Repeater, Fuzzer, Servitor, Deobfuscator, Disassembler, Tips) has a **Search** section with **Search** and **Search all**. Both open a small popup — a text line with **◀ / ▶** — that works on the widget you last clicked:

- **a text box** — Search: that box; Search all: the whole request/response pair it belongs to (request headers + body, response headers + body).
- **a table or list** — Search: the selected row(s); Search all: every row. Rows are searched by their full content (a History/Fuzzer/Servitor row's request and response), each hit selecting its row and highlighted in the boxes.
- **a text line** — that line.

With nothing searchable selected, a warning asks you to select something first. Closing the popup (× or Esc) clears the highlights.

---

## Proxy interceptor

MitMagick includes a ZAP-style intercepting proxy in the **Proxy** panel (top-right), listening on `127.0.0.1:8080` by default (configurable in **Proxy Options ▸ Manage proxy**). It relays **HTTP and HTTPS**, decrypting TLS with an auto-generated CA stored in `~/.mitmagick/ca/`.

**Toolbar:**

- **Intercept: ON/OFF** — green/red toggle. When ON, each transaction is trapped for review; when OFF the proxy passes everything through transparently. (Greyed while a scan is running — see the mutual-exclusion note above.)
- **▶** — forward the current item one step (a request → send it and trap its response; a response → deliver it and move to the next item).
- **✕** — drop the current item.
- **Open Browser** — launch your system browser (Firefox preferred, Chromium fallback) through the proxy in a dedicated profile with the CA trusted. Opens the **selected node's URL** if one is selected, else the Target URL, else a blank page. Every page you visit through it is recorded into the Site Structure graph, nested by `Referer`.
- **History** — open the traffic-history popup (see below).
- **Options ▾** (top-right) — **Encode**, **Decode**, **Sign**, **Crack** over the four boxes, and the **☑ Show media** toggle (see [Built-in security tooling](#built-in-security-tooling)). Right-click anywhere in the panel opens the same menu.

The four editor boxes (**Request Header / Request Body** over **Response Header / Response Body**, with a draggable splitter) show the trapped request or response as raw HTTP. **Edit anything and forward** — both the request that gets sent and the response that gets delivered are taken from the boxes. **Out-of-scope requests are never sent.** The play/drop/Open-Browser buttons are greyed while Intercept is OFF.

**Proxy History.** The **History** button opens a popup logging **every transaction the proxy relayed** (trapped or not), tagged by source (**P**roxy / **R**epeater / **F**uzzer / **S**can). A list on the left — columns **# · Type · Method · Code · Req. Size · Resp. Size · Time (ms) · URL**, each header **click-sorts** (Time is how long the response took, also shown in the Fuzzer's results — between Resp. Size and Payload — and at the Repeater's bottom-right: the signal for time-based blind injection such as `SLEEP(5)`) — sits beside four read-only boxes showing the selected transaction's request/response. Its **Options ▾** (also on right-click) carries **Delete** (selected / all), **Send** (to Repeater, Fuzzer, Graph, Deobfuscator, Disassembler, Clickjacker, DOMer, CSRFer), **Compare**, **Export / Import** (**Import as HAR**, **Export selected as HAR**, **Export all as HAR**), **Tools** (Encode / Decode, Sign, Crack) and **View**. History is not part of a site export: **Export / Import** in Site Structure saves and loads graphs, tech results and scan status only — use History's **Export all as HAR** / **Import as HAR** to keep the traffic.

**HTTPS trust.** For HTTPS interception your browser must trust the MitMagick CA. The **Open Browser** Firefox profile is configured automatically (imports the CA with `certutil`, else installs into the system trust store and enables enterprise roots). For your *own* browser, use **Proxy Options ▸ Manage proxy ▸ Export CA cert…** / **Install into system trust** and import/trust `~/.mitmagick/ca/mitmagick-ca.crt`.

---

## Built-in security tooling

Every Proxy / Repeater / Fuzzer / Node-Inspector **Options ▾** menu (also reachable by **right-clicking** anywhere in the panel) carries the same toolkit, operating on the current selection / response:

- **Encode** / **Decode** — two workbench popups (a fixed direction each, no direction toggle): paste into the Input box, pick a **coding** (Base64 / Hexadecimal / URL / Octal / …) and run. **Encode** offers the encodings; **Decode** offers the decodings plus **Identify Encoding**. No text needs to be pre-highlighted.
- **Sign** — forge a signed token or signature for authorised testing (alg/key confusion, `alg:none`, weak secrets…). Pick a **method** — **JWT**, **RFC 9421** HTTP Message Signatures, **DPoP**, **SXG**, or **HMAC Webhooks** — and an **algorithm** (every usable one: HS/RS/PS/ES 256-512, ES256K, EdDSA, `none`, hmac/rsa/ecdsa/ed25519 variants, …). Real cryptography (`cryptography` + `hmac`): edit the header/claims/message, generate a keypair (its public PEM/JWK is shown), or paste a PEM public key as the HMAC secret to test RS→HS confusion. **Load Wordlist** signs one token per secret/key so you can paste the whole batch into the Fuzzer. Widgets a method doesn't use are greyed out.
- **Send to Deobfuscator** (Node Inspector, Site Structure and Proxy History **Options ▾**) — opens a popup with the response's code on the left. Pick a type in the dropdown and click **Deobfuscate**: the readable version appears on the right, with notes on what was done. It is **static: the code is rewritten as text and never run**. Types: **Auto-detect**, **Obfuscator.io (string array)** (rotated and shuffled arrays, base64 and RC4 encodings, aliases and wrapper functions), **Dean Edwards packer**, **eval / Function strings**, **JSFuck**, **AAEncode**, **JJEncode**, **atob / fromCharCode / unescape**, **Constant folding**, **Hex / Unicode escapes**, **URL encoding**, **Base64**, **HTML entities**, **ROT13**, **Rename _0x identifiers** and **Beautify only**. On an HTML page each inline script is rewritten and the markup kept. **Options ▸ Save in Site Structure** adds the result as a new node beside the original. Control-flow flattening and object call proxies are not undone, and the notes say so when they are spotted.
- **Crack** — crack captured hashes. Run **Hashcat** over the hashes (any hash type via the editable `-m`, **Dictionary** or **Brute-force mask** attack). Side-by-side half-width **Hash(es)** and **Wordlist** boxes, each with a **Load hash(es)…** / **Load wordlist…** button under it (plain or `.gz`, first 100k lines; `rockyou.txt.gz` auto-decompressed); the Dictionary attack tries the words in the Wordlist box. Cracked lines land in the **Result** box as **hash:password** or just **password** (radio on the Result line), with **Copy output** at the bottom. Or hit **Identify Hash** on a single hash to detect its type (via `hashid`, shown green when found / red when not).
- **Encrypt** — the reverse of Crack: generate hashes. Type one text per line in the **Text(s)** box (or **Load wordlist…**, beside `-m`, to load a file's first 10,000 words into it), choose any of Crack's hash types and get the hashes in the format hashcat reads, as **hash** or **hash:plaintext**. Salt, rounds/cost, user and domain are optional (a blank salt is random). Kerberos hashes wrap a random stand-in ticket. bcrypt needs the `bcrypt` Python package.
- **Metachanger** — a native image-metadata workbench for building **polyglot uploads** (a file that is a valid image *and* carries a payload in its metadata — the classic *file upload* filter-bypass case). **Open File** (bottom-left) reads an image; **52 editable fields in all** are grouped into five tabs — **EXIF · Image** (TIFF IFD0: ImageDescription, Artist, Copyright, Make, Model, Orientation, Resolution…), **EXIF · Camera** (the Exif sub-IFD: User Comment, capture timestamps, camera/lens identity, ISO, FNumber, ExposureTime…), **GPS** (latitude/longitude/altitude, typed as plain decimal degrees), **XMP** (Title, Creator, Subject, Rights…) and **IPTC** (By-line, Caption, Keywords, CopyrightNotice…). Under the tabs sits **Comment**, a full-width multi-line box — the headline polyglot slot where a PHP payload goes (the JPEG `COM` segment). The **File info** pane below is a read-only report of **everything** the file holds: magic bytes, type and dimensions, every **JPEG marker / PNG chunk / GIF block** with offsets, the parsed **EXIF** (IFD0 + Exif + GPS sub-IFDs), **XMP**, **IPTC**, embedded comments, and a colour-coded hex dump — capped at 512 bytes, with **Options ▾ ▸ View ▸ See more / See all / Reset** to grow or restore it. Opening a file fills every editable field from that file's own metadata. **Save file** (next to Open File) writes the edited image under **any extension** (e.g. `polyglot.php`). It is **pure Python — no `exiftool` binary and no Pillow required**: the Comment goes in a `COM` segment, EXIF/GPS tags are rebuilt into a fresh multi-IFD `TIFF` (ASCII, SHORT/LONG, RATIONAL and GPS DMS), XMP into an Adobe `APP1` packet and IPTC into an `APP13` 8BIM resource; PNG fields become `tEXt` chunks and GIF gets a comment extension — and the container stays a valid, decodable image every time (verified against Pillow in the tests).
- **Servitor** — the Tools section also opens the [Servitor (OAST)](#servitor-oast) server (mint payload hosts, read DNS / HTTP / HTTPS callbacks). It's a single shared window, reachable from every Options ▾ menu.
- **Guidance** — the last section of every Options ▾ dropdown: **Tips** (the offline web-security reader, see the Tips highlight above) and the **AI-Helper** sub-section: **Manage AI** (the AI-backend settings — **Ollama** or **Claude**) and **Wizard** (opens [The Wizard](#the-wizard)).
- **☑ Show media** — a checkbox shared by the Proxy / Repeater / Fuzzer / History menus and remembered across runs. When on, a media response (the body itself, plus any embedded `data:` URIs) shows inline in the Response Body box: images scaled to fit, GIFs animated, audio / video as a card (type, size, duration) with **▶ Open** (system player) and **Save as…**. **Raw text** flips back to the text; **▣ Media** returns.
- **Syntax colouring** — request/response header and body boxes are coloured OWASP ZAP-style (header names, keywords, strings, numbers, comments, JSON keys, HTML tags/attributes), re-coloured ~300 ms after edits. Bodies over 300k chars stay plain.

---

## Servitor (OAST)

Some vulnerabilities never show up in the response you get back — the app does the dangerous thing **asynchronously, out of band**. A **blind** SQL injection, SSRF, XXE or command injection, or data exfiltrated byte-by-byte through DNS, only reveals itself if you run a server the target calls *out* to. That server is the **Servitor** (the same idea as interactsh or any OAST server). Open it from the **Servitor** entry in the **Tools** section of any Options ▾ dropdown.

It does three things: **detect** (the mere arrival of a callback proves a blind vuln fired — there may be nothing to read), **exfiltrate** (data smuggled into a DNS subdomain or a URL path is captured in full), and **correlate** (each payload host carries a unique token, so an interaction ties back to the exact request that caused it).

**The popup.** Interactions stream into the list on the left — **Type** (DNS / HTTP / HTTPS), the **Target** host or name that was hit, the **Source** IP, and the time. Select one to see it in the proxy's familiar request/response panes on the right: the inbound request the target sent *us*, and the reply we gave, with a **Triggered by:** line naming the request that minted the payload (when known). Click **New payload** to mint a fresh host and copy it to the clipboard, then paste it into any request. **Start / Stop** runs the listeners.

**Two modes** (set in the popup's **Options ▾**, also on right-click, alongside the shared Encode · Decode · Sign · Crack toolkit and a Clipboard section):

- **Local (default)** — the DNS + HTTP + HTTPS listeners run on *your* machine. A target on the same network (a lab VM, a container, a box on your LAN) reaches you directly on your LAN IP, so **no VPS and no domain are needed**. HTTPS uses the proxy's own CA; DNS binds port 53 (which needs privilege — raise `collab_dns_port` for an unprivileged lab, or run with the capability).
- **VPS** — run the same listeners on your own public box; the popup **polls it over an authenticated endpoint** (shared token) and shows every interaction locally. Use this for internet targets that must call back across the public internet. *Everything is still read in the popup* — nothing of yours is sent to a third party.

**Manage domains** in the Options menu: **Create / Edit / Delete** the base domains (or `ip:port` addresses) that payloads build on. A domain base mints `token.your-domain` (DNS + HTTP); an `ip:port` base mints `ip:port/token` (HTTP). Minting works whether or not the listeners are running.

**In the Fuzzer.** Mark a `§SERV§` position (the **Insert §SERV§** button, beside Insert §FUZZ§ / §SIGN§). Every request the Fuzzer sends mints a **fresh** Servitor host at that marker and registers it against that exact payload, so when a blind callback lands the popup's **Triggered by:** line names which request fired it — the which-input-fired correlation a static host can't give you. The **Servitor** button opens it to manage those bases.

> ⚠️ A Servitor only works if the target can reach it. On the internet, that means a publicly reachable box (your VPS, or your own machine behind a real public IP with port-forwarding). Some training platforms firewall callbacks to only their own server, so a self-hosted Servitor won't reach those labs — it's for real in-scope targets and your own labs/VMs.

---

## Inspecting a node

Select a node to open the **Node Inspector** panel: its URL, request/response body length (shown as `req. length: N ; resp. length: N`, measured like the History / Fuzzer Req. Size / Resp. Size), status, response time (upstream latency in ms, when the node was captured through the proxy/Repeater — blank for scan/loaded/manual nodes), content type, GET/POST parameters, request & response headers and bodies, and the requests it made. The **status** is honest about *how* it was determined — a real HTTP code, `ERROR — <reason>` when the request never completed, or `NOT SENT — unsafe method` for a `POST`/`PUT`/… observed but not auto-replayed.

The **Overview** tab lists the node's **Possible Attack Surface**: leads worked out by reading its captured request and response, without sending anything — the passive analysis a passive scanner does. Each row reads `[Severity] Category — where: why (WSTG-id)`, most likely first; hovering a row shows every OWASP WSTG test it maps to, its CWE and the catalog the rule comes from. The rules cover the request's inputs (parameter names after Bugcrowd HUNT and Gf-Patterns, URL / path / id / serialized / JWT / encrypted-looking values, NoSQL operators, prototype pollution, parameter pollution, method override, smuggling), how the response treats them (reflection and its HTML / script / attribute / URL / CSS context, Host-header use), the response headers (ZAP's passive rules: CSP, HSTS, framing, CORS, cookies, caching, banners, debug headers), the body (forms, hidden fields, third-party scripts without SRI, mixed content, DOM-XSS sources and sinks, postMessage, web storage, comments, error messages, password hashes, PII, cloud buckets, takeover pages), secrets (221 gitleaks rules), vulnerable JavaScript libraries (retire.js), and authentication and APIs (JWT headers and claims, OAuth / OIDC, SAML, login / reset / MFA / logout flows, session tokens, OpenAPI / WSDL / GraphQL / gRPC, WebSocket handshakes, LLM endpoints). Every WSTG test that leaves a trace in one request/response pair has at least one rule, and so does every issue type from a web vulnerability scanner's catalog that one pair can show (170 of 183 — the DOM-based sink families included; hovering a row names the scanner issue too); the ones that can't be seen that way (lock-out, rate limits over time, race conditions, TLS…) are never claimed. Each row is a lead to test, not a confirmed vulnerability. Large pages are analysed off the UI thread and the result is cached per node. Sources and the coverage matrix: `docs/attack-surface-research.md`; the gitleaks and retire.js data are bundled in `mitmagick_surface_data.json` (rebuild with `./build-surface-data.py`).

Per-node tools live in the inspector's **Options ▾** menu (also on the graph's right-click menu):

- **Send to Repeater** — open the raw request in an editor, tweak anything, resend it, and **Save in Site Structure**. The request line + headers, the **request body**, and the **response** each get their own pane. Switch between **Data In** (the request that fetched the node + its response) and **Data Out** (the requests the node can make). For a **WebSocket** endpoint the Repeater opens in **WS mode**: edit the full handshake (`Host`, `Origin`, cookies, `X-Forwarded-For`, …), connect, and send/receive frames interactively, reconnecting with the edited headers. **Options ▾ ▸ Manage ▸ JS render (headless browser)** is a toggle that changes what **Send** does: left **off** (the default) it sends raw HTTP exactly as before; turned **on**, Send instead drives a **headless browser** to the request's URL and **runs the page's JavaScript**, then shows the **final serialized DOM** in the Response Body pane and a summary of the **JS events** — `alert()` calls, console output, page errors, the final URL — in the Response Headers pane, so **client-side** effects a raw send can't show (DOM XSS, a prototype-pollution gadget firing, a redirect written by script) are visible. It is a GET navigation: a non-GET method / request body aren't replayed (a note says so), and CSP that blocks a payload can stop an alert from firing.
- **Send to Fuzzer** — mark `§FUZZ§` positions in the request **or the body**, load a wordlist, and replay with **ffuf-style match/filter** (`-mc`/`-fc`/`-ms`/`-fs`) and Cluster-bomb / Pitchfork modes. Mark a position **in the URL path** to brute-force hidden endpoints, then **Save in Site Structure** to keep the hits. A **Modes ▾ ▸ Parallel** option fires a batch of requests (an editable number of copies) all at once for **race-condition** testing — **Thread pool**, **Last-byte sync** (HTTP/1.1), or **Single-packet** (the HTTP/2 single-packet attack); the Delay field doesn't apply to a parallel batch.
- **Send to Clickjacker** (Node Inspector, Site Structure and Proxy History **Options ▾**) — build a **clickjacking (UI-redress) proof-of-concept** from the node's captured page. The popup (same size as the History popup) renders the page on the **left** — a headless-browser screenshot of the stored response, its CSS/images resolved against the live origin via an injected `<base>` — and you **click-drag over the control the victim should click**. The **right** half shows the generated PoC HTML live: a near-invisible `<iframe>` of the live target laid over a decoy `<div>` positioned on your selection. **Multistep** clickjacking is supported — use **Decoy step ▸ ＋ Add** to stack several decoys (each drag positions the current one; ◀ ▶ switch which step the drag and decoy text edit), and the output switches to the per-class `.firstClick`/`.secondClick`… template so the victim is walked through several clicks in order. When a multistep attack spans **several pages** (e.g. an account page whose iframe navigates to a confirmation page), **select several nodes/rows** before Send to Clickjacker: each becomes a render page, and a **Page ◀ N/M ▶** selector in the rendered pane switches between them so you can align each decoy against the page its click lands on (the iframe stays one self-navigating `src`, sized to the largest page). The selection is kept in **page CSS pixels**, so resizing the popup — or zooming the render (**Options ▾ ▸ View ▸ Zoom in / Zoom out**) — never changes the generated coordinates. Tune the **iframe opacity** (0 for the real attack, ~0.1 to line the decoy up), the **iframe src (target URL)** the frame loads, and the **decoy text**; **View ▸ Pretty-print output** toggles between the indented template and a minified one-liner, and the box is syntax-coloured. **Options ▾ ▸ Sandbox** adds iframe `sandbox` tokens (`allow-forms`, `allow-scripts`, `allow-same-origin`, `allow-popups`, `allow-modals`, `allow-top-navigation`) — selecting **allow-forms** / **allow-scripts** while leaving **allow-top-navigation** off neutralizes **frame-buster scripts** (the framed page can no longer tell it isn't the top window). **Save result** writes the `.html` and **Copy output** copies it. An attacker weaponizes it by hosting the page and luring a logged-in victim to click the decoy, so the click lands on the framed control in their session — which works only when the target is framable (no `X-Frame-Options` / CSP `frame-ancestors` blocking your origin).
- **Send to DOMer** (Node Inspector, Site Structure and Proxy History **Options ▾**) — a **DOM-Invader-style DOM-vulnerability workbench** driven by MitMagick's own headless browser. One window whose **Options ▾ ▸ Type** picks the mode and **Options ▾ ▸ Manage** holds each type's settings: the canary sources, the auto-click toggles, and a small popup for the **target URL** (plus the canary to highlight, for the augmented DOM). The target URL is shared by every mode, each mode keeps its own **log** (cleared with **Manage ▸ its type ▸ Clear log**), the title bar shows the current type and target, and results are listed in sortable tables like History's. Each action is a **headless capture**: instrumentation is injected **before the page's own scripts** (Chrome CDP `addScriptToEvaluateOnNewDocument`, Firefox falls back to a late inject), the page is driven, and the result is read back.
  - **Source → sink (canary)** — inject a unique canary token into each ticked **source** (query string, hash fragment, **cookie**, **localStorage**, **sessionStorage**, **web message / postMessage**, **form fields**) in one load and report every DOM-XSS **sink** the token reaches (`innerHTML`/`outerHTML`/`insertAdjacentHTML`, `script.src`/`script.text`, `iframe.src`/`srcdoc`, `document.write`/`writeln`, `eval`, `Function`, `setTimeout`/`setInterval(string)`, and `src`/`href`/`srcdoc`/`action`/`formaction` attributes), each with the JavaScript **stack trace** of the hit. An **auto-click / auto-fire** toggle clicks buttons and fills forms after load to trigger more handlers.
  - **Prototype pollution** — **Scan sources** loads the target once per candidate vector (query string and hash fragment in `__proto__[x]`, `constructor[prototype][x]` and dotted `__proto__.x` forms, plus a **cookie** and a **web-message** `{"__proto__":{…}}` vector) with a sentinel property and reports which ones **pollute `Object.prototype`**; **Scan for gadgets** then pollutes each known gadget (`transport_url`, `hitCallback`, `src`, `html`, …) to a unique marker and reports those that reach a sink; selecting a **gadget → sink** finding fills an **Exploit** box with a working `alert(1)` PoC — a URL for a query/hash vector (e.g. `/?__proto__[transport_url]=data:,alert(1);`), which **Open** launches through the proxy, or a `document.cookie` / `postMessage` snippet for the other vectors — and **Copy** puts it on the clipboard.
  - **postMessage** — **Monitor** the web messages a page receives (origin + data), then **Send** a crafted message to it; `§MARK§` in the data is replaced with a unique marker so a sink that echoes the message is flagged.
  - **Augmented DOM** — snapshot the live DOM with **shadow roots expanded**, so a sink buried in a shadow tree or a late-built node is visible; a canary set in **Options ▾ ▸ Manage** is highlighted where it landed.

  A log pane narrates each headless load. CSP that forbids a sink's payload (e.g. no `data:` in `script-src`) can stop the alert from firing — the source/gadget→sink flow is still reported and the log says so. Opened empty from the Tools section it works the same, by hand.
- **Send to CSRFer** (Node Inspector, Site Structure and Proxy History **Options ▾**) — build a **Cross-Site Request Forgery proof-of-concept** from the selected request. The captured transaction seeds every field — **method** (GET/POST), the **target URL** (its query string stripped off and moved into the box), the **query params** and **body** as `name=value` lines, and a **content type** picked from the dropdown of the three enctypes a cross-site form can send (a non-form body such as JSON maps to the `text/plain` trick). The **body is shown exactly as it rode on the wire** — one line, `name=value&name=value`, like a real request body (newlines also work). When the capture is percent-encoded the **URL-Decode body** toggle (Options ▾ ▸ Manage) is set automatically, so the PoC holds the raw value the browser re-encodes on submit (a `%40` left as-is would double-encode to `%2540` and reach the server wrong). Nothing is generated on Send: click **Generate** to build the auto-submitting `<form>` PoC into a syntax-coloured output box, ready to **Copy output** or **Save…** onto an exploit server. Switching **Method** to **GET** **moves the Body Payloads into Query Payloads** and locks the Body box until POST — the **method-based anti-CSRF bypass** (token validation that only checks POST is skipped by resending the request as GET). Its **Options ▾ ▸ Manage** also carries a **URL-Encode Payloads** toggle (off by default). When on, the **whole body** is percent-encoded as one blob — its `&` and `=` included — so a value that itself contains `&` (which the body box would otherwise read as a field separator) survives as `%26` in a single encoded field; the **query** is encoded per name/value instead, since its `&`/`=` are the URL's own separators and must stay literal. Under the Target URL sits a **Cookie-inject URL** field with a **carrier-type dropdown** to its right (`img` / `iframe` / `script` / `link`) and an **Inject cookie** field below it — for the *token-tied-to-a-non-session-cookie* class: when set, the chosen carrier element is emitted **before** the `<form>` with the injection as its `src`/`href`, and its `onerror` (`onload` for `iframe`) submits the form, so the forged cookie is planted first and then the request fires. You give only the **reflection endpoint** after the root in the Cookie-inject URL (e.g. `/?search=test`) and the cookie to plant as `name=value` in **Inject cookie** (e.g. `csrf=fake`); the tool **mounts the CRLF `Set-Cookie` line for you** — `/?search=test` + `csrf=fake` → `https://TARGET/?search=test%0d%0aSet-Cookie:%20csrf=fake%3b%20SameSite=None`. A **partial** Cookie-inject URL (no scheme) is concatenated onto the Target URL's root origin (`/x` → `https://TARGET/x`), while a full absolute URL is used as-is; leaving **Inject cookie** blank uses the Cookie-inject URL verbatim (write the whole `%0d%0a` payload yourself), and leaving the Cookie-inject URL blank means a plain form PoC. To find the values to paste in, **Options ▾ ▸ Manage ▸ Capture CSRF tokens** opens a popup that **captures fresh tokens on demand**: it lists the tokens already in play (the csrf **params** in the payloads and the csrf **cookies** the request carried, e.g. `csrfKey`), and its **Capture** button GETs a token-issuing page (prefilled from the captured request's Referer, editable) with the captured session's Cookie, reading a **fresh** csrf param and any `Set-Cookie` out of the response — this is a **read-only** request, so the state-changing form is *dropped* (never submitted) and the single-use token is not burned. Every token is labelled by source and matched by the shared anti-CSRF name heuristics (`csrf` / `xsrf` / `csrfKey` / `authenticity_token` / `_token` / `nonce` / …, never a hardcoded name). Nothing is auto-applied: you copy the csrf **param** into the form (Body Payloads) and the `csrfKey`-style **cookie** value into the Cookie-inject URL. The **Body Payloads** box is syntax-coloured like the rest, and the params always become hidden `<input>` fields. Each field's label sits above it, Method / Content-Type / **PoC mode** sit just above the output — the **PoC** dropdown (right of Content-Type) picks how the page issues the request: **Input form** (the default auto-submitting hidden-input `<form>`, honouring Method, Content-Type and cookie injection), **document.location** (a `<script>` top-level GET navigation with every param in the query string, which carries a `SameSite=Lax` session cookie — the Lax-bypass class; add any `_method=POST` override as a payload param yourself), **window.open** (the same via `window.open()`), or **Anchor link** (a visible `<a href>` the victim clicks). The navigation modes emit no form and grey out Content-Type. The dialog's own **Options ▾** carries **Manage** (**Capture CSRF tokens** plus the **Auto-submit on load**, **URL-Decode body**, **URL-Encode Payloads** and **No referrer** toggles — the last adds `<meta name="referrer" content="no-referrer">` so the forged request sends no Referer header, defeating a Referer-based CSRF check), **View** (Word wrap / Reset view), **Tools** (the shared toolkit over the boxes) and **Search**. Opened empty from the Tools section it works the same, by hand.
- **Set Shell / Open Shell** — once you've landed an uploaded web shell, **Set Shell** spawns a **shell** node as a *child* of the selected node (you give the shell file/path and the command parameter; the path resolves against the node's URL as a directory). **Open Shell** opens an interactive **Web Shell** terminal (green-on-black, resizable): type a command, hit Enter, and MitMagick sends `…/shell.jpg?<param>=<command>` and prints the raw response. A **URL Encode Commands** toggle percent-encodes the command on the wire only.
- **Encode · Decode · Sign · Crack** — the [security toolkit](#built-in-security-tooling), over the node's content / request / response text.

*(For an AI breakdown of a node, open the Wizard and use **Analyze Node**.)*

---

## The Wizard

Open **Guidance ▸ AI-Helper ▸ Wizard** (in every Options ▾ dropdown) to summon **The Wizard** — an animated **Merlin** (the classic Office-Assistant character) who chats about your target in a playful *"wizardy"* voice while delivering precise pentest/AppSec guidance. He's powered by a local **Ollama** model (any standard model you pick) — or, if you set **Provider ▸ Claude** in **Manage AI**, by the [Claude Code](https://claude.com/claude-code) CLI (a persistent session, no API key) — set under **Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI**.

Don't want the character? **Manage AI ▸ Wizard ▸ Disable** removes Merlin and turns the speech balloon into a plain read-only text box of the same size; the chat, Analyze buttons and Test Scheduler keep working, and the change applies immediately. Right-click the empty space where Merlin stood to clear the current chat.

Under the wizard sit three **Analyze** buttons, each with a target dropdown to its right (pick one item or **ALL**):

- **Analyze Node** — security analysis of a graph node (or every node): likely vuln classes, test cases, payloads.
- **Analyze History** — analysis of intercepted proxy transactions: injectable params, auth/access-control issues, attacks to try.
- **Analyze Tech** — analysis of a host's technology fingerprint (or all hosts): stack risks, misconfigurations, CVEs, next steps.

Whichever backend is selected, the Wizard **only chats and reasons — it holds no tools and takes no actions**. Both backends run the raw model with no added persona, so its replies are the model's own.

Results stream into the same chat balloon, so you can ask follow-ups. The Wizard's **knowledge base** ships with the app and teaches him web security itself: definitions of the core concepts (`mitmagick/concepts.py`) plus the theory, cheat sheets and worked techniques of the Tips data (`mitmagick_tips.json`), cleaned of course and exercise narration. For each question, Analyze action and scheduling run, the Wizard silently gets the few entries that best match it and answers as an expert ("a null byte is …") instead of pointing at a course. To teach him another concept, add an entry to `concepts.py`. Rebuild the bundled cheat-sheet wordlist data with `python3 build-kb-data.py` (public pages, no login; cached) then `python3 build-attack-wordlists.py --cheatsheets`.

On the far right, the **Test Scheduler** turns analysis into a checklist. Pick a node from its dropdown, then click **Schedule** (bottom line, beside Uncomplete / Complete): the Wizard analyses every node + the proxy history + the tech scan and schedules, **per node**, the tests most likely to surface a real vulnerability. Each test is a selectable row (long ones wrap) you can mark **Complete** (green ✓) / **Uncomplete**; the Wizard applauds when a node's tests are all done and lifts a trophy when every node is cleared.

Type a question and press **Enter** — his reply streams into a yellow speech balloon. The animation is fully reactive: he **greets** on open, **idles** with little gestures, starts **listening** when you type, **thinks** while the model is silent, acts out a **writing** animation while the answer streams, and casts a spell when MitMagick does something (a Repeater send, a settings change…).

Every chat **starts fresh** (nothing is replayed), but the Wizard keeps two kinds of state under **`~/.mitmagick/`**: a raw **chat history** log (`conversation.json`) and a distilled **AI memory** (`memory.md`) — a terse bullet list of durable findings that's refreshed by a background pass when you close a chat, and fed back as silent context so the Wizard recalls earlier discoveries in a brand-new conversation. **Right-click the wizard** to clear the current chat; **Wizard ▸ Manage AI** has **Clear chat history** and **Clear AI memory** buttons.

> The Merlin sprites come from the open-source [clippy.js](https://github.com/pi0/clippyjs) assets and are expected at `~/Documents/Projects/Clippy/clippy.js/agents/Merlin/`. The artwork is Microsoft's — keep it to local/personal use.

---

## Tech scan (fingerprinting) and Scan Results

The three scan types — **Browser**, **Fuzzing** and **Tech** (Scan Settings ▸ Type) — each run on their own: a Browser or Fuzzing scan no longer fingerprints anything. Pick **Tech**, then **SCAN TARGET**, to fingerprint the target: server software and versions, frameworks, CMS, CDN/hosting, WAF, analytics, TLS, DNS/CNAME, and HTTP versions. Aggressive mode adds heavier probes (`nmap` ports, active WAF fingerprinting, common-path discovery, WHOIS).

**Scan Results** (toolbar) opens a popup with one tab per scan type, for the domain picked in its **Domain ▾** dropdown (on the tab line, top-right, like the Node Inspector's Options ▾):

- **Browser** / **Fuzzing** — a summary of that scan's last run on the domain: status, start time and duration, then the nodes it found by type and by status code, errors, 404 probes, forms and parameters. The nodes themselves are in the Site Structure.
- **Tech** — the technologies detected.

The popup refreshes itself every two seconds, so a running scan's counts keep moving.

---

## Exporting & reloading scans

From **Options ▾** → **Export / Import** → **Export all sites**, MitMagick writes a `mitmagick_scan_all_<timestamp>.json` containing every graph, node, and tech scan result; **Export current site** writes the active graph with that host's tech scan result. Both also keep each scan's last status (shown in **Scan Results**), and both work for a host that only had a Tech scan (no nodes). Reload either with **Import site(s)** to browse the results offline — no re-scan needed.

---

## Reports

The **Report** button (toolbar, left of ⚙ Settings) turns the current scan into a **formatted, shareable document**. It gathers the **graph nodes**, the **proxy history**, and the **technology fingerprints** into one report and writes it in your chosen format — **HTML** (self-contained, styled), **Markdown**, **XML**, or **JSON** — then a **Save As** dialog picks the file (each format has its own extension). No extra dependencies: every exporter is stdlib-only. Where a site export (above) is for *reloading into MitMagick*, a report is for *reading or handing off* — a write-up of what the scan found.

---

## Settings

**Site Structure ▸ Options ▸ Filter ▸ By status code ▸ 404 Not Found** shows or hides rows for anything that answered 404. It's off by default, as in ffuf: a fuzzing sweep is mostly 404s, and tens of thousands of rows make the tree slow. 404 guesses from a scan stay out of the node count, History, reports and the Wizard's Analyze list; JSON exports keep them, and each keeps only the first 4 KB of its body.

**⚙ Settings** (stored in `~/.mitmagick/settings.json`) holds the app-wide preferences, in three tabs:

- **Interface** — font size, help tooltips, and the app's **Style**: **Classic** (the default), **Classic Dark** (the colours of OWASP ZAP's flat dark theme), **Luna** (Windows XP colours), **Frutiger Aero** (mid-2000s sky-blue, grass-green and glassy aqua), **Cyberpunk**, **Hacker** (green on black) or **Script-kiddie** (pastels in Comic Sans; on Linux, `install.sh` adds the Comic Neue font as its stand-in). A style applies to every open window on Apply/OK, without interrupting the proxy or a scan. The Web Shell keeps its terminal look, and exported reports keep their own colours.
- **Logs** — the session log, coloured per line by kind (the same rules as the splash and status line), with a **Clear Log** button. Opening it from a log line jumps straight to this tab.
- **About** — MitMagick's name, tagline, and the **Tools used** list (Selenium, Requests, Cryptography, Ollama, Tor, hashcat, …).

The settings that belong to one subsystem live in **that subsystem's own `Manage…` popup**, not in ⚙ Settings — so each is edited next to the feature it affects:

- **AI** (**Provider** Local/Claude, then the provider's fields — Local **Install** + **Host** + **Model**, or Claude **Model** — **Wizard animation** on/off, **Clear chat history** / **Clear AI memory**) → **Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI**. See [Optional: AI setup](#optional-ai-setup).
- **Proxy** (listen **port**, default `8080`; CA path; **Export CA cert…** / **Install into system trust**; **Manage Tor**) → **Proxy Options ▸ Manage proxy**.
- **Max concurrent browsers** (default `5`), **Max fingerprint workers**, and the [safe-path list](#safe-path-list) → **Scan Settings ▸ Manage browser-scan**. The fuzzer and tech-scan knobs sit under **Manage fuzzer-scan** / **Manage tech-scan** in the same menu.

Window, browser, and **every popup's** geometry (position + size) are remembered automatically between sessions (under `~/.mitmagick/popups.json`).

---

## Project layout

MitMagick is organized as a small package of **single-responsibility modules** under
`mitmagick/`, kept readable by splitting the program by concern:

| module | responsibility |
|--------|----------------|
| `deps.py` | third-party imports + availability flags + the Tk file-dialog hardening |
| `helpers.py` | shared request/HTTP helpers (raw-request parsing, header injection, auth) |
| `style.py` / `syntax.py` | the palette (`C`) and the app styles; ZAP-style syntax colouring |
| `widgets.py` / `hscroll.py` / `logstyle.py` | custom widgets + popup-geometry persistence; horizontal scrolling; log colouring |
| `settings.py` / `model.py` | settings persistence, and the `SiteNode` data model |
| `fingerprint.py` | technology fingerprinting (corpus + probes) |
| `scan.py` | the browser-driven crawler, scan modes, and API-endpoint discovery |
| `raceengine.py` | the parallel/race-condition send engine (thread-pool, last-byte, HTTP/2 single-packet) |
| `icons.py` / `panels.py` / `inspector.py` | graph node icons; the Site-Structure graph and the Node Inspector |
| `dialogs.py` / `tools.py` | Settings/Manage/Repeater/Fuzzer/Auth dialogs; Encode·Sign·Crack·Encrypt tooling |
| `hashgen.py` | the hash generators behind Encrypt |
| `proxy.py` / `wsrepeater.py` | the intercepting HTTP/HTTPS proxy and its panels; the WebSocket repeater engine |
| `oast.py` | the Servitor (OAST) DNS/HTTP/HTTPS listeners and interaction store |
| `deobfuscate.py` / `disassemble.py` | the static JS deobfuscator and the disassembler |
| `media.py` | the inline image / GIF / audio / video viewer |
| `surface.py` | the Possible Attack Surface rules (passive analysis of one request/response) |
| `report.py` | the HTML / Markdown / XML / JSON report exporters |
| `concepts.py` | the web-security concept definitions in the Wizard's knowledge base |
| `tips.py` | the offline web-security reading popup |
| `wizard.py` / `aiclient.py` | the Merlin animated assistant + memory; the Ollama AI backend |
| `splash.py` / `progresspopup.py` | the startup splash and the progress popup |
| `gui.py` / `app.py` | declarative widget construction and the `app` master class |

The app is one tightly-woven Tk program, so these files **share a single namespace**:
`mitmagick/__init__.py` executes them, in dependency order, into the package globals —
the whole app behaves as one program while the source stays split into focused files.
`mitmagick.py` at the repo root is just the launcher (`python3 mitmagick.py`).

`install.sh` copies both the launcher and the `mitmagick/` package to `~/.mitmagick`.

---

## Troubleshooting

- **"No WebDriver available"** — install Chrome/Chromium or Firefox. Selenium Manager usually fetches the driver; otherwise install `chromium`/`firefox-esr`.
- **Nothing happens on scan / empty tree** — check the target is reachable (try the `www.` host); transient DNS/connection errors are logged in the status area.
- **HTTPS shows cert warnings** — the browser doesn't trust the MitMagick CA. Use **Open Browser** (it sets this up), or trust `~/.mitmagick/ca/mitmagick-ca.crt` via **Proxy Options ▸ Manage proxy ▸ Install into system trust**. Installing `libnss3-tools` (`certutil`) lets the launched Firefox profile trust it without sudo.
- **Can't turn on Intercept / SCAN is greyed** — scanning and intercepting are mutually exclusive; stop the scan to intercept, or turn Intercept off to scan.
- **Proxy didn't start / "bind failed"** — port `8080` is already in use; change it in **Proxy Options ▸ Manage proxy**.
- **Analyze buttons / the Wizard / Test Scheduler do nothing** — on the **Local** provider, Ollama isn't running or the model name in Settings doesn't exist (start Ollama and/or install a model in **Manage AI ▸ Install**); on the **Claude** provider, the `claude` CLI isn't installed or signed in (install [Claude Code](https://claude.com/claude-code) and sign in — **Manage AI ▸ Log in to Claude**, or run `claude` once). **Manage AI ▸ Test Connection** tells you which.
- **The Wizard won't appear** — the Merlin sprites are missing (expected at `~/Documents/Projects/Clippy/clippy.js/agents/Merlin/`); Pillow is also required.
- **Crack does nothing** — install `hashcat` + `hashid` (preinstalled on Kali, and `install.sh` installs both); the dialog reports if a tool is missing.
- **Crack stops instantly with no result** — hashcat has no compute device. On a VM or headless box with no GPU it aborts before trying a single candidate; the Result box names the real reason (e.g. *No devices found* / *Not enough allocatable device memory*). Fix: give hashcat a CPU OpenCL backend — `install.sh` installs `pocl-opencl-icd` for this; after it, `hashcat -I` should list a CPU device.
- **Getting blocked (403 everywhere)** — MitMagick already sends a normal User-Agent. If a target still 403s every request it's a stricter WAF/Cloudflare policy — try **Stealth** mode. (Tech Scan often still succeeds.)
- **Auth header not on page loads** — you're on Firefox; install Chrome for CDP header injection.

---

## Responsible use

MitMagick is a security-testing tool. Crawling, probing, fuzzing, authenticated scanning, token forging, and hash cracking can generate significant traffic and exercise sensitive functionality. **Always operate within an explicit authorization scope.** You are responsible for how you use it.
