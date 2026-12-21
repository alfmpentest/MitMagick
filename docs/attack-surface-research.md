# Possible Attack Surface — sources and coverage

Research for the Node Inspector's **Possible Attack Surface** list
(`mitmagick/surface.py`). Goal: flag every attack surface that can be seen by
**reading one captured request/response pair**, without sending anything.
Gathered 2026-11-21 from the primary catalogs below (downloaded, not summarised
from memory).

## What "all" can mean

No single source lists "everything a passive read can find". The most complete
taxonomy of web testing is the **OWASP Web Security Testing Guide** (WSTG, 132
tests). So "all" is defined here as: **every WSTG test that leaves any trace in
one request/response pair is covered by at least one rule**, and every test
that leaves none is listed below with the reason. The matrix is the checklist;
a test that changes from "No" to "Yes" needs a new rule.

The rule *details* come from the tools that already do passive analysis at
scale: ZAP's passive rules (155 rules), the HUNT and gf parameter lists,
gitleaks' secret rules (222) and retire.js' vulnerable-library database (77
libraries).

## Sources

| Source | What it gives | Size | License |
|---|---|---|---|
| [OWASP WSTG checklist](https://github.com/OWASP/wstg/blob/master/checklists/checklist.json) | The taxonomy: what to cover | 132 tests | CC-BY-SA-4.0 (IDs cited only) |
| [ZAP alert list](https://www.zaproxy.org/docs/alerts/) (Passive) | Response/header/cookie/disclosure rules with CWE | 155 rules and sub-rules | Apache-2.0 |
| [Bugcrowd HUNT](https://github.com/bugcrowd/HUNT) | Parameter name → vulnerability class | 7 classes, ~120 names | Apache-2.0 |
| [Gf-Patterns](https://github.com/1ndianl33t/Gf-Patterns) | Parameter names and URL patterns per class, interesting file extensions | 14 sets, ~600 patterns | MIT |
| [gitleaks](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) | Secret / token formats with keyword prefilters | 222 rules | MIT |
| [retire.js repository](https://github.com/RetireJS/retire.js/tree/master/repository) | JS library versions with known CVEs | 77 libraries | Apache-2.0 |
| [PortSwigger Web Security Academy](https://portswigger.net/web-security/all-topics) | Cross-check of topics (request smuggling, cache deception, prototype pollution, NoSQL, LLM) | — | reference only |

Burp Scanner's issue-definition table (portswigger.net/kb/issues) is rendered
by JavaScript; it was read on 2026-11-21 with a headless Chromium — see
"Burp Suite" below.

## Coverage matrix (WSTG)

**Yes** — the pair carries a direct signal. **Partial** — it carries a hint that
makes the test worth running. **No** — nothing in one pair shows it.

### Information gathering
| WSTG | Test | Passive? | Signal in the pair |
|---|---|---|---|
| INFO-01 | Search engine recon | No | Needs external search |
| INFO-02 | Fingerprint web server | Yes | `Server`, `Via`, `X-Powered-By`, banners, error page styles; ZAP 10036/10037/10039/10009 |
| INFO-03 | Webserver metafiles | Partial | The node *is* `robots.txt` / `sitemap.xml` / `security.txt` / `.well-known/*`: list its disallowed / hidden paths |
| INFO-04 | Attack surface identification | Yes | This whole feature |
| INFO-05 | Page content leakage | Yes | HTML/JS comments (ZAP 10027), emails, internal hosts, private IPs (ZAP 2), full paths (ZAP 110009), source code (ZAP 10099), hashes (ZAP 10097), timestamps (ZAP 10096), PII (ZAP 10062) |
| INFO-06 | Application entry points | Yes | Every query / body / JSON / multipart / cookie / header input; forms and their actions; hidden fields |
| INFO-07 | Execution paths | No | Needs the whole crawl |
| INFO-08 | Framework fingerprint | Yes | Cookie names (`PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `laravel_session`, `csrftoken`…), meta generator, framework headers, script paths; ZAP 10109 |
| INFO-09 | Architecture | Partial | `Via`, `X-Cache`, `CF-Ray`, `X-Amz-*`, `X-Backend-Server` (ZAP 10039), load-balancer cookies |

### Configuration and deployment
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| CONF-01 | Network infrastructure | Partial | Proxy / CDN / WAF headers |
| CONF-02 | Platform configuration | Yes | Debug modes and dev tokens (ZAP 10056 X-Debug-Token, 10052 X-ChromeLogger-Data), default pages, stack traces |
| CONF-03 | Backup / unreferenced files | Partial | URL ends in `.bak`, `.old`, `.swp`, `~`, `.zip`, `.sql` (gf interestingEXT); links to them in the body |
| CONF-04 | Admin interfaces | Partial | Path or links containing `admin`, `manage`, `console`, `actuator`, `phpmyadmin`… |
| CONF-05 | HTTP methods | Partial | `Allow` / `Access-Control-Allow-Methods` listing PUT/DELETE/TRACE; method override params/headers (`_method`, `X-HTTP-Method-Override`) |
| CONF-06 | HSTS | Yes | ZAP 10035-1…8 (missing, max-age 0, malformed, on plain HTTP) |
| CONF-07 | File permissions | No | Server-side |
| CONF-08 | Subdomain takeover | Partial | Body / CNAME-style error fingerprints ("NoSuchBucket", "There isn't a GitHub Pages site here", Heroku "No such app"…) |
| CONF-09 | Cloud storage | Yes | S3 / GCS / Azure Blob URLs in the pair; `NoSuchBucket`, bucket XML listings |
| CONF-10 | CSP | Yes | ZAP 10038, 10055-1…14 (missing, report-only, wildcards, unsafe-inline/eval/hashes, missing fallback) |
| CONF-11 | Path confusion | Partial | Static-looking path (`.css`, `.js`) returning dynamic HTML/JSON with user data → web cache deception |
| CONF-12 | Browser security controls | Yes | `X-Content-Type-Options` (ZAP 10021), `Referrer-Policy`, `Permissions-Policy` (ZAP 10063), COOP/COEP/CORP (ZAP 90004) |
| CONF-13 | Feature flags | Partial | Flag-like fields in JSON responses / params (`feature_`, `beta`, `enable_`, `flags`) |
| CONF-14 | Web cache poisoning | Partial | Cacheable response (ZAP 10049, `Age`, `X-Cache: HIT`) **and** unkeyed-looking inputs reflected (`X-Forwarded-Host`, `X-Original-URL`); `Vary` |

### Identity and authentication
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| IDNT-01…03 | Roles, registration, provisioning | Partial | Request is a register / invite / role-change endpoint; role fields in bodies |
| IDNT-04 | Account enumeration | Partial | Login / reset / register endpoint whose response names the user state ("user not found", "already registered") |
| IDNT-05 | Email verification | Partial | Verify / confirm endpoint with token in URL |
| ATHN-01 | Default credentials | Partial | Login form on a known product (fingerprint) |
| ATHN-02 | Lock-out | No | Needs repeated attempts |
| ATHN-03 | Bypass auth schema | Partial | Auth decided by a client-side field (`authenticated=true`, `role=` cookie, `isLoggedIn` in JS) |
| ATHN-04 | Remember password | Yes | Credentials or long-lived tokens in cookies; `autocomplete` on password fields |
| ATHN-05 | Browser cache | Yes | Authenticated / sensitive response without `Cache-Control: no-store` (ZAP 10015) |
| ATHN-06 | Weak auth methods | Yes | HTTP Basic / Digest / NTLM (`Authorization`, `WWW-Authenticate`; ZAP 10105), credentials over HTTP, password in URL |
| ATHN-07 | Security questions | Partial | Endpoint / form fields named question/answer |
| ATHN-08 | Password change / reset | Partial | Reset endpoint; token in URL; reset token or new password echoed in the response; `Host` used to build reset links |
| ATHN-09 | Alternative channel | No | Needs other channels |
| ATHN-10 | MFA | Partial | OTP / 2FA endpoint; OTP code or "remember device" flag in client-controlled data |
| ATHN-11 | SAML | Yes | `SAMLRequest` / `SAMLResponse` / `RelayState` params (ZAP 10070): signature present?, decoded XML |
| ATHN-12 | Passkeys / WebAuthn | Partial | WebAuthn endpoints / `navigator.credentials` in JS |
| ATHN-13 | OpenID Connect | Yes | `redirect_uri`, `state` / `nonce` missing, `response_type=token` (implicit), `id_token` in URL |

### Authorization
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| ATHZ-01 | Traversal / file include | Yes | File-ish names and values (HUNT, gf lfi, gf img-traversal) |
| ATHZ-02 | Bypass authorization | Partial | 401/403 responses; access decided by headers (`X-Original-URL`, `X-Forwarded-For`) |
| ATHZ-03 | Privilege escalation | Partial | Role / privilege fields in requests and responses (HUNT debug & logic, gf debug_logic) |
| ATHZ-04 | IDOR | Yes | Id-ish names (HUNT, gf idor), numeric / UUID / ObjectId values and path segments |
| ATHZ-05 | OAuth | Yes | `redirect_uri`, `state` missing, `response_type=token`, `code` / `access_token` in URL or `Referer`, PKCE absent |

### Session management
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| SESS-01 | Session schema | Yes | Session cookie found; low-entropy / sequential / decodable (base64 JSON, user id) token |
| SESS-02 | Cookie attributes | Yes | HttpOnly / Secure / SameSite (ZAP 10010, 10011, 10054), loose Domain / Path (ZAP 90033), long expiry |
| SESS-03 | Session fixation | Partial | Session id accepted from URL (ZAP 3); login response that doesn't set a new session cookie |
| SESS-04 | Exposed session variables | Yes | Session id in URL (ZAP 3) or `Referer` (ZAP 3-3), in a cacheable response |
| SESS-05 | CSRF | Yes | State-changing request with cookie auth and no token (ZAP 10202), `SameSite=None`, missing `Sec-Fetch-*` (ZAP 90005) |
| SESS-06…07 | Logout, timeout | Partial | Logout endpoint that doesn't expire the cookie; cookie lifetime |
| SESS-08 | Session puzzling | No | Needs flows |
| SESS-09 | Session hijacking | Yes | Session cookie without Secure on HTTPS, or any cookie over HTTP |
| SESS-10 | JWT | Yes | JWT anywhere; `alg` none/HS*, `kid`, `jku`, `x5u`, `jwk` headers, no `exp`, sensitive claims |
| SESS-11 | Concurrent sessions | No | Needs two sessions |

### Input validation (injection)
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| INJT-01 | Reflected XSS | Yes | Input reflected verbatim, by context: HTML text, attribute (ZAP 10031), event handler (ZAP 10043), script block, URL attribute; charset controllable (ZAP 10030) |
| INJT-02 | Stored XSS | Partial | Stored-content endpoint (comment, profile, message…) whose input appears in a later page — one pair: the write endpoint |
| INJT-03 | Parameter pollution | Yes | Same parameter twice; form action without the parameter (ZAP 10026) |
| INJT-04 | SQL injection | Yes | gf/HUNT sqli names; SQL error messages (ZAP 90022) |
| INJT-05 | LDAP injection | Partial | Names like `uid`, `cn`, `dn`, `filter`; LDAP errors |
| INJT-06 | XML injection / XXE | Yes | XML / SOAP bodies, `application/xml`, SVG / DOCX uploads, WSDL (ZAP 90030) |
| INJT-07 | SSI injection | Partial | `.shtml` / `.stm` pages; `<!--#` in responses |
| INJT-08 | XPath injection | Partial | XPath errors; XML-backed search |
| INJT-09 | IMAP/SMTP injection | Partial | Mail-sending endpoints (`to`, `cc`, `subject`, `from` params) |
| INJT-10 | Code injection | Partial | `eval`, `code`, `expr`, `formula` params; language errors |
| INJT-11 | Command injection | Yes | HUNT / gf rce names; host / IP / filename values |
| INJT-12 | Format string | Partial | Free-text params into native / C-backed services |
| INJT-13 | Incubated | No | Needs a later trigger |
| INJT-14 | Response splitting | Yes | Input reflected in a response header (Location, Set-Cookie…) |
| INJT-15 | Request smuggling | Partial | Request with both `Content-Length` and `Transfer-Encoding`, or odd TE; front-end/back-end chain visible (`Via`, CDN headers); HTTP/1.1 keep-alive |
| INJT-16 | Host header injection | Yes | `Host` / `X-Forwarded-Host` value reflected in body, links or `Location` |
| INJT-17 | SSTI | Yes | HUNT / gf ssti names; reflected input in rendered pages; template-engine errors / fingerprints |
| INJT-18 | SSRF | Yes | URL-ish names (HUNT, gf ssrf/redirect) and URL / host / IP values; webhooks; PDF / image fetchers |
| INJT-19 | Mass assignment | Yes | JSON / form object writes; response object has more fields than the request sent |
| INJT-20 | CSV injection | Partial | Export endpoints (`.csv`, `text/csv`, `export` in path) fed by user fields |
| INJT-21 | Prototype pollution | Partial | JSON bodies with nested objects / merge-like endpoints; `__proto__` / `constructor` handling in JS; query parsers with `a[b]=` syntax |
| INJT-22 | Deserialization | Yes | Java (ZAP 90002), .NET ViewState (ZAP 10032, 10094), JSF ViewState (ZAP 90001), PHP, pickle, YAML, base64 objects |
| INJT-23 | Server-side redirect | Yes | Redirect params; off-site redirect (ZAP 10028); input in `Location` |
| INJT-24 | Unicode normalization | Partial | Username / email fields (registration, login) |
| INJT-25 | JSON parser differentials | Partial | Duplicate JSON keys; JSON forwarded between services |
| INJT-26 | Document rendering | Yes | PDF / image / HTML-to-PDF endpoints taking HTML or URLs (`html`, `template`, `url`) |
| INJT-27 | ReDoS | Partial | Search / validation params; user-supplied regex (`regex`, `pattern` params) |

### Error handling and cryptography
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| ERRH-01 | Error handling | Yes | Stack traces, debug pages, framework errors (ZAP 10023, 90022, 110009) |
| CRYP-01 | Weak TLS | No | Needs the TLS handshake (outside the pair) |
| CRYP-02 | Padding oracle | Partial | Encrypted-looking tokens (hex / base64 with block-size lengths) in params or cookies |
| CRYP-03 | Unencrypted channels | Yes | Plain HTTP; credentials / session on HTTP; HTTP↔HTTPS form posts (ZAP 10041, 10042); mixed content (ZAP 10040) |
| CRYP-04 | Weak primitives | Yes | Password hashes / MD5 / SHA-1 in responses (ZAP 10097); weak JWT algs |

### Business logic
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| BUSL-01…03 | Data validation, forgeable requests, integrity | Partial | Client-trusted values: price, amount, quantity, discount, total, hidden form fields, hashes of request data |
| BUSL-04, 05, 07, 11 | Timing, limits, misuse, inventory | No | Need repetition / timing |
| BUSL-06 | Workflow circumvention | Partial | Step / stage params (`step=3`, `stage`, `next_step`) |
| BUSL-08…09 | Upload types / malicious files | Yes | Multipart file fields; `accept` attributes; upload endpoints |
| BUSL-10 | Payment | Partial | Payment endpoints; price / currency / amount fields from the client |

### Client side
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| CLNT-01 | DOM XSS | Yes | Sources (`location.*`, `document.URL`, `document.referrer`, `window.name`, `postMessage` data) and sinks (`innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout(string)`, `$()` / `.html()`) in scripts (ZAP 10110) |
| CLNT-02 | JavaScript execution | Yes | `eval` / `Function` / `javascript:` sinks |
| CLNT-03 | HTML injection | Yes | Input reflected in HTML text |
| CLNT-04 | Client-side redirect | Yes | `location = …` / `location.href` fed by URL data |
| CLNT-05 | CSS injection | Partial | Input reflected in `<style>` / `style=` |
| CLNT-06 | Resource manipulation | Partial | Script / iframe / XHR URLs built from the URL |
| CLNT-07 | CORS | Yes | Origin reflected, `null`, `*` with credentials (ZAP 10098) |
| CLNT-08 | Clickjacking | Yes | No XFO / frame-ancestors (ZAP 10020) |
| CLNT-09 | WebSockets | Yes | Upgrade request: no Origin check visible, `ws://` on HTTPS, token in URL |
| CLNT-10 | Web messaging | Yes | `addEventListener('message'` without `event.origin` check; `postMessage(…, '*')` |
| CLNT-11 | Browser storage | Yes | Tokens / PII written to `localStorage` / `sessionStorage` in scripts |
| CLNT-12 | XSSI | Yes | Authenticated JSON / JS array response without anti-XSSI prefix; JSONP |
| CLNT-13 | Reverse tabnabbing | Yes | `target=_blank` without `rel=noopener` (ZAP 10108) |
| CLNT-14 | Client-side template injection | Yes | AngularJS / Vue in the page + input reflected in a template region |
| CLNT-15 | DOM clobbering | Partial | `window.x || …` / `document.x` lookups on named globals + user HTML |
| CLNT-16 | XS-Leaks | Partial | Missing COOP / CORP; responses whose size/status depends on the user |
| CLNT-17 | Client-side path traversal | Partial | `fetch('/api/' + param)` patterns |
| CLNT-18 | Service workers | Yes | `navigator.serviceWorker.register` in scripts; SW scope |
| CLNT-19 | DNS rebinding | No | Network-level |

### API, WebAssembly
| WSTG | Test | Passive? | Signal |
|---|---|---|---|
| APIT-01 | API recon | Yes | API paths, OpenAPI / Swagger / WSDL / GraphQL schema responses, versioned paths (`/v1/`) hinting at older versions |
| APIT-02 | BOLA | Yes | Same as ATHZ-04 |
| APIT-03 | Excessive data exposure | Yes | Response objects with sensitive fields (password, hash, token, ssn, email of others, internal ids, `is_admin`) |
| APIT-04 | BFLA | Partial | Admin-looking API paths and methods |
| APIT-05 | API auth | Yes | API keys in URL, Basic auth, missing auth on a data endpoint |
| APIT-06 | Rate limiting | Partial | `X-RateLimit-*` headers present or absent on sensitive endpoints |
| APIT-07 | Mass assignment | Yes | Same as INJT-19 |
| APIT-09 | Inbound webhooks | Partial | Webhook endpoints; signature headers absent |
| APIT-10 | gRPC | Yes | `application/grpc`, gRPC-Web, reflection service |
| APIT-99 | GraphQL | Yes | Endpoint, introspection result in response, batching arrays, field suggestions in errors |
| WASM-01…03 | WebAssembly | Partial | `.wasm` response or `WebAssembly.instantiate` in scripts (the app's Disassembler takes it from there) |

### Beyond the WSTG
From the ZAP and PortSwigger lists, not their own WSTG test:
vulnerable JS libraries (retire.js, ZAP 10003), server versions with known CVEs
(ZAP 20020), cross-domain script includes without SRI (ZAP 10017, 90003),
polyfill.io-style malicious script hosts (ZAP 10115), image EXIF / GPS (ZAP
10103), charset mismatches (ZAP 90011), base64 disclosure (ZAP 10094), NoSQL
operators in JSON (`$ne`, `$gt`, `$where`), LLM / chat endpoints (prompt
injection, PortSwigger "Web LLM attacks"), web cache deception (PortSwigger).

## Not observable from one pair

INFO-01, INFO-07, CONF-07, ATHN-02, ATHN-09, SESS-08, SESS-11, INJT-13,
CRYP-01, BUSL-04/05/07/11, CLNT-19. They need repeated or timed requests, other
sessions or channels, the TLS layer, or the whole crawl. The list never claims
them.

## Burp Suite

Burp's own scanner is closed source; what is public is its **issue list**
(183 issue types: name, typical severity, type index, CWE) and the source of
many **BApp Store extensions** on github.com/PortSwigger. Both were read on
2026-11-21.

| Source | License | Used as |
|---|---|---|
| Burp issue definitions (portswigger.net/kb/issues) | PortSwigger content | coverage checklist (names / CWE only, no text copied) |
| Additional Scanner Checks | none stated | idea list (DOM sources / sinks, HSTS minimum age, X-XSS-Protection, HTTP→HTTPS redirect) |
| Error Message Checks (96 rules) | none stated | technology checklist only — own patterns written |
| Software Version Reporter (113 rules) | none stated | technology checklist only — own patterns written |
| J2EEScan passive rules | GPL-2.0 | idea list (Struts token, SQL in responses, login detected by fields) |
| JS Link Finder | MIT | endpoint-extraction regex (portable with attribution) |
| Param Miner, HTTP Request Smuggler, Backslash Powered Scanner | Apache-2.0 | header / parameter wordlists — active-scan material, not passive |

### Burp issue types and the rules

Of the 183 issue types, 23 need an active probe or another layer and are out of
scope for one pair: second-order SQLi, PUT/TRACE probing, out-of-band and
external-service interaction, code-injection families confirmed by payloads,
client-side desync, referer / user-agent-dependent responses, suspicious input
transformation, XML entity expansion, JWT weak-secret / signature-not-verified
confirmation, GraphQL content-type validation, TLS certificate, hidden HTTP/2,
and the four "generated issue" placeholders.

Already covered: injection leads by name and value, reflected / stored XSS,
DOM XSS, CSP not enforced / untrusted script / style, CORS arbitrary and
unencrypted origin, cache deception, CSRF, JWT none / jku / x5u / jwk,
cleartext password, password in GET, session token in URL, cookie flags and
parent domain, file upload, frameable response, cross-domain script include,
mixed content, HSTS, directory listing, emails, private IPs, credit cards,
private keys, robots.txt, OpenAPI, vulnerable JS dependency, open redirect,
serialized objects in requests, GraphQL introspection / suggestions, request
smuggling leads, content type not specified.

**Gaps found (all implemented since — see Implementation):**

| Burp issue type(s) | Rule to add |
|---|---|
| DOM-based families (#36–54, #107–109, #122–147): JavaScript injection, client-side SQL / XPath / JSON injection, WebSocket URL poisoning, local file path manipulation, cookie manipulation, Ajax header manipulation, DOM DoS, web message / storage manipulation, link / document.domain / DOM data manipulation | a sink table per family (the PortSwigger DOM sink list), each flagged with a source nearby |
| SQL statement in request parameter (#92) | value that parses as SQL (SELECT…FROM, UNION, INSERT INTO, WHERE) |
| ASP.NET ViewState without MAC (#94) | decode __VIEWSTATE: no MAC trailer → High |
| ASP.NET tracing enabled (#4) | trace.axd response |
| Serialized object in HTTP message (#97) | also in response bodies and Set-Cookie values |
| Duplicate cookies set (#98) | the same cookie set twice in one response |
| Long redirection response (#96) | 3xx with a large HTML body |
| Password returned in later response (#89) | password input with a prefilled value |
| Password returned in URL query string (#91) | password= in Location / links |
| Password value set in cookie (#117) | Set-Cookie value equal to the submitted password / pass-named cookie |
| Cross-domain Referer leakage (#112) | URL with a query string + off-site resources / links, no Referrer-Policy |
| Browser XSS filter disabled (#120) | X-XSS-Protection: 0 (and malformed values) |
| Flash / Silverlight cross-domain policy (#55, #56) | crossdomain.xml / clientaccesspolicy.xml allowing * |
| CSP: allowlisted script resources (#57) | script-src hosts that serve JSONP / AngularJS (CSP bypass gadgets) |
| CSP: malformed syntax (#60) | unknown directives, values without a directive |
| CORS: any CORS / all subdomains trusted (#69, #72) | ACAO present (info); ACAO is a sibling subdomain |
| Path-relative style sheet import (#39) | relative stylesheet href in a page without a doctype |
| Client-side HPP (#150, #151) | input reflected inside a URL attribute's query string |
| Form action hijacking (#152, #153) | input reflected into a form action |
| Database connection string disclosed (#154) | Server=…;Database=…;User Id / jdbc: / scheme://user:pass@ URIs |
| Source code disclosure (#155) | ASP / JSP server tags and other code in responses |
| SSN disclosed (#160) | ###-##-#### near "ssn" / "social security" |
| JSON Web Key Set / JWT private key disclosed (#164, #165) | JWKS response; a JWK with a private "d" member |
| Base64-encoded data in parameter (#169) | parameter that decodes to readable text |
| Multiple content types / no charset / unrecognized charset / content type incorrectly stated (#170–173) | header vs body sniffing, charset checks |
| Unencrypted communications (#176) | any plain-HTTP page (info) |
| React Server Components RCE (#24) | RSC / Next.js Server Action request or response (`RSC`, `Next-Action`, `text/x-component`) |
| Web cache poisoning (#28) | cacheable response that reflects an unkeyed header (Host-family / X-Forwarded-*) |

From the extensions, also: HSTS max-age below six months, HTTP → HTTPS
redirect (SSL-stripping lead), Struts token hidden field, SQL statements in
responses, login detected by its user/password fields (not only the path),
jQuery `$(window).on("message")` listeners, and JS Link Finder's endpoint
pattern in place of ours.

## Implementation

`mitmagick/surface.py` — 179 rules in a registry (`SURFACE_RULES`), each with
its WSTG tests, CWE, source and Burp issue types. All "Gaps" in the Burp
section above are implemented; `SURFACE_BURP_ISSUES` holds Burp's 183 issue
names and `tests/test_attack_surface_burp.py` checks that each of the 170 a
single pair can show maps to a rule (`surface_burp_coverage()`); the 13 in
`SURFACE_BURP_NOT_OBSERVABLE` need an active probe or another layer. `tests/test_attack_surface_auth.py` checks the
contract above: every Yes / Partial test in the matrix has a rule
(`surface_coverage()`), and no rule claims a "No" test. Bundled data:
`mitmagick_surface_data.json` (221 gitleaks rules, 68 retire.js libraries),
built by `build-surface-data.py` — run it again to refresh from upstream.

Known limits: the rules read one pair, so stored XSS, enumeration and fixation
are reported as places to test, not outcomes; Burp's issue list could not be
cross-checked (see Sources); a 2 MB HTML page takes about 2 s, which is why the
inspector analyses on a worker thread and caches per node.
