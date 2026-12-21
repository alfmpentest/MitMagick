# Tips: Burp Suite → MitMagick rewrite

Change log for `mitmagick_tips.json`. Every Tips step or example that told the reader to use a Burp Suite tool or workflow has been rewritten against `docs/mitmagick-feature-map.md`, and checked in the source where the map was unclear.

Only the text in `s` / `seg` was changed (plus 3 titles, see below). No blocks were added, removed, merged or split, so every page keeps its sequence of block kinds and every section keeps its page count. The file format is unchanged: indent=1, ensure_ascii=False, no trailing newline.

Backup of the file from before this rewrite: `/tmp/claude-1000/-home-augusto-sec-mitmagick-mitmagick/b0b7f315-da1c-43b0-a360-fc4e41920624/scratchpad/tips.pre-burp-rewrite.json`.

## Counts

- Pages in the file: 458. The audit flagged 121 of them with broad terms such as proxy, scanner, extension, target, intercept, tab and Repeater.
- Pages changed: 47. 45 have text edits (87 block edits), and 2 more changed only their title.
- Pages flagged but left as they are: 74. Either the term was generic (a file *extension*, the *target* website, intercepted SMS codes, a reverse or caching *proxy*), it was the subject matter (the Web LLM pages on AI-powered scanners), it was a lab username (`carlos~montoya`), or the text was already tool-neutral (see "Left as is").

## Title changes

MitMagick's Repeater cannot send requests in parallel, so these titles named a Burp-only capability:

- Race conditions › section *Detecting and exploiting limit overrun race conditions with Repeater* → *… with parallel requests*
- its two pages *… with Repeater* and *… with Repeater - Continued* → *… with parallel requests* and *… with parallel requests - Continued*
- WebSockets vulnerabilities › Manipulating WebSocket traffic › *Intercepting and modifying WebSocket messages* → *Observing WebSocket messages* (QA review: the body says MitMagick can't hold or edit frames)

## Changes (page › [block]: before → after)

### Web cache deception › Constructing a web cache deception attack › Constructing a web cache deception attack
- [1] ~~…your intercepting proxy,…~~ → …MitMagick's Proxy **History** or the Node Inspector,…
- [6] ~~…an intercepting proxy,…~~ → …MitMagick's Repeater,…

### Web cache deception › Constructing a web cache deception attack › Using a cache buster
- [1] ~~…using a parameter-discovery tool such as Arjun. To do this, add a dynamic cache buster (a unique query parameter) to every request, and check the added query strings in the proxy history.~~ → …with MitMagick's Fuzzer. To do this, add a cache buster with a `§FUZZ1§` marker to the query string (for example `?cb=§FUZZ1§`) and load a list of unique values, so every request gets a fresh cache key. Each request the Fuzzer sends also appears in the Proxy **History**, tagged **F**.

### Web cache deception › Using path mapping discrepancies › Exploiting path mapping discrepancies
- [7] ~~an automated scanner automatically detects web cache deception vulnerabilities that are caused by path mapping discrepancies during audits.…~~ → MitMagick doesn't flag web cache deception on its own. To confirm a path mapping discrepancy, send each modified request twice in the Repeater and compare the cache headers (such as `X-Cache`, `Age` or `Cache-Control`) in the response headers.…

### Web cache deception › Using delimiter discrepancies › Exploiting delimiter discrepancies - Continued
- [3] ~~…the Fuzzer to quickly test these characters. To prevent the Fuzzer from encoding the delimiter characters, turn off the Fuzzer's automated character encoding under **Payload encoding** in the **Payloads** side panel.~~ → …MitMagick's Fuzzer to quickly test these characters: put a `§FUZZ1§` marker where the delimiter goes and load a list of the characters. The Fuzzer sends each payload exactly as listed unless you add an encoding to that position under **Processors**, so leave its processor chain empty to keep the delimiter characters unencoded.

### Web cache deception › Using normalization discrepancies › Detecting normalization by the cache server
- [0] ~~…**Proxy > HTTP history**, look for requests with common static directory prefixes and cached responses. Focus on static resources by setting the HTTP history filter to only show messages with 2xx responses and script, images, and CSS MIME types.~~ → …MitMagick's Proxy **History**, search for requests with common static directory prefixes (such as `/static` or `/assets`) and cached responses. Focus on static resources by setting the filter row's **Status** to `200` and its **URL ~** regex to script, image and CSS files, for example `\.(js|css|png|jpg|svg|ico)$`.

### Authentication vulnerabilities › Vulnerabilities in password-based login › Account locking - Continued
- [3] ~~…a tool such as the Fuzzer,…~~ → …MitMagick's Fuzzer in **Cluster bomb** mode,…

### Authentication vulnerabilities › Vulnerabilities in multi-factor authentication › Brute-forcing 2FA verification codes
- [1] ~~…by creating macros for the Fuzzer. The a scriptable request engine extension can also be used for this purpose.~~ → …with a short script that logs in again before each guess. MitMagick's Fuzzer sends one request per payload and has no macros, so use a scriptable request engine for this flow, and send its traffic through MitMagick's Proxy if you want to review it in **History**.

### Server-side request forgery (SSRF) attacks › Blind SSRF vulnerabilities › How to find and exploit blind SSRF vulnerabilities
- [1] ~~…using Collaborator. You can use Collaborator to generate unique domain names, send these in payloads to the application, and monitor for any interaction with those domains.…~~ → …MitMagick's **Collaborator** (bottom toolbar). Click **New payload** to mint a unique host name, send it in payloads to the application, and watch the interactions list for any DNS, HTTP or HTTPS interaction with it.…
- [3] ~~…domain,…~~ → …host,…

### Prototype pollution › Client-side prototype pollution › Finding client-side prototype pollution gadgets manually
- [2] ~~…your intercepting proxy, enable response interception (**Proxy > Options > Intercept server responses**) and intercept the response containing the JavaScript that you want to test.~~ → …MitMagick's Proxy, turn **Intercept: ON**. When you forward a request with **▶**, its response is trapped too, so you can intercept the response containing the JavaScript that you want to test and edit it in the Response Body box.

### Prototype pollution › Server-side prototype pollution › JSON spaces override - Continued
- [3] ~~…your intercepting proxy, remember to switch to the message editor's **Raw** tab. Otherwise, you won't be able to see the indentation change as the default prettified view normalizes this.~~ → …MitMagick, remember to turn off **Pretty-print bodies** under **Options ▾** ▸ View. It is on by default, and you won't be able to see the indentation change while it re-indents the JSON body.

### Prototype pollution › Server-side prototype pollution › Scanning for server-side prototype pollution sources
- [0] ~~…use server-side prototype pollution scanners, which enable you to automate this process.…~~ → …automate the probing with MitMagick's Fuzzer.…
- [1] ~~Install a server-side prototype pollution scanner and make sure that it is enabled.~~ → Prepare a payload list of non-destructive probes, one per line, such as `"__proto__":{"json spaces":10}`, `"__proto__":{"status":555}` and `"__proto__":{"content-type":"application/json; charset=utf-7"}`.
- [2] ~~Explore the target website using the browser to map as much of the content as possible and accumulate traffic in the proxy history.~~ → Open a browser with Proxy **Options ▾** ▸ **Open Browser** and explore the target website to map as much of the content as possible and accumulate traffic in the Proxy **History**.
- [3] ~~In your intercepting proxy, go to the **Proxy > HTTP history** tab.~~ → Open the Proxy **History** (Proxy **Options ▾** ▸ **History**).
- [4] ~~Filter the list to show only in-scope items.~~ → Set the main window's **Scope** so the list shows only in-scope items, and search for requests with JSON bodies.
- [5] ~~…all items in the list.~~ → …a request and choose **Send to Fuzzer** from the History **Options ▾** menu (or right-click it).
- [6] ~~Run the scanner against your selection, choosing one of its scanning techniques.~~ → In the Fuzzer, put a `§FUZZ1§` marker in the Body input where a new top-level JSON property can go, and load your probe list for that position.
- [7] ~~When prompted, modify the attack configuration if required, then click **OK** to launch the scan.~~ → Adjust **Match/Filter** if required, then click **Start** to launch the run.

### Prototype pollution › Server-side prototype pollution › Scanning for server-side prototype pollution sources - Continued
- [0] ~~The scanner reports any prototype pollution sources it finds in its issue list or output.~~ → Compare each result with the baseline response: a change in indentation, status code or charset shows that the probe polluted the prototype.
- [2] ~~…scanning technique to use, you can also select **Full scan** to run a scan using all of the available techniques. However, this will involve sending significantly more requests.~~ → …probe to use, you can load all of them in a single run. However, every successful probe pollutes the prototype for the whole server process until it restarts, so keep the list short and prefer probes with a visible but harmless effect.

### Prototype pollution › Server-side prototype pollution › Identifying a vulnerable request
- [0] ~~…Collaborator…~~ → …MitMagick's Collaborator…

### Prototype pollution › Server-side prototype pollution › Identifying a vulnerable request - Continued
- [1] ~~…"NODE_OPTIONS":"--inspect=YOUR-COLLABORATOR-ID.oast-server.net\"\".oast-server\"\".com" }~~ → …"NODE_OPTIONS":"--inspect=YOUR-COLLABORATOR-TOKEN.your-collab-domain\"\".your-collab-domain\"\".com" }

### GraphQL API vulnerabilities › Finding GraphQL endpoints › Finding GraphQL endpoints
- [2] ~~…However, an automated scanner can automatically test for GraphQL endpoints as part of its scans. It raises a "GraphQL endpoint found" issue if any such endpoints are discovered.~~ → …MitMagick's scans list the endpoints they find in the Site Structure as `api` nodes, but they don't test whether an endpoint is GraphQL, so confirm candidates with the probes below in the Repeater.

### GraphQL API vulnerabilities › Finding GraphQL endpoints › Initial testing
- [0] ~~…HTTP history…~~ → …Proxy **History**…

### GraphQL API vulnerabilities › Discovering schema information › Using introspection
- [3] ~~Your tool can generate introspection queries for you. For more information, see Accessing GraphQL API schemas using introspection.~~ → MitMagick doesn't generate introspection queries. Paste the full introspection query shown below into the Repeater's Body box and send it to the endpoint.

### GraphQL API vulnerabilities › Discovering schema information › Probing for introspection
- [4] ~~an automated scanner can automatically test for introspection during its scans. If it finds that introspection is enabled, it reports a "GraphQL introspection enabled" issue.~~ → MitMagick doesn't test for introspection automatically. Send the probe above from the Repeater, and if it returns schema data, introspection is enabled.

### GraphQL API vulnerabilities › Discovering schema information › Suggestions - Continued
- [3] ~~an automated scanner can automatically test for suggestions as part of its scans. If active suggestions are found, a scanner reports a "GraphQL suggestions enabled" issue.~~ → MitMagick doesn't test for suggestions automatically. Send a query with a misspelled field from the Repeater, and if the error message proposes a valid field name, suggestions are enabled.

### GraphQL API vulnerabilities › Bypassing GraphQL introspection defenses › Bypassing GraphQL introspection defenses - Continued
- [3] ~~You can save GraphQL queries to the site map. For more information, see Working with GraphQL.~~ → In MitMagick's Repeater, you can use **Save as New Node** to keep a working GraphQL query in the Site Structure.

### Path traversal › Common obstacles to exploiting path traversal vulnerabilities › Common obstacles to exploiting path traversal vulnerabilities - Continued
- [1] ~~For a commercial testing suite users, the Fuzzer provides the predefined payload list **Fuzzing - path traversal**. This contains some…~~ → MitMagick's Fuzzer has no built-in path traversal list, so load one with **Load Wordlist**, for example SecLists' `Fuzzing/LFI/LFI-Jhaddix.txt`. It contains…

### Race conditions › Detecting and exploiting limit overrun race conditions with Repeater › Detecting and exploiting limit overrun race conditions with Repeater - Continued
- [0] ~~Modern testing tools add capabilities to Repeater that enable you to easily send a group of parallel requests in a way that greatly reduces the impact of one of these factors, namely network jitter. The tool automatically adjusts the technique it uses to suit…~~ → Specialized request engines can send a group of parallel requests in a way that greatly reduces the impact of one of these factors, namely network jitter. MitMagick's Repeater and Fuzzer send one request at a time, so use a scriptable request engine for this step. The technique depends on…

### Race conditions › Methodology for identifying and exploiting race conditions › 2 - Probe for clues
- [0] ~~…Repeater by grouping all of your requests and using the **Send group in sequence (separate connections)** option. For more information, see Sending requests in sequence.~~ → …MitMagick's Fuzzer: put a `§FUZZ1§` marker in a harmless spot, such as an unused query parameter, and load a short list of numbers. The Fuzzer sends the requests one after another and shows each response with its **Time (ms)**.
- [1] ~~…You can do this in Repeater by selecting the **Send group in parallel** option. For more information, see Sending requests in parallel. Alternatively, you can use a scriptable request engine.~~ → …MitMagick can't send requests in parallel, so use a scriptable request engine for this step.
- [4] ~~…you can use the Trigger race conditions custom action. This sends parallel requests with a single click, removing the need to manually create and group tabs in Repeater.~~ → …keep a reusable single-packet script for your request engine that sends N copies of a request. This removes the need to rebuild the attack for every endpoint.
- [5] ~~…more information about how to use custom actions, see Custom actions.~~ → …a starting point, see the single-packet attack example in the scriptable request engine section.

### Race conditions › Multi-endpoint race conditions › Connection warming
- [1] ~~…Repeater, you can try adding a `GET` request for the homepage to the start of your tab group, then using the **Send group in sequence (single connection)** option.~~ → …your request engine, you can try adding a `GET` request for the homepage before your attack requests, sent over the same connection.

### File upload vulnerabilities › How do file upload vulnerabilities arise? › How do file upload vulnerabilities arise?
- [2] ~~…an intercepting proxy…~~ → …MitMagick's Proxy…

### File upload vulnerabilities › Exploiting flawed validation of file uploads › Flawed file type validation - Continued
- [0] ~~…Repeater.~~ → …MitMagick's Repeater.

### Server-side vulnerabilities › File upload vulnerabilities › How do file upload vulnerabilities arise?
- [2] ~~…an intercepting proxy…~~ → …MitMagick's Proxy…

### Server-side vulnerabilities › File upload vulnerabilities › Flawed file type validation - Continued
- [0] ~~…Repeater.~~ → …MitMagick's Repeater.

### API testing › API documentation › Discovering API documentation
- [1] ~~…use an automated scanner to crawl the API. You can also browse applications manually using the browser.…~~ → …run a MitMagick **Browser** scan to crawl the API; at **Normal** or **Aggressive** intensity it also probes common documentation paths such as `swagger`, `openapi` and `/.well-known`. You can also browse applications manually with Proxy **Options ▾** ▸ **Open Browser**.…
- [9] ~~…use a list of common paths to find documentation using the Fuzzer.~~ → …run a **Fuzzing** scan (**Scan Settings ▾**) with a directory wordlist of common documentation paths.

### API testing › API documentation › Using machine-readable documentation
- [1] ~~You can use an automated scanner to crawl and audit OpenAPI documentation, or any other documentation in JSON or YAML format.…~~ → MitMagick parses any OpenAPI or Swagger documentation that a scan finds, and uses it to build fuzzable request bodies for the documented endpoints.…

### API testing › Identifying and interacting with API endpoints › Identifying API endpoints
- [1] ~~…use an automated scanner to crawl the application, then manually investigate interesting attack surface using the browser.~~ → …run a MitMagick **Browser** scan to crawl the application, then manually investigate interesting attack surface with Proxy **Options ▾** ▸ **Open Browser**.
- [2] ~~…An automated scanner automatically extracts some endpoints during crawls, but for a more heavyweight extraction, use a JavaScript link extractor such as LinkFinder. You can also manually review JavaScript files in your intercepting proxy.~~ → …MitMagick's crawl mines JavaScript files for endpoints and adds them to the Site Structure as `api` nodes, but for a more heavyweight extraction, use a JavaScript link extractor such as LinkFinder. You can also manually review JavaScript files in the Node Inspector or the Proxy **History**, and use **Send to Deobfuscator** on minified or obfuscated code.

### API testing › Identifying and interacting with API endpoints › Identifying supported HTTP methods
- [9] ~~…use the built-in **HTTP verbs** list in the Fuzzer…~~ → …put a `§FUZZ1§` marker on the method in the Fuzzer's Headers input and load a list of HTTP verbs (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, …)…

### API testing › Identifying and interacting with API endpoints › Using the Fuzzer to find hidden endpoints
- [2] ~~…add a payload to the `/update` position of the path…~~ → …put a `§FUZZ1§` marker in place of `update` in the path, then load a payload list…

### API testing › Finding hidden parameters › Finding hidden parameters
- [0] ~~…Your tooling includes numerous tools that…~~ → …Several tools…
- [1] ~~the…~~ → MitMagick's…
- [3] ~~The Content discovery tool enables you to discover content that isn't linked from visible content that you can browse to, including parameters.~~ → MitMagick's **Fuzzing** scan type enables you to discover content that isn't linked from visible content that you can browse to, by brute-forcing paths from a wordlist.

### API testing › Testing for server-side parameter pollution with automated tools › Testing with automated tools
- [0] ~~Your tooling includes automated tools that…~~ → Automated tools…
- [1] ~~an automated scanner automatically detects suspicious input transformations when performing an audit. These occur when an application receives user input, transforms it in some way, then performs further processing on the result. This behavior doesn't necessarily constitute a vulnerability, so you'll need to do further testing using the manual techniques outlined above. For more information, see …~~ → MitMagick doesn't flag suspicious input transformations automatically, but you can look for them with the Fuzzer: send characters such as `#`, `&`, `%23` and `%26` in a parameter and compare the responses' **Length** and status. Input transformations occur when an application receives user input, transforms it in some way, then performs further processing on the result. This behavior doesn't necessarily constitute a vulnerability, so you'll need to do further testing using the manual techniques outlined above.

### Server-side vulnerabilities › SQL injection › How to detect SQL injection vulnerabilities
- [6] ~~Alternatively, you can find the majority of SQL injection vulnerabilities quickly and reliably using an automated scanner.~~ → MitMagick doesn't scan for SQL injection itself, but you can speed this up: the Wizard's **Analyze Node** suggests which parameters and payloads to try, and the Fuzzer can run a list of SQL injection probes against each parameter.

### SQL injection › How to detect SQL injection vulnerabilities › How to detect SQL injection vulnerabilities
- [6] ~~Alternatively, you can find the majority of SQL injection vulnerabilities quickly and reliably using an automated scanner.~~ → MitMagick doesn't scan for SQL injection itself, but you can speed this up: the Wizard's **Analyze Node** suggests which parameters and payloads to try, and the Fuzzer can run a list of SQL injection probes against each parameter.

### SQL injection › Exploiting blind SQL injection using out-of-band (OAST) techniques › Exploiting blind SQL injection using out-of-band (OAST) techniques - Continued
- [0] ~~…Collaborator.…~~ → …MitMagick's **Collaborator** (bottom toolbar).…
- [0] ~~…Collaborator works with MitMagick's Repeater and Fuzzer right out of the box. For more information, see the documentation for your OAST server.~~ → …Paste a minted host into any request in the Repeater, or use the Fuzzer's `§COLLAB§` marker to mint a fresh host for every request it sends.
- [5] ~~You can use Collaborator to generate a unique subdomain and poll the Collaborator server…~~ → In the Collaborator popup, click **New payload** to generate a unique host, then watch the interactions list…
- [2] ~~…subdomain,…~~ → …host,…

### Cross-site request forgery (CSRF) › How to construct a CSRF attack › How to construct a CSRF attack
- [0] ~~…The easiest way to construct a CSRF exploit is using a CSRF proof-of-concept generator:~~ → …MitMagick has no CSRF proof-of-concept generator, so build the exploit from the captured request:
- [1] ~~…a request anywhere in your testing tool that you want to test or exploit.~~ → …the request that you want to test or exploit in MitMagick's Proxy **History** or Repeater.
- [2] ~~From the right-click context menu, select Engagement tools / Generate CSRF PoC.~~ → Write an HTML page with a `<form>` that uses the request's method and URL as its `method` and `action`, add one hidden `<input>` for each parameter, and submit the form automatically with `document.forms[0].submit()`.
- [3] ~~The generator will produce some HTML that…~~ → This HTML…
- [4] ~~…can tweak various options in the CSRF PoC generator to fine-tune aspects of the attack. You might need to do this in some unusual situations to deal with quirky features of requests.~~ → …might need to adjust the HTML in some unusual situations to deal with quirky features of requests, for example by using `enctype="text/plain"` for a JSON-like body, or a plain link or `<img>` tag for a `GET` request.
- [5] ~~Copy the generated HTML into…~~ → Save the HTML as…

### Cross-site request forgery (CSRF) › Validation of Referer can be circumvented › Validation of Referer can be circumvented
- [5] ~~…your intercepting proxy,…~~ → …MitMagick's Repeater,…

### WebSockets vulnerabilities › Manipulating WebSocket traffic › Manipulating WebSocket traffic
- [0] ~~…your testing tool.~~ → …MitMagick.
- [1] ~~…your testing tool…~~ → …MitMagick…
- [2] ~~Intercept and modify WebSocket messages.~~ → Watch WebSocket messages and the handshake that opens them.

### WebSockets vulnerabilities › Manipulating WebSocket traffic › Intercepting and modifying WebSocket messages
- [0] ~~You can use an intercepting proxy to intercept and modify WebSocket messages,…~~ → MitMagick's Proxy logs every WebSocket message, but it doesn't pause individual messages for editing. To watch messages and change what is sent, proceed…
- [1] ~~…the browser.~~ → …a browser with Proxy **Options ▾** ▸ **Open Browser**.
- [2] ~~…entries appearing in the WebSockets history of your intercepting proxy.~~ → …`WS→` (client to server) and `WS←` (server to client) rows appearing in the Proxy **History**.
- [3] ~~In the Intercept view of your intercepting proxy, ensure that interception is turned on.~~ → Select a `WS→` or `WS←` row to read the message: the frame text is shown as the body, and the opcode in the status.
- [4] ~~When a WebSocket message is sent from the browser or server, it will be displayed in the Intercept tab for you to view or modify. Press the Forward button to forward the message.~~ → To send a modified message, copy its text and send your own version from the **Console**, as described in the next section.
- [6] ~~You can configure whether client-to-server or server-to-client messages are intercepted in your intercepting proxy. Do this in the Settings dialog, in the WebSocket interception rules settings.~~ → WebSocket messages pass through the Proxy even when **Intercept: ON** is set, so they are logged but never held. To see only WebSocket traffic, click-sort the History's **Method** column to group the `WS→` and `WS←` rows.

### WebSockets vulnerabilities › Manipulating WebSocket traffic › Replaying and generating new WebSocket messages
- [0] ~~…You can do this using Repeater:~~ → …MitMagick's Repeater only sends HTTP requests, so do this in the **Console** (Proxy **Options ▾** ▸ **Open Console**):
- [1] ~~…your intercepting proxy, select a message in the WebSockets history, or in the Intercept tab, and choose "Send to Repeater" from the context menu.~~ → …the Proxy **History**, select a `WS→` row, copy the message text from its body, and note the WebSocket URL.
- [2] ~~…Repeater, you can now edit the message that was selected, and send it over and over.~~ → …the Console, set the URL box to the application's page, then open a connection that logs every reply: `ws = new WebSocket('wss://normal-website.com/chat'); ws.onmessage = e => console.log(e.data)`. You can now edit the message and send it over and over with `ws.send(...)`.
- [3] ~~…in either direction, to the client or server.~~ → …to the server. The Console acts as the client, so it can only send in the client-to-server direction.
- [4] ~~In the "History" panel within Repeater, you can view the history of messages that have been transmitted over the WebSocket connection. This includes messages that you have generated in Repeater, and also any that were generated by the browser or server via the same connection.~~ → The server's replies stream into the Console output above the prompt. The Console connects to the server directly, not through the Proxy, so these messages don't appear in the Proxy **History**, which shows only the browser's own connections.
- [5] ~~…message in the history panel, you can do this by selecting the message and choosing "Edit and resend" from the context menu.~~ → …message, change the text in your `ws.send(...)` command and run it again.

### WebSockets vulnerabilities › Manipulating WebSocket traffic › Manipulating WebSocket connections - Continued
- [0] ~~You can manipulate the WebSocket handshake using Repeater:~~ → MitMagick has no handshake editor, and the Proxy relays WebSocket handshakes without trapping them, but you can still manipulate the handshake:
- [1] ~~Send a WebSocket message to Repeater as already described.~~ → Find the WebSocket URL from its `WS→` and `WS←` rows in the Proxy **History**.
- [2] ~~In Repeater, click on the pencil icon next to the WebSocket URL. This opens a wizard that lets you attach to an existing connected WebSocket, clone a connected WebSocket, or reconnect to a disconnected WebSocket.~~ → To open a new connection, or to reconnect after a connection drops, run `new WebSocket(...)` in the **Console** with the original or a modified URL. You can change the path and the query string, but the browser sets headers such as `Origin` and `Cookie` itself.
- [3] ~~If you choose to clone a connected WebSocket or reconnect to a disconnected WebSocket, then the wizard will show full details of the WebSocket handshake request, which you can edit as required before the handshake is performed.~~ → To edit any header of the handshake request, such as `Origin`, `Cookie` or `X-Forwarded-For`, use a command-line WebSocket client that accepts custom headers, such as `websocat` with `-H`, and copy the original headers from the handshake request.
- [4] ~~When you click "Connect", the tool will attempt to carry out the configured handshake and display the result. If a new WebSocket connection was successfully established, you can then use this to send new messages in Repeater.~~ → The client then attempts the handshake and shows the result. If a new WebSocket connection was successfully established, you can then use it to send new messages.

### Clickjacking (UI redressing) › Clickjacking PoC tools › Clickjacking PoC tools
- [0] ~~…When you're testing for clickjacking in the wild, we recommend using a clickjacking proof-of-concept tool instead. This lets you use your browser to perform the desired actions on the frameable page, then creates an HTML file containing a suitable clickjacking overlay. You can use this to generate an interactive proof of concept in a matter of seconds, without having to write a single line of HTM…~~ → …MitMagick has no clickjacking proof-of-concept generator, so when you're testing for clickjacking in the wild, keep a reusable overlay template based on the examples above. For each target, you only need to change the iframe URL, its size and the decoy's position, then open the file in a browser and adjust the `opacity` until the decoy lines up with the target action.

## Left as is (tool-neutral; MitMagick has no equivalent)

- **Prototype pollution: "DOM-testing browser extension"** (4 pages: *Finding client-side prototype pollution sources using…*, *…gadgets manually* [0], *…gadgets using…*, *Prototype pollution in external libraries*). This was DOM Invader. The text was already tool-neutral, and MitMagick has no extension system.
- **Race conditions: "scriptable request engine"** (2 pages, plus mentions in *Connection warming* [3] and *Abusing rate or resource limits* [1]). **Unsure:** the code sample is Turbo Intruder's Python API (`RequestEngine`, `engine.queue(..., gate=...)`, `engine.openGate`). The naming is neutral, but the API belongs to a Burp extension. Rewriting the code for another engine would mean picking a third-party library, so that is the owner's call.
- **Web LLM attacks › AI-powered scanners** (9 pages). "Scanner" is the subject of these pages.
- **"Academy topic" cross-references** (for example *see our Path traversal Academy topic*). They point to other learning paths, not to Burp.
- **Third-party tools** (Arjun, x8, LinkFinder, Clairvoyance, ExifTool, Postman, SoapUI). They are not Burp, so they were kept.

## Unsure / for review

- **WebSockets** (4 pages). From the GUI, MitMagick cannot hold or edit WebSocket frames (BreakpointRule has no editor). Its Repeater cannot send WebSocket messages, and the Proxy relays handshakes without trapping them (`_is_ws_upgrade` runs before the intercept gate in `proxy.py`). The pages now use History `WS→` / `WS←` rows to watch messages. They use the **Console** (`new WebSocket(...)`, `ws.send(...)`) to replay and generate messages and to reconnect, and `websocat -H` to edit handshake headers. Note: the feature map says the Console is "routed through the proxy", but the `ConsoleDialog` docstring says it connects directly. The Tips text follows the docstring.
- **Race conditions** (*2 - Probe for clues*, *Connection warming*). Benchmarking now uses the Fuzzer, which sends one request at a time and shows Time (ms). The parallel step uses a scriptable request engine.
- **SQL injection** *How to detect SQL injection vulnerabilities* [6] (2 copies). It now names the Wizard's **Analyze Node** for parameter and payload suggestions. That is AI guidance, not a scanner.
- **Prototype pollution** *Identifying a vulnerable request - Continued* code. The host placeholder became `YOUR-COLLABORATOR-TOKEN.your-collab-domain…`, which matches how MitMagick builds a domain-based payload host (`token.your-domain`).

## QA review fixes

Backup of the file from before these fixes: `/tmp/claude-1000/-home-augusto-sec-mitmagick-mitmagick/b0b7f315-da1c-43b0-a360-fc4e41920624/scratchpad/tips.pre-qa-fixes.json`. These were text-only changes plus the title rename above. The block structure is unchanged.

1. **Defect:** GraphQL › *Bypassing GraphQL introspection defenses - Continued* [3]. ~~**Save as New Node**~~ → **Save in Site Structure** (originally rewritten to **Send to Graph**, later renamed), the real Repeater button and Options row (`dialogs.py`, `_save_as_node`). Fixed the only occurrence in the file. A grep finds no other "Save as New Node".
2. WebSockets › *Observing WebSocket messages* [3]. ~~the opcode in the status~~ → the **Code** column stays empty for WS rows. The header boxes show a summary line with the direction, the opcode (e.g. `text`) and the URL. The frame text is in the Request Body box for `WS→` rows or the Response Body box for `WS←` rows. Checked against `app.py` `_proxy_ws`: `status` is None, `reason` is the opcode, and `req_head`/`resp_head` hold the summary line.
3. Page title renamed to *Observing WebSocket messages* (see Title changes).
4. WebSockets › *Replaying and generating new WebSocket messages* [4]. Added: the Console runs its own browser without the **Open Browser** session cookies. For an authenticated socket, copy the session cookie from the Proxy **History** and set it with `document.cookie = 'session=...'`, with the URL box on the application's page, before creating the WebSocket. Caveat: JavaScript can't set `HttpOnly` or cross-domain cookies. Checked against `ConsoleDialog`: it loads the URL-box page in its own headless browser and runs the JS there. It has no cookie import feature.
5. Generic scanner mentions turned into MitMagick workflows:
   - Web cache deception › *Exploiting path mapping discrepancies* [7]. ~~You can also use a web cache deception scanner…~~ → put a `§FUZZ1§` on the extension in the Fuzzer, load static extensions, and check each result's cache headers.
   - API testing › *Testing with automated tools* [2]. ~~input-transformation scanner that classifies inputs as boring/interesting/vulnerable~~ → send payload pairs that should behave the same as plain data (e.g. `a` / `a'+'`) from the Fuzzer and compare them with **Compare Responses**. Inputs whose responses differ are interesting.

## QA review fixes (round 2)

Backup of the file from before this fix: `/tmp/claude-1000/-home-augusto-sec-mitmagick-mitmagick/b0b7f315-da1c-43b0-a360-fc4e41920624/scratchpad/tips.pre-qa2.json`. Text only.

- WebSockets › *Replaying and generating new WebSocket messages* [0]: ~~As well as intercepting and modifying WebSocket messages on the fly, you can replay…~~ → As well as observing WebSocket messages in the Proxy **History**, you can replay…
- I grepped the whole file for other intercept/modify/edit/tamper/manipulate + WebSocket phrasing. No other block says MitMagick edits frames. The remaining matches are security theory: tampering with message contents to exploit vulnerabilities, manipulating the handshake, and the CSWSH impact. They also include the section/page titles *Manipulating WebSocket traffic/connections*, which are technique names. *Manipulating WebSocket connections - Continued* already states that MitMagick has no handshake editor, and *Observing WebSocket messages* [0]/[6] already state that frames are logged but never held.

## Race-condition tips → Fuzzer Parallel mode

Owner closed the earlier open question: the race-condition pages now use MitMagick's new **Fuzzer ▸ Modes ▾ ▸ Parallel** modes (Thread pool / Last-byte sync / Single-packet, backed by `mitmagick/raceengine.send_parallel`) instead of the Turbo Intruder Python sample. Verified against `dialogs.py` (the Modes ▾ Parallel section, the Copies spinbox, the Delay-ignored behaviour) and `raceengine.py` (single-packet → last-byte fallback).

Backup before this pass: `/tmp/claude-1000/-home-augusto-sec-mitmagick-mitmagick/b0b7f315-da1c-43b0-a360-fc4e41920624/scratchpad/tips.pre-parallel.json`.

**All Turbo Intruder references removed** (`RequestEngine` / `engine.queue` / `openGate` / `race-single-packet-attack.py`: 0 occurrences left).

### Structure change for QA (one block changes kind)

On *Detecting and exploiting limit overrun race conditions with single-packet mode - Continued*, block **[5]** changes kind **`code` → `p`**: it held the Turbo Intruder script, which has no MitMagick equivalent (the Parallel workflow is UI, not code), so it became a prose sentence about reading the results table. That page's block-kind fingerprint changes `pllllcp` → `pllllpp`. Every other page keeps its block count and kind sequence; section and page counts are unchanged. The new block uses only `k`/`s`/`box`. **QA: please update the expected hash for that one page.**

### Title rename

Section and its two pages *Detecting and exploiting limit overrun race conditions with a scriptable request engine* → *… with single-packet mode* (it now documents MitMagick's Single-packet mode rather than an external engine).

### Text changes (page › [block])

- *Detecting and exploiting limit overrun race conditions with parallel requests - Continued* [0]: ~~Specialized request engines can send a group of parallel requests in a way that greatly reduces the impact of one of these factors, namely network jitter. MitMagick's Repeater and Fuzzer send one req…~~ → MitMagick's Fuzzer can send a group of parallel requests in a way that greatly reduces the impact of one of these factors, namely network jitter. Send the request to the Fuzzer, open **Modes ▾** and …
- *Detecting and exploiting limit overrun race conditions with parallel requests - Continued* [1]: ~~For HTTP/1, it uses the classic last-byte synchronization technique.~~ → **Last-byte sync** uses the classic HTTP/1.1 last-byte synchronization technique.
- *Detecting and exploiting limit overrun race conditions with parallel requests - Continued* [2]: ~~For HTTP/2, it uses the single-packet attack technique, first demonstrated by PortSwigger Research at Black Hat USA 2023.~~ → **Single-packet** uses the HTTP/2 single-packet attack technique, first demonstrated by PortSwigger Research at Black Hat USA 2023. If the target isn't HTTP/2, it falls back to last-byte sync.
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine* [0]: ~~Scriptable request engines also support this technique.~~ → MitMagick's **Single-packet** parallel mode implements this technique directly, with no scripting.
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine* [1]: ~~a scriptable request engine requires some proficiency in Python, but is suited to more complex attacks, such as ones that require multiple retries, staggered request timing, or an extremely large num…~~ → The Fuzzer's Parallel modes cover the common case with no code. For more complex attacks — ones that need multiple retries, staggered request timing, or an extremely large number of requests — an ext…
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [0]: ~~To use the single-packet attack in a scriptable request engine:~~ → To run the single-packet attack in MitMagick:
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [1]: ~~Ensure that the target supports HTTP/2. The single-packet attack is incompatible with HTTP/1.~~ → Make sure the target supports HTTP/2. On an HTTP/1-only target, Single-packet mode automatically falls back to Last-byte sync.
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [2]: ~~Set the `engine=Engine.HTTP2` and `concurrentConnections=1` configuration options for the request engine.~~ → Send the request to the Fuzzer, open **Modes ▾**, and pick **Single-packet** from the **Parallel** section.
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [3]: ~~When queueing your requests, group them by assigning them to a named gate using the `gate` argument for the `engine.queue()` method.~~ → With no `§FUZZ§` positions marked, set **Copies** to how many identical requests to fire together (default 20). To vary a value across the batch, mark a `§FUZZ1§` position and load one value per …
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [4]: ~~To send all of the requests in a given group, open the respective gate with the `engine.openGate()` method.~~ → Click **Start**. MitMagick sends every request's final bytes in a single TCP packet so the server receives them together; the **Delay** field is ignored for Parallel modes.
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [5] **(code→p)**: ~~[["\ndef queueRequests(target, wordlists):\n    engine = RequestEngine(endpoint=target.endpoint,\n                            concurrentConnections=1,\n                            engine=Engine.HTTP2…~~ → Each response appears in the results table with its status, length and **Time (ms)**, and every request is logged to the Proxy **History** tagged **F**, so you can compare the outcomes and spot a col…
- *Detecting and exploiting limit overrun race conditions with a scriptable request engine - Continued* [6]: ~~For more details, see the `race-single-packet-attack.py` template provided with your scriptable request engine.~~ → For the limit-overrun walkthrough, see Detecting and exploiting limit overrun race conditions with parallel requests.
- *2 - Probe for clues* [1]: ~~Next, send the same group of requests at once using the single-packet attack (or last-byte sync if HTTP/2 isn't supported) to minimize network jitter. MitMagick can't send requests in parallel, so us…~~ → Next, send the same requests at once to minimize network jitter: in the Fuzzer, open **Modes ▾** and pick **Single-packet** (or **Last-byte sync** if the target isn't HTTP/2) from the **Parallel** se…
- *2 - Probe for clues* [4]: ~~To test for race condition vulnerabilities quickly and easily, keep a reusable single-packet script for your request engine that sends N copies of a request. This removes the need to rebuild the atta…~~ → To test for race condition vulnerabilities quickly and easily, use a **Parallel** mode with **Copies** set: MitMagick fires that many identical copies of the base request together with one click, so …
- *2 - Probe for clues* [5]: ~~For a starting point, see the single-packet attack example in the scriptable request engine section.~~ → For the full steps, see Detecting and exploiting limit overrun race conditions with single-packet mode.
- *Connection warming* [1]: ~~It's essential to be able to distinguish these delays from those caused by endpoint-specific factors. One way to do this is by "warming" the connection with one or more inconsequential requests to se…~~ → It's essential to be able to distinguish these delays from those caused by endpoint-specific factors. MitMagick's Parallel modes fire copies of one request together and can't interleave a warming req…
- *Connection warming* [3]: ~~If you still see inconsistent response times on a single endpoint, even when using the single-packet technique, this is an indication that the back-end delay is interfering with your attack. You may …~~ → If you still see inconsistent response times on a single endpoint, even with the single-packet technique, this indicates that the back-end delay is interfering with your attack. You may be able to wo…
- *Abusing rate or resource limits* [1]: ~~Using a scriptable request engine, you can introduce a short client-side delay. However, as this involves splitting your actual attack requests across multiple TCP packets, you won't be able to use t…~~ → An external scriptable request engine can introduce a short client-side delay (MitMagick's Parallel modes fire together and ignore the Delay field, so they can't). However, as this splits your attack…
- *Abusing rate or resource limits* [3]: ~~Web servers often delay the processing of requests if too many are sent too quickly. By sending a large number of dummy requests to intentionally trigger the rate or resource limit, you may be able t…~~ → Web servers often delay the processing of requests if too many are sent too quickly. By sending a large number of dummy requests to intentionally trigger the rate or resource limit — in MitMagick, by…

### Still tool-neutral (MitMagick can't do these in Parallel mode)

Six mentions of an "external scriptable request engine" remain, each for a niche the Fuzzer's Parallel modes genuinely don't cover: connection warming (interleaving a warm-up request), a client-side delay between requests (Parallel fires together and ignores Delay), and multiple retries / staggered timing / extremely large volumes. These are described tool-neutrally, not as Burp/Turbo Intruder.

## Lab solutions re-added as "Example" sections (2026-11-23)

Owner asked for every lab's solution to be added to the Tips as worked **Examples** (not "Labs"), rewritten to MitMagick tools. Labs had previously been stripped out, so this is new content appended to the relevant theory page (owner's choice: append to the theory page, one or more `Example:` sections per page). Lab solutions are fetched from PortSwigger's public, server-rendered lab pages (enumerated from `https://portswigger.net/sitemap.xml` — 277 lab URLs; the Tips cover 17 of those topics, ~110 labs). The all-labs listing is JS-rendered and can't be scraped; individual lab pages can.

Scope: the 17 learning paths already in the file. Burp features with no MitMagick equivalent are handled per owner's call with a **one-line "external to MitMagick" note**, keeping the step (no Repeater rerouting): the exploit server stays the lab's own exploit server; the CSRF PoC generator becomes a hand-written `<form>` (worded so it doesn't name the Burp feature, which the `test_tips.py` DENY list bans).

### Example block shape

Each example is appended as: an `h` block `Example: <lab title>`, then per phase a bold `p` sub-heading, numbered `li` steps (restarting per phase), and `code` blocks for script/payload literals. No new block fields (stays within the `test_block_fields_intact` allow-set).

### test_tips.py guard changes (same commit)

The old `test_no_labs` forbade the word "lab(s)" and lab content outright, and `test_block_kinds_intact` pinned a SHA of every page's block-kind sequence — both encoded the earlier "labs removed" decision and conflicted with adding examples. Updated:

- `_tips_shape` now **excludes** blocks from the first `Example:` heading onward, so the fingerprint tracks only the original theory structure. The pinned `BLOCK_KINDS_SHA256` is **unchanged** (`fe4998…`) and stays stable as examples are added path by path — no re-pinning per batch.
- `test_no_labs` → `test_examples_wellformed`: still asserts no page is `type: lab` and no page title starts with `Lab:`, drops the bare-word ban, and asserts each `Example:` section has a heading followed by at least one step (`li`). Floor of ≥5 examples (the Web cache deception pilot).

### Batches done

- **Web cache deception (5 examples):** path mapping → *Exploiting path mapping discrepancies*; path delimiters → *Exploiting delimiter discrepancies - Continued*; origin-server normalization → *Exploiting normalization by the origin server*; cache-server normalization → *Exploiting normalization by the cache server - Continued*; exact-match cache rules → *Exploiting file name cache rules*. Pre-batch backup: `scratchpad/tips.pre-examples-wcd.json`. All 40 `test_tips.py` tests green.

### Remaining paths (not yet done)

WebSockets 2, Authentication 16, SSRF 7, Prototype pollution 10, Clickjacking 5, GraphQL 5, CORS 3, Path traversal 6, NoSQL 4, Race conditions 6, File upload 7, API testing 5, Server-side vulnerabilities (composite), SQL injection 18, Web LLM 8, CSRF 11.

### Full batch — all 17 learning paths (2026-11-23)

**130 Example sections** now in the file (5 hand-written WCD + 125 generated). Every lab that belongs to one of the file's 17 learning-path categories is covered, except:
- **4 Web LLM labs** with no written solution on PortSwigger (AI-exploration labs: `sensitive-information-exfiltration`, `indirect-prompt-injection-via-ai-powered-scan`, `bypassing-ai-scanner-defenses…`, `exploiting-target-website-vulnerabilities…`). No solution to rewrite — skipped.
- **De-duplication in C13 "Server-side vulnerabilities":** its sections re-use topics that have their own dedicated categories (Auth, SSRF, Path traversal, File upload, SQL injection). Those labs live in the dedicated category; C13 received only the topics with no dedicated home — **access control (13)** and **OS command injection (5)** = 18.

Per-category counts: C0 WCD 5, C1 WebSockets 2, C2 Auth 14, C3 SSRF 7, C4 Prototype pollution 10, C5 Clickjacking 5, C6 GraphQL 5, C7 CORS 3, C8 Path traversal 6, C9 NoSQL 4, C10 Race conditions 6, C11 File upload 7, C12 API testing 5, C13 Server-side (access-control + OS cmd) 18, C14 SQL injection 18, C15 Web LLM 4, C16 CSRF 11.

**Method.** Lab pages fetched with `curl` from PortSwigger (server-rendered; the "Solution" `<details>` — not the "Hint" or "Community solutions" ones, and preferring "Manual solution" / the Professional variant where that's the label). Rewritten by `scratchpad/rewrite.py`: a Burp→MitMagick phrase map whose completeness is enforced by `test_tips.py`'s DENY list (the file passes `test_no_burp_only_terms`), gap features get the one-line "external to MitMagick" note, and race-condition Turbo Intruder scripts are replaced with the Fuzzer Parallel-modes workflow. Each lab is placed on the most keyword-relevant page in its category.

**Known quality limits of the generated pass** (the 5 WCD examples are hand-written and not subject to these): placement is heuristic (a lab can land on a sibling page rather than the exact best one, e.g. CSRF "no defenses" sits on the Referer-defenses page); the SSRF/SQLi Collaborator examples don't add the README caveat that a self-hosted OAST can't reach Academy-firewalled labs; prose is faithful but mechanical. These are first-draft quality, suitable for hand-polishing path by path.

**Scope boundary.** 130 of PortSwigger's ~272 labs. The other ~140 belong to topics the Tips file does **not** carry as learning-path categories (XSS, request smuggling, web cache poisoning, logic flaws, deserialization, XXE, JWT, SSTI, host header, DOM-based, OAuth, information disclosure, essential skills). Covering those means adding new top-level categories — a structural change beyond this file's current 17-category scope (and its `test_categories_and_counts`/hierarchy tests), so not done here.

Base snapshot before this batch: `scratchpad/tips.base-with-wcd.json`. Rewriter: `scratchpad/rewrite.py` (re-runnable from the base).

### Expanded to all 30 learning paths + polish (2026-11-23)

Owner asked for **both**: (1) add the 13 missing topics as full learning paths, and (2) polish. The file now has **30 categories / 1027 pages / 266 Example sections**, covering ~266 of PortSwigger's 272 labs (6 have no written solution: 4 Web LLM AI-exploration labs, 1 request-smuggling 0CL, and 1 other).

**New categories (theory + examples, full parity):** Cross-site scripting (XSS), HTTP request smuggling, Web cache poisoning, Business logic vulnerabilities, Insecure deserialization, XXE injection, JWT attacks, Server-side template injection, HTTP Host header attacks, DOM-based vulnerabilities, OAuth authentication, Information disclosure, Essential skills. Theory scraped from each topic's PortSwigger article tree (`scratchpad/theory/`, 68 pages), split into pages by `<h2>` with "- Continued" pagination at 12 blocks, rewritten with the Burp→MitMagick map; lab Examples appended as before.

**Pipeline:** `scratchpad/rewrite.py` (17-cat labs) → snapshot `tips.base-17cats.json` → `scratchpad/assemble.py` (13 new cats + global banned-term scrub). Theory extractor: `scratchpad/theory.py`. Re-runnable from `tips.base-with-wcd.json`.

**Test updates:** `test_categories_and_counts` CATEGORIES/SECTIONS/PAGES extended to 30; `test_hierarchy` 17→30 cats, 458→1027 pages; `BLOCK_KINDS_SHA256` re-pinned to the new theory shape (still Example-excluding, so stable as examples grow); `test_examples_wellformed` accepts `li`/`p`/`code` step blocks (some solutions are prose-only); the `montoya` DENY rule now allows the victim name "Carlos Montoya" (space/`+`/`-`/`~`), not just the `carlos~montoya` token. All 40 `test_tips.py` green.

**Polish done (systematic, across all paths):** collapsed Burp-Pro/Community "CSRF PoC generator" flows into a hand-written-form instruction; Turbo Intruder scripts (examples *and* theory code) → Fuzzer Parallel-modes note; `**Raw**/**Hex** tab` → raw view; neutralized residual `burp`/`portswigger.net`/`burpcollaborator`/`oastify` everywhere; collapsed double spaces; added an OAST/Collaborator **Academy-firewall caveat** (18 places) since a self-hosted Collaborator can't reach Academy-firewalled labs.

**Honest limit:** the 261 generated examples (all but the 5 hand-written WCD) are faithful and now clean, but remain machine-rewritten — placement is heuristic and prose is mechanical. True per-example hand-rewriting of 261 examples is not feasible at this scale; the systematic fixes above are the scalable polish. Pre-polish backup: `scratchpad/tips.pre-polish.json`.
