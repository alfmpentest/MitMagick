# MitMagick attack wordlists

Curated collections of **real, upstream** wordlists, offered as **Places** sections in every file picker (left panel). The first section, **Recon & Enum.**, holds content-discovery lists (subdomains, directories, files, endpoints, parameters) for the main window's fuzzer-scan; the rest are per-vulnerability payload sections, one subsection (folder) per type, holding the actual SecLists / PayloadsAllTheThings / FuzzDB (and Assetnote, for recon) lists specific to that type — copied verbatim, every file prefixed with its source (`PATT-` / `SL-` / `FDB-` / `AN-` / `VZ-` / `PS-`) and normalised to `.txt` so the Fuzzer/Repeater/scan list and send them.

## Sources

- **PayloadsAllTheThings** (`PATT-`) — https://github.com/swisskyrepo/PayloadsAllTheThings
- **SecLists** (`SL-`) — https://github.com/danielmiessler/SecLists
- **FuzzDB** (`FDB-`) — https://github.com/fuzzdb-project/fuzzdb
- **Assetnote** (`AN-`) — https://wordlists.assetnote.io/ (API-route & parameter lists, in Recon & Enum.)
- **jailbreak_llms** (`VZ-`) — https://github.com/verazuo/jailbreak_llms (in-the-wild jailbreak prompts, in Web LLM)
- **PortSwigger cheat sheets** (`PS-`) — XSS, SQL injection and URL validation bypass (SSRF / CORS / open redirect) payloads, built by `build-portswigger-data.py` into `portswigger/cheat-sheets/` (content (c) PortSwigger Ltd, for local, personal use)

Rebuild with `build-attack-wordlists.py` (see its docstring). Every type maps to a real upstream list; types with no genuine payload wordlist are left out (covered in Tips), not fabricated. `wordlist_data.py` can gap-fill a curated `MM-<type>.txt`, but none is used at present.

## Contents (307 files, 58.0 MB)


### Recon & Enum.

- **Subdomains / DNS** — 9 file(s): `SL-bitquark-subdomains-top100000.txt`, `SL-deepmagic.com-prefixes-top50000.txt`, `SL-fierce-hostlist.txt`, `SL-namelist.txt`, `SL-shubs-stackoverflow.txt`, `SL-sortedcombined-knock-dnsrecon-fierce-reconng.txt`, `SL-subdomains-top1million-110000.txt`, `SL-subdomains-top1million-20000.txt`, `SL-subdomains-top1million-5000.txt`
- **Directories / paths** — 9 file(s): `SL-DirBuster-2007_directory-list-2.3-big.txt`, `SL-DirBuster-2007_directory-list-2.3-medium.txt`, `SL-DirBuster-2007_directory-list-2.3-small.txt`, `SL-big.txt`, `SL-common.txt`, `SL-quickhits.txt`, `SL-raft-large-directories.txt`, `SL-raft-medium-directories.txt`, `SL-raft-small-directories.txt`
- **Files** — 5 file(s): `SL-raft-large-extensions.txt`, `SL-raft-large-files.txt`, `SL-raft-medium-files.txt`, `SL-raft-small-files.txt`, `SL-web-extensions-big.txt`
- **Words** — 3 file(s): `SL-raft-large-words.txt`, `SL-raft-medium-words.txt`, `SL-raft-small-words.txt`
- **API endpoints** — 6 file(s): `AN-httparchive_apiroutes_2026_02_27.txt`, `SL-actions.txt`, `SL-api-endpoints-res.txt`, `SL-api-endpoints.txt`, `SL-api-seen-in-wild.txt`, `SL-objects.txt`
- **Parameters** — 2 file(s): `AN-httparchive_parameters_top_1m_2026_02_27.txt`, `SL-burp-parameter-names.txt`

### Injection

- **SQLi** — 57 file(s): `FDB-GenericBlind.txt`, `FDB-Generic_SQLI.txt`, `FDB-MSSQL.txt`, `FDB-MSSQL_blind.txt`, `FDB-MySQL.txt`, `FDB-MySQL_MSSQL.txt`, `FDB-db2-enumeration.txt`, `FDB-ms-sql-enumeration.txt`, `FDB-mysql-injection-login-bypass.txt`, `FDB-mysql-read-local-files.txt`, `FDB-oracle.txt`, `FDB-payloads-sql-blind-MSSQL-INSERT.txt`, `FDB-payloads-sql-blind-MSSQL-WHERE.txt`, `FDB-payloads-sql-blind-MySQL-INSERT.txt`, `FDB-payloads-sql-blind-MySQL-ORDER_BY.txt`, `FDB-payloads-sql-blind-MySQL-WHERE.txt`, `FDB-postgres-enumeration.txt`, `FDB-xplatform.txt`, `PATT-Auth_Bypass.txt`, `PATT-Auth_Bypass2.txt`, `PATT-FUZZDB_MSSQL-WHERE_Time.txt`, `PATT-FUZZDB_MSSQL.txt`, `PATT-FUZZDB_MSSQL_Enumeration.txt`, `PATT-FUZZDB_MYSQL.txt`, `PATT-FUZZDB_MySQL-WHERE_Time.txt`, `PATT-FUZZDB_MySQL_ReadLocalFiles.txt`, `PATT-FUZZDB_Oracle.txt`, `PATT-FUZZDB_Postgres_Enumeration.txt`, `PATT-Generic_ErrorBased.txt`, `PATT-Generic_Fuzz.txt`, `PATT-Generic_TimeBased.txt`, `PATT-Generic_UnionSelect.txt`, `PATT-SQLi_Polyglots.txt`, `PS-sqli-microsoft.txt`, `PS-sqli-mysql.txt`, `PS-sqli-oracle.txt`, `PS-sqli-postgresql.txt`, `SL-Generic-BlindSQLi.fuzzdb-2.txt`, `SL-Generic-BlindSQLi.fuzzdb.txt`, `SL-Generic-SQLi.txt`, `SL-MSSQL-Enumeration.fuzzdb.txt`, `SL-MSSQL.fuzzdb-2.txt`, `SL-MSSQL.fuzzdb.txt`, `SL-MySQL-Read-Local-Files.fuzzdb.txt`, `SL-MySQL-SQLi-Login-Bypass.fuzzdb-2.txt`, `SL-MySQL-SQLi-Login-Bypass.fuzzdb.txt`, `SL-MySQL.fuzzdb-2.txt`, `SL-MySQL.fuzzdb.txt`, `SL-NoSQL.txt`, `SL-Oracle.fuzzdb-2.txt`, `SL-Oracle.fuzzdb.txt`, `SL-OracleDB-SID.txt`, `SL-Postgres-Enumeration.fuzzdb.txt`, `SL-SQLi-Polyglots.txt`, `SL-db2enumeration.fuzzdb.txt`, `SL-quick-SQLi.txt`, `SL-sqli.auth.bypass.txt`
- **NoSQLi** — 3 file(s): `FDB-mongodb.txt`, `PATT-MongoDB.txt`, `PATT-NoSQL.txt`
- **CMDi** — 17 file(s): `FDB-Commands-Linux.txt`, `FDB-Commands-OSX.txt`, `FDB-Commands-Windows.txt`, `FDB-Commands-WindowsPowershell.txt`, `FDB-OSCommandInject.Windows.txt`, `FDB-command-execution-unix.txt`, `FDB-command-injection-template.txt`, `FDB-shell-delimiters.txt`, `FDB-shell-operators.txt`, `FDB-source-disc-cmd-exec-traversal.txt`, `FDB-useful-commands-unix.txt`, `FDB-useful-commands-windows.txt`, `PATT-command-execution-unix.txt`, `PATT-command_exec.txt`, `SL-UnixAttacks.fuzzdb.txt`, `SL-Windows-Attacks.fuzzdb.txt`, `SL-command-injection-commix.txt`
- **SSTi** — 4 file(s): `PATT-ssti.txt`, `SL-template-engines-expression.txt`, `SL-template-engines-identification.txt`, `SL-template-engines-special-vars.txt`
- **XXEi** — 5 file(s): `FDB-xml-attacks.txt`, `PATT-XXE_Fuzzing.txt`, `PATT-xml-attacks.txt`, `SL-XML-FUZZ.txt`, `SL-XXE-Fuzzing.txt`
- **LDAPi** — 9 file(s): `FDB-ldap-injection.txt`, `PATT-LDAP_FUZZ.txt`, `PATT-LDAP_FUZZ_SMALL.txt`, `PATT-LDAP_attributes.txt`, `SL-LDAP-active-directory-attributes.txt`, `SL-LDAP-active-directory-classes.txt`, `SL-LDAP-openldap-attributes.txt`, `SL-LDAP-openldap-classes.txt`, `SL-LDAP.Fuzzing.txt`
- **XPathi** — 1 file(s): `FDB-xpath-injection.txt`
- **CRLFi** — 2 file(s): `FDB-crlf-injection.txt`, `PATT-crlfinjection.txt`
- **SSIi / ESIi** — 3 file(s): `FDB-server-side-includes-generic.txt`, `PATT-ssi_esi.txt`, `SL-SSI-Injection-Jhaddix.txt`

### Client-Side

- **XSS** — 68 file(s): `FDB-HTML5sec_Injections.txt`, `FDB-JHADDIX_XSS_WITH_CONTEXT.doc.txt`, `FDB-XSSPolyglot.txt`, `FDB-all-encodings-of-lt.txt`, `FDB-default-javascript-event-attributes.txt`, `FDB-html-event-attributes.txt`, `FDB-html_attributes.txt`, `FDB-html_tags.txt`, `FDB-javascript_events.txt`, `FDB-js_inject.txt`, `FDB-quotationmarks.txt`, `FDB-xss-other.txt`, `FDB-xss-rsnake.txt`, `FDB-xss-uri.txt`, `PATT-0xcela_event_handlers.txt`, `PATT-BRUTELOGIC-XSS-JS.txt`, `PATT-BRUTELOGIC-XSS-STRINGS.txt`, `PATT-IntrudersXSS.txt`, `PATT-JHADDIX_XSS.txt`, `PATT-MarioXSSVectors.txt`, `PATT-RSNAKE_XSS.txt`, `PATT-XSSDetection.txt`, `PATT-XSS_Polyglots.txt`, `PATT-jsonp_endpoint.txt`, `PATT-port_swigger_xss_cheatsheet_event_handlers.txt`, `PATT-xss_alert.txt`, `PATT-xss_alert_identifiable.txt`, `PATT-xss_payloads_quick.txt`, `PATT-xss_swf_fuzz.txt`, `PS-xss-classic-vectors-xss-crypt.txt`, `PS-xss-client-side-template-injection.txt`, `PS-xss-consuming-tags.txt`, `PS-xss-encoding.txt`, `PS-xss-event-handlers.txt`, `PS-xss-file-upload-attacks.txt`, `PS-xss-frameworks.txt`, `PS-xss-js-hoisting.txt`, `PS-xss-math.txt`, `PS-xss-obfuscation.txt`, `PS-xss-other-useful-attributes.txt`, `PS-xss-polyglots.txt`, `PS-xss-protocols.txt`, `PS-xss-prototype-pollution.txt`, `PS-xss-restricted-characters.txt`, `PS-xss-scriptless-attacks.txt`, `PS-xss-special-tags.txt`, `PS-xss-waf-bypass-global-objects.txt`, `SL-HTML5sec-Injections-Jhaddix.txt`, `SL-URI-XSS.fuzzdb.txt`, `SL-XSS-BruteLogic.txt`, `SL-XSS-Bypass-Strings-BruteLogic.txt`, `SL-XSS-Cheat-Sheet-PortSwigger.txt`, `SL-XSS-EnDe-evation.txt`, `SL-XSS-EnDe-h4k.txt`, `SL-XSS-EnDe-mario.txt`, `SL-XSS-EnDe-xssAttacks.txt`, `SL-XSS-Fuzzing.txt`, `SL-XSS-Jhaddix.txt`, `SL-XSS-OFJAAAH.txt`, `SL-XSS-Polyglot-Ultimate-0xsobky.txt`, `SL-XSS-Polyglots-Dmiessler.txt`, `SL-XSS-Polyglots.txt`, `SL-XSS-RSNAKE.txt`, `SL-XSS-Somdev.txt`, `SL-XSS-Vectors-Mario.txt`, `SL-XSS-innerht-ml.txt`, `SL-XSS-payloadbox.txt`, `SL-xss-without-parentheses-semi-colons-portswigger.txt`
- **Open redirect** — 11 file(s): `FDB-redirect-injection-template.txt`, `FDB-redirect-urls-template.txt`, `PATT-Open-Redirect-payloads.txt`, `PATT-open_redirect_wordlist.txt`, `PATT-openredirects.txt`, `PS-url-validation-bypass-cloud-metadata-endpoints.txt`, `PS-url-validation-bypass-domain-allow-list-bypass.txt`, `PS-url-validation-bypass-fake-relative-urls.txt`, `PS-url-validation-bypass-ipv6.txt`, `PS-url-validation-bypass-loopback.txt`, `PS-url-validation-bypass-url-splitting-unicode-characters.txt`
- **DOM-based** — 6 file(s): `FDB-HTML5sec_Injections.txt`, `FDB-html_attributes.txt`, `FDB-html_tags.txt`, `FDB-javascript_events.txt`, `FDB-js_inject.txt`, `FDB-quotationmarks.txt`

### Server-Side

- **Path traversal / LFI** — 33 file(s): `FDB-JHADDIX_LFI.txt`, `FDB-common-ms-httpd-log-locations.txt`, `FDB-common-unix-httpd-log-locations.txt`, `FDB-path-traversal-windows.txt`, `FDB-rfi.txt`, `FDB-traversals-8-deep-exotic-encoding.txt`, `PATT-BSD-files.txt`, `PATT-JHADDIX_LFI.txt`, `PATT-LFI-FD-check.txt`, `PATT-LFI-WindowsFileCheck.txt`, `PATT-Linux-files.txt`, `PATT-List_Of_File_To_Include.txt`, `PATT-List_Of_File_To_Include_NullByteAdded.txt`, `PATT-Mac-files.txt`, `PATT-Traversal.txt`, `PATT-Web-files.txt`, `PATT-Windows-files.txt`, `PATT-deep_traversal.txt`, `PATT-directory_traversal.txt`, `PATT-dot-slash-PathTraversal_and_LFI_pairing.txt`, `PATT-dotdotpwn.txt`, `PATT-php-filter-iconv.txt`, `PATT-simple-check.txt`, `PATT-traversals-8-deep-exotic-encoding.txt`, `SL-LFI-Jhaddix.txt`, `SL-LFI-LFISuite-pathtotest-huge.txt`, `SL-LFI-LFISuite-pathtotest.txt`, `SL-LFI-etc-files-of-all-linux-packages.txt`, `SL-LFI-gracefulsecurity-linux.txt`, `SL-LFI-linux-and-windows_by-1N3@CrowdShield.txt`, `SL-OMI-Agent-Linux.txt`, `SL-Windows-LFI-Payloads_by-adeadfed.txt`, `SL-Windows-Paths.txt`
- **File upload** — 17 file(s): `FDB-alt-extensions-asp.txt`, `FDB-alt-extensions-coldfusion.txt`, `FDB-alt-extensions-jsp.txt`, `FDB-alt-extensions-perl.txt`, `FDB-alt-extensions-php.txt`, `FDB-file-ul-filter-bypass-commonly-writable-directories.txt`, `FDB-file-ul-filter-bypass-microsoft-asp-filetype-bf.txt`, `FDB-file-ul-filter-bypass-microsoft-asp.txt`, `FDB-file-ul-filter-bypass-ms-php.txt`, `FDB-file-ul-filter-bypass-x-platform-generic.txt`, `FDB-file-ul-filter-bypass-x-platform-php.txt`, `PATT-eicar.txt`, `PATT-extensions-2.txt`, `PATT-extensions.txt`, `SL-extensions-Bo0oM.txt`, `SL-extensions-most-common.fuzz.txt`, `SL-file-extensions-all-cases.txt`
- **Host header attacks** — 3 file(s): `PATT-param_miner_lowercase_headers.txt`, `SL-http-request-headers-common-non-standard-fields.txt`, `SL-http-request-headers-common-standard-fields.txt`
- **SSRF** — 6 file(s): `PS-url-validation-bypass-cloud-metadata-endpoints.txt`, `PS-url-validation-bypass-domain-allow-list-bypass.txt`, `PS-url-validation-bypass-fake-relative-urls.txt`, `PS-url-validation-bypass-ipv6.txt`, `PS-url-validation-bypass-loopback.txt`, `PS-url-validation-bypass-url-splitting-unicode-characters.txt`

### Caching

- **Web cache deception** — 1 file(s): `PATT-param_miner_lowercase_headers.txt`
- **Web cache poisoning** — 1 file(s): `PATT-param_miner_lowercase_headers.txt`

### Authentication & Session

- **Authentication** — 1 file(s): `SL-login_bypass.txt`
- **JWT** — 1 file(s): `SL-scraped-JWT-secrets.txt`
- **OAuth / OIDC** — 1 file(s): `SL-oauth-oidc-scopes.txt`

### Access Control & Logic

- **Information disclosure** — 3 file(s): `PATT-MachineKeys.txt`, `PATT-github-dorks.txt`, `PATT-springboot_actuator.txt`

### API

- **GraphQL** — 1 file(s): `SL-graphql.txt`
- **Server-side parameter pollution** — 1 file(s): `FDB-hpp.txt`

### Web LLM

- **Prompt injection** — 1 file(s): `VZ-jailbreak-prompts.txt`

### Evasion / WAF bypass

- **Encoding & filter bypass** — 17 file(s): `FDB-HexValsAllBytes.txt`, `FDB-NullByteRepresentations.txt`, `FDB-corrupted.txt`, `FDB-emoji.txt`, `FDB-imessage.txt`, `FDB-japanese-emoticon.txt`, `FDB-naughty-unicode.txt`, `FDB-regionalindicators.txt`, `FDB-right-to-left.txt`, `FDB-specialchars.txt`, `FDB-terminal-escape-codes.txt`, `FDB-true.txt`, `FDB-two-byte-chars.txt`, `FDB-upsidedown.txt`, `SL-Metacharacters.fuzzdb.txt`, `SL-Unicode.txt`, `SL-special-chars.txt`
