# Manual checklist — Discovery seeds + anti-CSRF (features #12–13)

Parsers (robots/sitemap/VCS, anti-CSRF detection) are unit-tested once landed
(fixtures staged in `../fixtures/`). Here we verify the live scan behavior.

## robots.txt / sitemap.xml / VCS seeds (#12)
1. Scan a site with a robots.txt listing Disallow paths + a Sitemap: line →
   the Disallowed paths and the sitemap are picked up as crawl seeds (new nodes
   appear that weren't linked from pages).
2. Sitemap index → child sitemaps → their URLs are all seeded.
3. A gzipped sitemap (`sitemap.xml.gz`) is decompressed and parsed.
4. Exposed `.git/config` / `.git/HEAD` / `.svn/entries` → VCS metadata parsed
   and relevant paths surfaced as seeds/findings.
5. Off-scope URLs from robots/sitemap are NOT crawled (respect context scope).
6. Malformed robots/sitemap/VCS content → scan continues, no crash.

## anti-CSRF token auto-refresh (#13)
7. Replay a request to a CSRF-protected form without refresh → server rejects
   (baseline: stale token).
8. With anti-CSRF enabled, replay the same request → the token is re-fetched
   from a fresh page load and injected; request is accepted.
9. Fuzz a CSRF-protected endpoint → EACH fuzz request carries a freshly
   refreshed token (not the same stale one reused).
10. A request with no detectable CSRF token → passes through unchanged (no
    spurious injection).
11. Token field names match the context's configured csrf_fields list
    (case-insensitive); token submitted in the configured location (body/
    header/both).
