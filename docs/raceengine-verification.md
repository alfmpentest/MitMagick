# Race engine — verification approach (for QA)

Backend built `mitmagick/raceengine.py`. Public entry point:

```python
send_parallel(reqs, base_url, mode, timeout=15.0, csrf=None, auth=None,
              follow_redirects=False) -> list[(response_or_None, raw_text)]
```

`reqs` are fully-substituted raw HTTP request strings; results come back in the
same order; `mode` ∈ {'threadpool','lastbyte','singlepacket'}. The response is a
`requests.Response` (so `.status_code` / `.text` / `.content` / `.headers`,
`response_time_ms`, `record_history` and `media_record_fields` all work) carrying
`.mm_time_ms`.

## How to verify headless (no GUI, no internet)

A runnable harness lives beside this file: `docs/raceengine-verify-harness.py`.
Run it under the test interpreter:

```
cd <repo>
xvfb-run -a /usr/bin/python3 docs/raceengine-verify-harness.py
```

(`xvfb` only because `_display` keeps any stray Tk off-screen; importing the
package is side-effect-free. The harness needs `h2` and `openssl` on PATH.)

It stands up three local servers and asserts:

1. **threadpool** — N requests all reach a recording `http.server`; responses are
   all 200 and in input order.
2. **lastbyte** — a raw socket server reads one byte at a time and timestamps
   (a) the first byte of each connection and (b) completion (blank line). Asserts
   every one of N sockets is primed (head fully received) **before** the first
   final byte lands, and that the final bytes cluster within 50 ms.
3. **singlepacket** — a loopback **h2** server (ALPN `h2`) counts how many
   `StreamEnded` events land in a **single** `recv()`. Asserts all K END_STREAM
   frames arrive in one TCP segment — the single-packet proof.
4. **fallback** — against a TLS server that does **not** offer `h2` ALPN,
   `singlepacket` degrades to last-byte and every `raw_text` carries the note.
5. **parse error** — an unparseable request yields `(None, '[…]')` in its slot
   while neighbours still run; order preserved.

Last run: **13/13 passed** (`/usr/bin/python3` 3.12.3, h2 4.4.1). POST bodies were
separately confirmed byte-exact in threadpool and lastbyte (the last body byte is
held and released correctly).

## Proposed test file (QA owns tests/)

`tests/test_raceengine.py`. The harness code can be lifted almost verbatim into
pytest functions. Keep the single-packet case **skipped** when `h2` can't be
imported (`importorskip('h2')`), though it should now import under
`/usr/bin/python3`. The last-byte timing assertion has slack (50 ms) but is still
timing-based — if it ever flakes on a loaded CI box, widen the window rather than
dropping the prime-before-release check, which is the real invariant.
