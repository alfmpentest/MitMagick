# WebSocket interception bug fixes (live-lab report)

Three bugs reported by the owner testing the PortSwigger "Manipulating WebSocket
messages" lab live on Kali. All fixed in `mitmagick/proxy.py`. Verified headless
with `docs/websocket-intercept-bugfix-harness.py` (18/18) and the existing
`docs/websocket-relay-verify-harness.py` (27/27, updated for the new gate).

## Bug 3 — WS interception must be gated by the master Intercept toggle

**Root cause.** The gate in `intercept_ws_frame` was
`want_hold = self.ws_intercept_enabled or (self.intercept and ws_should_break(...))`.
The `ws_intercept_enabled` branch held frames regardless of the master Intercept
state, so a ticked "WS Intercept" checkbox held frames even with Intercept OFF.

**Fix (proxy.py ~2758).** Master Intercept now gates WS too:
`want_hold = self.intercept and (self.ws_intercept_enabled or ws_should_break(...))`.
- Intercept OFF → never hold (even if WS Intercept is ticked).
- Intercept ON + WS Intercept ON → hold every text/binary frame, both directions.
- Intercept ON + a matching WS breakpoint rule → hold (unchanged).

## Bug 2 — frame body rendered as garbled mojibake

**Root cause.** Real browsers offer `Sec-WebSocket-Extensions: permessage-deflate`.
MitMagick forwarded that header to the server and relayed the server's `101`
verbatim, so compression got negotiated end-to-end. Every data frame then carried
RSV1 + a raw-DEFLATE payload (with per-direction context takeover). `ws_decode_frame`
returns those compressed bytes as `payload`, so the panel (and History) showed
compressed garbage — e.g. `*O␑I··MUHNL…` instead of the chat text. Confirmed with a
deflate-negotiating repro: the held payload only became readable after `inflate()`.

**Fix (proxy.py ~1324, in `_serve_websocket`).** Strip `Sec-WebSocket-Extensions`
from the handshake forwarded upstream, so permessage-deflate is never negotiated and
every frame is plaintext end-to-end — observable, editable, and re-maskable. This is
standard interception-proxy behaviour (you cannot edit + re-mask a single frame of a
context-takeover DEFLATE stream without recompressing against the shared window).

## Bug 1 — client→server frames "not intercepted"

**Investigation.** The relay already routes BOTH directions through
`_ws_handle_frame` → `intercept_ws_frame` (the `→` direction runs in a background
thread, `←` in the main thread). Reproductions — plain ws and wss, uncompressed and
permessage-deflate — all show the client→server frame IS held. So the relay was not
skipping the outbound direction.

**Root cause (shared with Bug 2).** With compression negotiated, the outbound chat
frame surfaced as unreadable compressed bytes, and a frame-by-frame interceptor can
neither display nor edit+re-mask a context-takeover DEFLATE frame — so from the lab's
point of view the outbound message could not be intercepted/edited to inject the XSS.
Disabling the extension (Bug 2 fix) makes the outbound frame held as readable text,
and an edit now round-trips: the harness intercepts `chat-secret`, edits it to
`<img src=x onerror=alert(1)>`, forwards it, and the server echoes the edited text.

## What still needs the owner's live re-test

We can't run the lab here (no internet). Headless proof covers: extension stripped
from the forwarded handshake; greeting + outbound frame held as readable UTF-8; edited
outbound round-trips; the full gating matrix; drop / forward_all (per-stream) intact.
The owner should re-run the live lab to confirm end-to-end that the outbound chat
frame is now held as readable text and the injected `<img …>` payload fires. If the
outbound frame is STILL not held with compression disabled, that points to a
breakpoint-rule / direction-filter config rather than the relay, which we'd chase
next.

## Not regressed

Forward / Forward-all (per-stream suppress) / Drop WS resolve flow — all re-verified.
Control frames (close/ping/pong) still pass through raw and are never broken.

---

# Follow-up: "Forwarding a held frame doesn't deliver it" (round 2)

Owner (same wss lab): edits the held client→server chat frame to the XSS, forwards
it — server stores it (client→server forward works). But forwarding the held
server→client echo (via ▶| Forward or ▶ Forward all) did NOT make the alert fire;
only turning Intercept OFF delivered it.

## Bug found + fixed — cross-direction socket teardown (relay cleanup)

**Root cause (proxy.py ~1424, the WS `relay` cleanup).** The two relay directions
share the same two sockets (client, up). On exit, each direction ran
`for s in (src, dst): s.shutdown(socket.SHUT_RDWR)` — a FULL shutdown of BOTH shared
sockets. So when the client→server (`→`) relay ended (its source, the client, closed
or errored), it tore down the **client** socket that the server→client (`←`) relay
still needed, and any held/pending `←` frame could no longer be written on forward.
Reproduced on plain ws (TCP half-close, well-defined): with the old code the forwarded
server→client frame was dropped; with the fix it is delivered.

**Fix (proxy.py:1434).** On exit, half-close only the DESTINATION's write side
(`dst.shutdown(socket.SHUT_WR)`) to signal EOF to that peer, never a full shutdown of
the shared sockets. The reverse direction ends on its own EOF; `_serve_websocket`'s
finally-block closes everything. Proven: broken before, fixed after; no regressions
(18/18 + 27/27 + the forward-delivery harness all green). The blind-tunnel `pipe()`
cleanup (no interception) is intentionally left as-is.

## Honest caveat — needs the owner's live re-test

I could NOT reproduce the exact live symptom headless. In every faithful wss test the
normal forward path DELIVERS the server→client frame: single-forward, the full lab
sequence (edit chat → forward → echo held → forward), forward_all pass-through, and
server-push. The panel's Forward passes the edited body bytes and the controller
re-encodes (or forwards raw) and writes to the correct TLS-wrapped client socket — all
verified. The teardown footgun above is a REAL delivery-failure bug in this class and
is fixed, but note: the owner said Intercept-OFF delivered the frame, which means the
client socket was still alive at that moment — a state the footgun alone wouldn't
produce. So there may be an additional live-specific factor.

**Asks to pin it if the fix doesn't resolve it live:** a HAR/pcap of the failing
forward, the echo frame's opcode + raw bytes (is it text 0x1, binary 0x2, fragmented?),
and whether the browser's WS stayed open throughout. Harnesses:
`docs/websocket-forward-delivery-harness.py`, `docs/websocket-forward-footgun-harness.py`.

---

# Follow-up round 3: the REAL live cause — concurrent SSLSocket I/O (QA leads)

QA gave two leads; both reproduced headless and are fixed. This is the actual live
wss "forward/server→client doesn't deliver" bug — my round-2 teardown change was
itself part of the problem.

## Root cause 1 — concurrent SSLSocket read+write is not thread-safe (THE bug)

A WebSocket carries both directions over ONE socket each. The relay ran the two
directions in two threads: the → thread READS `client` while the ← thread WRITES
`client` (and symmetrically for `up`). A Python SSLSocket shares one TLS/BIO state,
so a simultaneous read and write from two threads corrupts the stream ("bad record
mac" / silently dropped frames). Reproduced: under concurrent bidirectional wss load
the client lost >half the server→client frames (145/400, 137/400) while
client→server stayed intact — exactly the live symptom. "Intercept-OFF delivered it"
live was timing luck on a single frame; under load, pass-through drops too.

## Root cause 2 — SSLSocket.shutdown() nulls the TLS object (my round-2 fix was unsafe)

Confirmed on Python 3.12.3 (ssl.py): `SSLSocket.shutdown()` does `self._sslobj = None`.
So round-2's `dst.shutdown(SHUT_WR)` on a TLS socket discarded its TLS state, breaking
the reverse direction's I/O. Removed entirely.

## Fix (mitmagick/proxy.py, the WS `relay`)

- Per-socket lock (`client_lock`, `up_lock`) serialises EVERY SSL operation on each
  socket, so a read and a write on the same SSLSocket never overlap (proxy.py:1406).
- Sockets are NON-BLOCKING (proxy.py:1403): an op under the lock returns instantly
  and never blocks while holding it (which would starve the other direction). `select`
  does the waiting WITHOUT the lock — `_recv_locked` (proxy.py:1410) for readability,
  `_sendall_locked` (proxy.py:1429) loops non-blocking sends and only waits for
  writability on real backpressure. `_sendall_locked` always ATTEMPTS the send even
  while winding down, so a just-forwarded frame is still delivered.
- Teardown uses a shared `stop` Event (proxy.py:1408) + `t.join` (proxy.py:1498) —
  NO SSLSocket.shutdown() anywhere. Sockets are closed once, at the end.
- `import select` added (proxy.py:12).

## Verification (headless, Kali-equivalent /usr/bin/python3)

- TLS race, pass-through, concurrent bidirectional 400 frames each way: 6/6 clean
  (was dropping >half). Harness: docs/websocket-tls-race-harness.py (its OWN sockets
  are serialised too — an un-serialised harness shows the same loss in the TEST, which
  is how we confirmed the proxy path was clean).
- TLS race WITH interception, pump forwarding every held frame: 6/6 clean. Harness:
  docs/websocket-tls-race-intercept-harness.py.
- No regressions: verify_wsfix 18/18, durable relay 27/27, forward-delivery A/B/C,
  plain-ws footgun PASS, forward_all/drop, wsrepeater 22/22.

## Still needs the owner's live wss re-test

Headless now proves the concurrent-SSLSocket corruption is gone and forward delivers
under load. The owner should re-run the live lab: intercept the server→client XSS echo,
forward it, and confirm the alert now fires (and that heavy bidirectional chat traffic
no longer drops frames).

---

# Follow-up round 4: correct SSLSocket serialisation + deterministic teardown

Round-3's per-socket-lock design was on the right track but wrong in two ways QA
caught: non-blocking `SSLSocket.send` released the lock between a partial write and
its retry (another SSL op interleaved → corrupt record on `up`), and teardown left a
lingering upstream connection (port-reuse clash → `SSL: UNEXPECTED_MESSAGE`).

## The SSL read/write asymmetry (the real invariant)

- **SSL_WRITE must be atomic**: a partial write (WANT_WRITE) must be retried with NO
  other SSL op on that socket in between, or OpenSSL corrupts the outgoing record.
  `_sendall_locked` (proxy.py:1464) now holds the lock across EVERY retry (select for
  writability WITH the lock held on backpressure; bails on `stop`).
- **SSL_READ may yield the lock**: a partial read only buffers an incoming record and
  can resume later with writes interleaved (separate BIO) — and it MUST yield, or a
  reader blocks the lock waiting for data that can only arrive after the other
  direction writes (deadlock). `_recv_locked` (proxy.py:1433) does one non-blocking
  read under the lock, then waits for readability with select() lock-free.
- Sockets are non-blocking; each `recv`/`send` under the lock returns at once.

## Deterministic teardown (no cross-thread socket ops)

Cross-thread `SSLSocket.close()`/`shutdown()` corrupt or null the peer thread's TLS
state, so teardown uses a per-connection **self-pipe** (`socketpair`, proxy.py:1421):
when one direction ends it sets `stop` and `_wake()`s the pipe; the other direction's
select includes the pipe fd (proxy.py in `_recv_locked`) and returns instantly, so the
handler closes the sockets immediately — no lingering upstream connection to clash with
a reused port. This also cut the wss unit-suite time from ~18s (timeouts) to ~4.7s.

## Verification

- QA's TestWSSecure: 18/18, 6× consecutively (was 5 failures + 1 error).
- TLS race, pass-through AND with interception, 400 frames each way: 5/5 each, no loss,
  no BAD_RECORD_MAC / UNEXPECTED_MESSAGE.
- test_ws_proxy / test_ws_forward_delivery / test_ws_intercept_ui / test_ws_payload /
  test_wscodec / test_wsrepeater: all green. Plain ws: green.
- Scratch forward-delivery + plain-ws footgun harnesses: green.

## Pre-existing test bug flagged (NOT a proxy change)

`tests/test_ws_gate.py:92` resets `self.px._ws_suppress = False` — a stale reference to
the attribute renamed to `_ws_suppressed_conns` during the per-stream forward_all work.
`test_forward_all_suppresses_subsequent` (runs first) leaves `None` in
`_ws_suppressed_conns`, which `setUp` never clears, so three later tests fail in-suite
(all pass in isolation). One-line fix for QA: `self.px._ws_suppressed_conns.clear()`.

## Still needs the owner's live wss re-test

Confirm the intercepted server→client XSS echo delivers on forward, and heavy
bidirectional chat traffic no longer drops frames.
