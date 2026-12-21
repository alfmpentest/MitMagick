# WebSocket proxy relay — root cause, fix, and the intercept contract

## Symptom
WebSocket sites don't work through MitMagick's proxy: the chat stays
"--- Disconnected ---" and nothing is captured. The owner's HAR (lab
`…web-security-academy.net/chat`) had 85 entries, **zero 101**, no frames —
only `GET /chat` (HTTPS, so the socket is `wss://`).

## Root cause (two bugs in `_ProxyHandler`, proxy.py)
1. **wss:// read/wrote the wrong socket.** `_serve_websocket` relayed the client
   side on `self.connection` — the *raw* TCP socket. For `wss://` the client
   speaks WebSocket **inside the TLS tunnel**, so the relay was reading ciphertext
   (every `ws_decode_frame` failed) and writing plaintext frames back into a TLS
   connection (the browser saw garbage and dropped it). Net effect: the socket
   broke at the first frame, no frames were recorded, the chat showed
   "Disconnected". `ws://` happened to work because there the raw socket *is* the
   stream — but see bug 2.
2. **Buffered-reader frame loss.** The handshake was read through the buffered
   `rfile`; the relay then read from the socket. Any client frame pipelined with
   the handshake (already pulled into the reader's buffer) was stranded and lost.

## Fix
- Thread the correct client stream to the relay: `handle()` defaults
  `self._cli_sock/_cli_rfile` to the raw connection; `_do_connect` overrides them
  with the **TLS-wrapped** socket + reader. `_serve_websocket` now reads/writes
  the client via `self._cli_sock`, so `wss://` relays decrypted frames.
- New `_drain_reader(rfile, sock)` recovers any bytes already buffered in the
  handshake reader (non-blocking; empty for the unbuffered wss reader) and seeds
  the client→server relay with them, so a pipelined frame isn't lost.
- Cleared the per-request 120 s timeout on both relay sockets so a long-lived,
  idle WebSocket isn't torn down mid-conversation.
The frame codecs (`ws_decode_frame`/`ws_encode_frame`) and masking (client→server
masked, server→client unmasked) were already correct and are unchanged. The
Console path is untouched.

## Verification (headless, no internet)
`docs/websocket-relay-verify-harness.py` — run:
`xvfb-run -a /usr/bin/python3 docs/websocket-relay-verify-harness.py` (needs
openssl). It drives real `ws://` and `wss://` echo servers **through the
InterceptProxy** and asserts, 15/15:
- ws:// and wss:// upgrade (101) and echo round-trip (wss:// was the broken case);
- a frame pipelined with the handshake survives (drain fix), both schemes;
- `on_ws` records WS→ and WS← frames with their text (History);
- intercept toggle ON holds a frame, `resolve_ws('forward', edited)` forwards the
  edit, `resolve_ws('drop')` suppresses it, toggle OFF releases.

## Interception contract (PART 2 — for frontend; controller lives in proxy.py)
- **Enable flag / setter:** `controller.ws_intercept_enabled` (bool, default
  False) and `controller.set_ws_intercept(on: bool)`. This is the primary gate,
  independent of the HTTP `Intercept` toggle and of breakpoint rules. ON holds
  every text/binary frame. (The old breakpoint path still works when HTTP
  Intercept is ON and a rule matches, but needs no UI.) Turning it OFF releases
  all held frames (forwarded unchanged), clears the per-stream suppress flag, and
  calls the trap callback with None to blank the panel.
- **Surface:** `controller.on_ws_trap` — a callback the panel/app registers
  (already an attribute; proxy.py marshals it via `ui_call`). It is called with a
  `_WSTrap` (or None to clear). Fields: `.direction` ('→' client→server / '←'
  server→client), `.url`, `.frame` (decode dict: `opcode`, `opcode_name`, `fin`,
  `length`, `payload` unmasked bytes, …), `.payload` (bytes to forward, editable).
  Binary frames = `frame['opcode'] == 0x2` (render as hex).
- **Return:** `controller.resolve_ws(action, payload=None)` with
  `action ∈ {'forward','drop','forward_all'}`. `'forward'` with `payload`
  (bytes) forwards the edited frame — re-encoded with correct masking for the
  direction; `'drop'` suppresses it; `'forward_all'` forwards it and stops holding
  the rest of **this connection's** stream only (per-stream, keyed on the frame's
  connection id). One frame is shown at a time; others queue.
- **Queue depth:** `controller.ws_held_count() -> int` — shown + queued held
  frames, for the panel's "WS held: N". Public; takes the controller lock.
- **Count-change signal:** `controller.on_ws_count_change` — a callback (set like
  `on_ws_trap`, marshalled via `ui_call`) called with the new held/queued depth
  whenever it changes while a frame is already held: a frame queued behind the
  shown one (fires the new depth, e.g. 2), each release (the decremented depth),
  and a bulk release on intercept-OFF (0). It is COUNT-ONLY and never re-fires
  `on_ws_trap` for the shown frame, so the panel updates just its "WS held: N"
  line without clobbering a mid-edit body. `ws_held_count()` stays the source of
  truth.
- **Per-stream 'forward all':** each WebSocket connection gets a monotonic
  `conn_id` (on the `_WSTrap` as `.conn_id`); `resolve_ws('forward_all')` adds that
  id to `controller._ws_suppressed_conns`, so only that socket passes through —
  other open WebSocket connections stay intercepted. The set is cleared whenever
  interception is toggled off, so a fresh ON holds that connection again (not
  sticky across an OFF→ON cycle).
- **Per-direction, no deadlock:** the two directions run on independent relay
  threads, each blocking only on its own held frame. Holding one direction does
  not block the other from flowing until it, too, hits a frame to hold.
- **Running scan:** WS interception follows the SAME rule as HTTP intercept —
  scanning and intercepting are mutually exclusive (the HTTP `Intercept` button is
  greyed while a scan runs; the WS toggle belongs beside it and should be gated the
  same way by the UI). The engine doesn't special-case scans; the UI enforces it
  exactly as it does for HTTP.
