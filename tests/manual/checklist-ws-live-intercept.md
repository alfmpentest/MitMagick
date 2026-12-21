# Manual checklist — Live WebSocket frame interception (feature #1, live-frame)

The user scoped INTERCEPTION of live WS frames into this batch (not just
observe/record + replay/fuzz). The pure parts are unit-tested — frame codec in
`../test_wscodec.py`, and (when they land) the controller-gate decision logic
and `ws_replay` as pure units. This checklist covers the interactive
pause/edit/forward/drop of a LIVE frame, which needs a running app + a real WS
endpoint.

## Setup
1. Browser → proxy (Settings ▸ Proxy port), CA trusted. Open a page that opens
   a WebSocket and exchanges frames both directions (echo/chat test app).

## Breakpoint pauses a matching live frame
2. Define a WS frame breakpoint (e.g. match payload regex, or direction, or
   opcode per the landed rule shape) → enable intercept.
3. Trigger a frame that MATCHES the breakpoint → the frame PAUSES in the
   intercept view (not yet delivered); the app shows the pending frame's
   decoded payload/opcode/direction.
4. Trigger a frame that does NOT match → it passes straight through to the peer,
   untouched, no pause.

## Edit + forward
5. On a paused outbound (client→server) frame, edit the payload, Forward →
   the SERVER receives the EDITED payload (observe app behavior / echo), not the
   original; framing stays valid (correct opcode, FIN, masking as a client
   frame requires).
6. On a paused inbound (server→client) frame, edit + Forward → the PAGE receives
   the edited payload.
7. Forward an unedited paused frame → peer receives it verbatim.

## Binary frame hex editing
8a. Pause a BINARY frame → the editor shows space-separated lowercase hex
    (matches `ws_payload_to_display(..., is_binary=True)`). Edit the hex, Forward
    → peer receives the edited bytes; invalid/odd hex is parsed tolerantly
    (odd trailing nibble dropped) rather than erroring.

## Read-only control frames
8b. Pause (or observe) a control frame — ping (0x9) / pong (0xA) / close (0x8)
    → the editor is read-only / not payload-editable for control frames; the
    banner shows the opcode name. Forwarding leaves it byte-identical.

## Drop
9. On a paused frame, Drop → the frame is NOT delivered to the peer; the
   connection stays usable for subsequent frames (drop blocks one frame, doesn't
   kill the socket) — confirm a later non-matching frame still flows.

## Forward-all / stop-intercept
9a. With several frames queued paused, "Forward all" (or stop-intercept) →
    every queued frame is released in order and later frames flow without
    pausing.

## Toggle / teardown
9. Disable intercept while a frame is paused → paused frame is released
   (forwarded) and later frames flow without pausing.
10. Close the WS / navigate away mid-pause → no crash; the app cleans up the
    pending frame.

## Cross-check with replay/fuzz (new connection)
11. Replaying/fuzzing a captured frame opens a NEW connection (contract §5), so
    a replayed frame does NOT appear as a live-intercept pause on the original
    socket. Confirm the two paths don't interfere.
