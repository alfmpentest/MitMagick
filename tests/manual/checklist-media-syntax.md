# Manual checklist — Media display + "Show media" toggle + syntax highlighting

Detection/encoding/highlighting logic is unit-tested (`../test_media.py`,
`../test_syntax.py`). Here we check the Tk UI. Sample files are in
`../fixtures/media/`: `sample.gif` is a 2-frame animated GIF (red/blue at 100 ms)
and `sample.wav` is a valid PCM file. To get a page that serves them through the proxy:
`python3 -m http.server 8000 -d tests/fixtures/media` and browse
`http://localhost:8000/sample.png` etc. through the MitMagick proxy.

## A. "Show media" checkbox in Options ▾
1. Proxy → Options ▾ → a **Show media** checkbox is there, styled like the
   others (Wizard-style scroll-pick menu, checkbox and not a radio).
2. Same check in **Fuzzer**, **Repeater** and **History** Options ▾.
3. Toggling it in one panel shows the same state in the other three. If it is
   per-panel by design, note that and confirm it with the PM.
4. Toggle it off, restart the app → still off (persisted in settings
   `show_media`). Toggle it on, restart → still on.
5. Fresh profile (move `~/.mitmagick/settings.json` aside) → default state matches
   `DEFAULT_SETTINGS['show_media']`.

## B. Intercepted media display (Show media ON)
6. PNG / JPEG / WEBP response → the image renders in the response view instead
   of binary garbage. JPEG/WEBP may need Pillow; without it there's a clear
   fallback ("Open externally"), not a crash.
7. `sample.gif` → **animates** (red↔blue frames alternate) and stops animating
   when you switch rows or close the view (no leftover `after` loop, CPU idle).
8. SVG response → shown as an image or as highlighted XML, with no crash.
9. Audio (`sample.wav`, `sample.mp3`, `sample.ogg`) → a media placeholder
   with an **Open** button → opens in the OS default player; the temp file gets
   the right extension.
10. Video (`sample.mp4`, `sample.webm`) → **Open** works the same way.
11. Wrong Content-Type (serve a PNG as `text/plain`) → still detected as media
    (magic bytes).
12. HTML/CSS containing `data:image/png;base64,...` → the embedded media is
    offered or displayed (according to the contract).
13. Gzip/br-encoded image responses still render (decoded bytes are used).
14. Large image (several MB) → UI stays responsive; it's scaled or capped.

## C. Show media OFF
15. Same responses → shown as raw/text as before (no image widgets), and
    nothing regresses in the plain response view.
16. Turning it ON again re-renders the current row without having to reselect it.

## D. Persistence of captured bytes
17. Capture an image, restart the app (session autosave) → the History row still
    shows the image (`resp_bytes` survived the SessionStore).
18. Export HAR → re-import it → the image still renders from the imported record.

## E. Syntax highlighting (ZAP-style)
19. Request/response **status line**, **header names** and **header values** are
    coloured distinctly.
20. JSON body: keys and values in different colours; numbers/true/false/null
    coloured.
21. JS body `var foo = "x"; // c` → `var` keyword coloured, `foo` stays plain
    black, `"x"` string colour, `// c` comment colour.
22. HTML body: tags, attribute names and attribute values coloured.
23. **Editing** a request in Repeater/Proxy-intercept → highlighting re-applies
    after you type (debounced; no lag while typing on a 100 KB body).
24. Very large body (≥1 MB) → no freeze; highlighting is capped or skipped.
25. Selection highlight and search-match highlight are still visible over the
    syntax colours (tag priority).

## F. Regression
26. Existing Encode/Decode (Options toolkit) still works on selected text in
    the request/response editors. Highlight tags don't leak into the copied
    or encoded text.
27. The v2.1 Show-Images popup was replaced by the inline viewer: no
    "Show Images" row is left in any Options ▾, and images that used to need
    the popup (response body + embedded `data:` URIs) show inline (§B6/B12).
28. Copy/paste from a highlighted editor gives plain text.
29. Fuzzer `§FUZZn§` markers (Insert position) stay intact and are detected in
    the Positions dropdown with highlighting on: type/insert a marker in a
    JSON or form body and in a header, then wait for the repaint. The dropdown
    lists FUZZ1…n.
