"""Scripted GUI smoke pass for checklist-media-syntax.md — drives the REAL Tk
widgets (the same `_build_hdr_body_split` / MediaView / attach_syntax /
Options-menu rows the Proxy, Repeater, Fuzzer and History use) and asserts on
widget state. Needs an X display, so it is NOT part of the unit suite. Run it
headless under a virtual display:

    xvfb-run -a python3 tests/manual/gui_smoke_media_syntax.py [shot_dir]

Settings and the media temp dir are redirected to a throwaway directory, and
open_external is mocked, so it never touches ~/.mitmagick or launches a player.
Screenshots (if PIL can grab the display) are written to `shot_dir`.
Exit status = number of failed checks.
"""
import io
import os
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from _bootstrap import mitmagick as R  # noqa: E402

import tkinter as tk  # noqa: E402

FIX = os.path.join(os.path.dirname(HERE), "fixtures", "media")
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
RESULTS = []


def fx(name):
    with open(os.path.join(FIX, name), "rb") as f:
        return f.read()


def check(cid, desc, ok, detail=""):
    RESULTS.append((cid, desc, bool(ok), detail))
    print(("PASS" if ok else "FAIL"), cid, desc, ("— " + str(detail)) if detail else "")


def pump(root, ms=0):
    end = time.time() + ms / 1000.0
    while True:
        root.update()
        if time.time() >= end:
            break
        time.sleep(0.01)


def shot(root, name):
    if not SHOTS:
        return
    try:
        from PIL import ImageGrab
        pump(root, 50)
        x, y = root.winfo_rootx(), root.winfo_rooty()
        w, h = root.winfo_width(), root.winfo_height()
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h),
                             xdisplay=os.environ.get("DISPLAY"))
        os.makedirs(SHOTS, exist_ok=True)
        img.save(os.path.join(SHOTS, name + ".png"))
    except Exception as e:  # screenshots are best effort
        print("  (screenshot skipped:", e, ")")


def pending_afters(root):
    return len(root.tk.splitlist(root.tk.call("after", "info")))


def syn_tags(txt):
    return {t: [str(i) for i in txt.tag_ranges(t)]
            for t in txt.tag_names() if t.startswith("syn_") and txt.tag_ranges(t)}


def syn_text(txt, tag):
    rs = txt.tag_ranges("syn_" + tag)
    return [txt.get(rs[i], rs[i + 1]) for i in range(0, len(rs), 2)]


def key_release(root, w):
    """Simulate the user's keystroke: key events reach a box only with focus."""
    w.focus_force()
    pump(root, 30)
    w.event_generate("<KeyRelease>", keysym="a")


def toggle_row(items):
    rows = [(lbl, cmd) for lbl, cmd in items if isinstance(lbl, str) and "Show media" in lbl]
    return rows[0] if rows else (None, None)


def big_png(w=800, h=600):
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", (w, h), (0, 128, 255)).save(b, "PNG")
    return b.getvalue()


def main():
    tmp = Path(tempfile.mkdtemp(prefix="mitmagick-gui-smoke-"))
    patches = [mock.patch.object(R, "SETTINGS_DIR", tmp),
               mock.patch.object(R, "SETTINGS_FILE", tmp / "settings.json"),
               mock.patch.object(R, "MEDIA_DIR", tmp / "media")]
    for p in patches:
        p.start()

    root = tk.Tk()
    root.geometry("1000x700+0+0")
    root.title("media/syntax smoke")

    # ── §A Show media toggle in the Options ▾ rows ───────────────────────────
    items = R.toolkit_items(lambda: [], root, show_media=True)
    lbl, cmd = toggle_row(items)
    check("A1", "Options ▾ (toolkit) has a ☑ Show media row by default",
          lbl == "☑ Show media", lbl)
    check("A1b", "toolkit without show_media has no toggle",
          toggle_row(R.toolkit_items(lambda: [], root))[0] is None)
    check("A5", "default setting show_media=True (fresh profile)",
          R.show_media_enabled() is True)

    resp = tk.Frame(root)
    resp.pack(side="right", fill="both", expand=True)
    req = tk.Frame(root)
    req.pack(side="left", fill="both", expand=True)
    _c1, rq_head, rq_body = R._build_hdr_body_split(req, editable=True,
                                                    orient="vertical")
    _c1.pack(fill="both", expand=True)
    _c2, rs_head, rs_body = R._build_hdr_body_split(resp, editable=False,
                                                    orient="vertical", media=True)
    _c2.pack(fill="both", expand=True)
    view = rs_body._media_view
    pump(root, 300)

    def show(ctype, data, text=""):
        rs_head.set_content("HTTP/1.1 200 OK\nContent-Type: %s\n" % ctype if ctype
                            else "HTTP/1.1 200 OK\n")
        R.set_media_bytes(rs_body, data)
        rs_body.set_content(text)
        pump(root, 120)

    # ── §B media display ─────────────────────────────────────────────────────
    show("image/png", fx("sample.png"))
    check("B6", "PNG renders as an image over the body box",
          view._shown and view.winfo_ismapped() and len(view._photos) == 1,
          (view._shown, len(view._photos)))

    show("image/gif", fx("sample.gif"))
    frames = len(view._photos[0]) if view._photos else 0
    seen = set()
    lbls = [w for w in view._inner.winfo_children() if isinstance(w, tk.Label)
            and str(w.cget("image"))]
    for _ in range(30):
        pump(root, 20)
        if lbls:
            seen.add(str(lbls[0].cget("image")))
    check("B7a", "GIF decodes 2 frames and animates (frame image changes)",
          frames == 2 and len(seen) == 2, (frames, len(seen)))
    shot(root, "b7_gif")
    jobs_playing = len(view._anim_jobs)
    show("text/html", None, "<html><body>plain</body></html>")
    pump(root, 250)
    live = set(root.tk.splitlist(root.tk.call("after", "info")))
    leaked = [j for j in view._anim_jobs if j in live]
    check("B7b", "animation stops on switching to a non-media row",
          jobs_playing > 0 and not view._anim_jobs and not leaked and not view._shown,
          (jobs_playing, view._anim_jobs))

    show("image/svg+xml", fx("sample.svg"), fx("sample.svg").decode())
    check("B8", "SVG → shown without crash (card or image)", view._shown)

    for name, ctype, icon in (("sample.wav", "audio/wav", "♪ Audio"),
                              ("sample.mp3", "audio/mpeg", "♪ Audio"),
                              ("sample.ogg", "audio/ogg", "♪ Audio"),
                              ("sample.mp4", "video/mp4", "▶ Video"),
                              ("sample.webm", "video/webm", "▶ Video")):
        show(ctype, fx(name))
        texts = []

        def walk(w):
            for c in w.winfo_children():
                try:
                    texts.append((c, c.cget("text")))
                except tk.TclError:
                    pass
                walk(c)
        walk(view._inner)
        has_icon = any(t == icon for _w, t in texts)
        opener = [w for w, t in texts if t == "▶ Open"]
        with mock.patch.object(R, "open_external", return_value=True) as oe:
            if opener:
                opener[0].invoke() if hasattr(opener[0], "invoke") else \
                    opener[0].event_generate("<Button-1>")
                pump(root, 50)
        path = oe.call_args.args[0] if oe.called else ""
        ok_path = bool(path) and str(path).endswith(R.media_ext(
            R.detect_media(ctype, fx(name))[0]["mime"])) and \
            Path(path).read_bytes() == fx(name)
        check("B9/10", f"{name}: {icon} card + ▶ Open → open_external(temp file)",
              has_icon and oe.called and ok_path, (has_icon, oe.called, path))
        if name == "sample.wav":
            shot(root, "b9_audio_card")

    show("image/webp", fx("sample.webp"))
    check("B-fallback", "undecodable image (webp stub) → details card, no TclError",
          view._shown and not view._photos)

    show("text/plain", fx("sample.png"))
    check("B11", "PNG served as text/plain still shown (magic bytes)",
          view._shown and len(view._photos) == 1)

    import base64
    html = ('<html><img src="data:image/png;base64,%s"></html>'
            % base64.b64encode(fx("sample.png")).decode())
    show("text/html", None, html)
    check("B12", "HTML with embedded data: URI shows the image (no bytes needed)",
          view._shown and len(view._photos) == 1)

    show("image/png", b"<!DOCTYPE html><html>404 Not Found</html>",
         "<!DOCTYPE html><html>404 Not Found</html>")
    check("B-errpage", "HTML error page served as image/png → plain text, not media",
          not view._shown)

    # resize re-scale
    show("image/png", big_png())
    w0 = view._photos[0][0].width() if view._photos else 0
    root.geometry("600x450")
    pump(root, 500)
    w1 = view._photos[0][0].width() if view._photos else 0
    check("B14/resize", "big image scaled to fit and re-scaled after resize",
          0 < w1 < w0 <= 800, (w0, w1))
    root.geometry("1000x700")
    pump(root, 400)

    # Raw text / ▣ Media
    show("image/png", fx("sample.png"))
    view.show_raw()
    pump(root, 50)
    raw_ok = (not view._shown) and bool(view._back.place_info())
    view._back.invoke() if hasattr(view._back, "invoke") else view.show_media()
    pump(root, 50)
    check("F-raw", "Raw text hides media + shows ▣ Media; ▣ Media brings it back",
          raw_ok and view._shown, (raw_ok, view._shown))

    # ── §A/§C toggle off/on (persist + live re-render) ───────────────────────
    _lbl, cmd = toggle_row(R.toolkit_items(lambda: [], root, show_media=True))
    cmd()
    pump(root, 50)
    saved = (tmp / "settings.json").read_text() if (tmp / "settings.json").exists() else ""
    check("A4/C15", "toggle OFF hides the open media view and persists",
          not view._shown and '"show_media": false' in saved, saved[:80])
    check("A3", "all menus see the new state (☐ in Proxy/Repeater/Fuzzer/History rows)",
          toggle_row(R.toolkit_items(lambda: [], root, True))[0] == "☐ Show media"
          and R.media_toggle_rows()[0][0] == "☐ Show media")
    show("image/gif", fx("sample.gif"))
    check("C15b", "with Show media OFF a GIF response stays raw text, no animation",
          not view._shown and not view._anim_jobs)
    R.media_toggle_rows()[0][1]()
    pump(root, 100)
    check("C16", "toggle ON re-renders the current row without reselecting",
          view._shown and len(view._photos) == 1)

    # ── §E syntax highlighting ───────────────────────────────────────────────
    rq_head.set_content("POST /api HTTP/1.1\nHost: ex.com\nContent-Type: application/json")
    rq_body.set_content('{"name": "bob", "n": 1}')
    pump(root, 100)
    tags = syn_tags(rq_head)
    check("E19", "status line / header names / values coloured",
          {"syn_method", "syn_url", "syn_header_name", "syn_header_value"} <= set(tags),
          sorted(tags))
    check("E20", "JSON body: keys and values coloured differently",
          syn_text(rq_body, "json_key") == ['"name"', '"n"']
          and syn_text(rq_body, "string") == ['"bob"']
          and rq_body.tag_cget("syn_json_key", "foreground")
          != rq_body.tag_cget("syn_string", "foreground"))
    shot(root, "e20_json")

    rq_head.set_content("POST /x HTTP/1.1\nContent-Type: application/javascript")
    rq_body.set_content('var foo = "x"; // c')
    pump(root, 100)
    foo_tags = [t for t in rq_body.tag_names("1.5") if t.startswith("syn_")]
    check("E21", "JS: var keyword, foo plain, string, comment",
          syn_text(rq_body, "keyword") == ["var"] and not foo_tags
          and syn_text(rq_body, "string") == ['"x"']
          and syn_text(rq_body, "comment") == ["// c"], foo_tags)

    rs_head.set_content("HTTP/1.1 200 OK\nContent-Type: text/html")
    R.set_media_bytes(rs_body, None)
    rs_body.set_content('<a href="/x">hi</a>')
    pump(root, 100)
    check("E22", "HTML: tags/attrs/values coloured in the response body",
          syn_text(rs_body, "attr") == ["href"] and syn_text(rs_body, "attrval"))

    # E23 re-highlight after edit (debounced)
    rq_body.insert("end", "\nlet z = 2;")
    key_release(root, rq_body)
    pump(root, 100)
    early = "let" in syn_text(rq_body, "keyword")
    pump(root, 400)
    check("E23", "typing re-highlights after the ~300ms debounce",
          not early and "let" in syn_text(rq_body, "keyword"), early)

    # E23b changing Content-Type in the header box re-colours the body
    rq_body.set_content('{"var": 1}')
    rq_head.set_content("POST /x HTTP/1.1\nContent-Type: application/json")
    pump(root, 100)
    was_json = syn_text(rq_body, "json_key") == ['"var"']
    rq_head.delete("1.0", "end")
    # text/plain falls back to content sniffing (JSON-as-text APIs), so switch
    # to a ctype that forces a different lexer instead.
    rq_head.insert("1.0", "POST /x HTTP/1.1\nContent-Type: application/javascript")
    key_release(root, rq_head)
    pump(root, 500)
    check("E23b", "editing Content-Type re-colours the body (json → js)",
          was_json and not syn_text(rq_body, "json_key")
          and syn_text(rq_body, "string") == ['"var"'],
          (was_json, syn_tags(rq_body)))

    # E24 large body
    big = '{"k": "v"},\n' * 30_000          # ~360k chars > UI cap
    rq_head.set_content("POST /x HTTP/1.1\nContent-Type: application/json")
    t0 = time.time()
    rq_body.set_content("[" + big + "1]")
    pump(root, 50)
    dt = time.time() - t0
    check("E24", "body > 300k chars: no colouring, no freeze",
          not syn_tags(rq_body) and dt < 2.0, "%.2fs" % dt)
    mid = '{"k": "v"},\n' * 20_000          # ~240k chars < UI cap
    t0 = time.time()
    rq_body.set_content("[" + mid + "1]")
    pump(root, 50)
    dt = time.time() - t0
    check("E24b", "240k-char JSON body coloured within 3s",
          bool(syn_tags(rq_body)) and dt < 3.0, "%.2fs" % dt)

    # E25 tag priority + F28 plain-text copy
    rq_head.set_content("POST /x HTTP/1.1\nContent-Type: application/javascript")
    rq_body.set_content('var foo = "x"; // c')
    pump(root, 100)
    rq_body.tag_add("sel", "1.0", "1.14")
    names = list(rq_body.tag_names())
    syn_idx = [names.index(t) for t in names if t.startswith("syn_")]
    check("E25", "'sel' sits above every syntax tag",
          syn_idx and names.index("sel") > max(syn_idx), names)
    rq_body.tag_add("search_hit", "1.0", "1.3")
    rq_body.tag_raise("search_hit")
    key_release(root, rq_body)
    pump(root, 450)
    names = list(rq_body.tag_names())
    syn_idx = [names.index(t) for t in names if t.startswith("syn_")]
    check("E25b", "a search/diff tag stays above syntax tags after a repaint",
          names.index("search_hit") > max(syn_idx), names)
    check("F28", "selection text is plain (no tag markup)",
          rq_body.get("sel.first", "sel.last") == 'var foo = "x";')

    # F26 Encode/Decode still reads the plain selection through Options ▾
    sel = R._menu_selection([rq_body]) if hasattr(R, "_menu_selection") else None
    check("F26", "Options ▾ toolkit selection is the plain selected text",
          sel is None or 'var foo' in str(sel), sel)

    # F27 the Show-Images popup is gone, replaced by the inline viewer
    labels = [l for l, _c in R.toolkit_items(lambda: [], root, show_media=True)
              if isinstance(l, str)]
    check("F27", "no leftover 'Show Images' row; popup helpers removed",
          not any("Show Images" in l for l in labels)
          and not hasattr(R, "show_images_popup"), labels)

    # F29 §FUZZn§ markers survive highlighting and are still detected
    mark_re = R.FuzzerDialog._MARK_RE
    ok29 = True
    for ctype, body in (("application/json", '{"q": "§FUZZ1§", "n": §FUZZ2§}'),
                        ("application/x-www-form-urlencoded", "a=§FUZZ1§&b=§FUZZ2§"),
                        ("application/javascript", "var x = §FUZZ1§; // §FUZZ2§")):
        rq_head.set_content("POST /x HTTP/1.1\nX-T: §FUZZ3§\nContent-Type: " + ctype)
        rq_body.set_content("")
        rq_body.insert("1.0", body)
        key_release(root, rq_body)
        pump(root, 450)
        tmpl = R.combine_req_body(rq_head.get("1.0", "end"), rq_body.get("1.0", "end"))
        found = sorted({int(m.group(1) or 1) for m in mark_re.finditer(tmpl)})
        if found != [1, 2, 3] or rq_body.get("1.0", "end-1c") != body:
            ok29 = False
            print("   F29", ctype, found)
    check("F29", "§FUZZn§ markers intact + detected (json/form/js) with colouring",
          ok29)

    # B7 <Destroy> cancels a playing animation
    show("image/gif", fx("sample.gif"))
    jobs = list(view._anim_jobs)
    resp.destroy()
    pump(root, 50)
    live = set(root.tk.splitlist(root.tk.call("after", "info")))
    check("B7c", "destroying the view cancels the GIF after-loop",
          jobs and not (set(jobs) & live), (len(jobs), len(set(jobs) & live)))

    root.destroy()
    for p in patches:
        p.stop()
    fails = [r for r in RESULTS if not r[2]]
    print("\n%d checks, %d failed" % (len(RESULTS), len(fails)))
    return len(fails)


if __name__ == "__main__":
    sys.exit(main())
