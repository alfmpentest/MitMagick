"""End-to-end check of media capture through the REAL intercepting proxy
(InterceptProxy → ProxyFlow.media_fields → resp_bytes), with no GUI.

Spins up a local upstream HTTP server serving tests/fixtures/media (plus gzip,
lying-ctype, HTML-error-page and data:-URI routes), relays requests through an
InterceptProxy on a free port, and checks each completed flow's resp_bytes, then
round-trips the resulting records through build_har/parse_har and a temp
SessionStore. Only 127.0.0.1 traffic; nothing in ~/.mitmagick is touched.

    python3 tests/manual/e2e_proxy_media_capture.py
Exit status = number of failed checks.
"""
import base64
import gzip
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from _bootstrap import mitmagick as R  # noqa: E402

import requests  # noqa: E402

FIX = os.path.join(os.path.dirname(HERE), "fixtures", "media")
RESULTS = []


def fx(name):
    with open(os.path.join(FIX, name), "rb") as f:
        return f.read()


def check(cid, desc, ok, detail=""):
    RESULTS.append((cid, desc, bool(ok)))
    print(("PASS" if ok else "FAIL"), cid, desc, ("— " + str(detail)) if detail else "")


PNG_B64 = base64.b64encode(fx("sample.png")).decode()
ROUTES = {
    # path: (ctype, body, extra headers)
    "/sample.png": ("image/png", fx("sample.png"), {}),
    "/sample.gif": ("image/gif", fx("sample.gif"), {}),
    "/sample.svg": ("image/svg+xml", fx("sample.svg"), {}),
    "/sample.wav": ("audio/wav", fx("sample.wav"), {}),
    "/sample.mp3": ("audio/mpeg", fx("sample.mp3"), {}),
    "/sample.mp4": ("video/mp4", fx("sample.mp4"), {}),
    "/sample.webm": ("video/webm", fx("sample.webm"), {}),
    "/gz.png": ("image/png", gzip.compress(fx("sample.png")),
                {"Content-Encoding": "gzip"}),
    "/lying.png": ("text/plain", fx("sample.png"), {}),
    "/err.png": ("image/png", b"<!DOCTYPE html><html>404</html>", {}),
    "/page.html": ("text/html",
                   ('<html><body><img src="data:image/png;base64,%s"></body></html>'
                    % PNG_B64).encode(), {}),
}
EXPECT = {  # path → expected resp_bytes (None = no resp_bytes)
    "/sample.png": fx("sample.png"), "/sample.gif": fx("sample.gif"),
    "/sample.svg": fx("sample.svg"), "/sample.wav": fx("sample.wav"),
    "/sample.mp3": fx("sample.mp3"), "/sample.mp4": fx("sample.mp4"),
    "/sample.webm": fx("sample.webm"), "/gz.png": fx("sample.png"),
    "/lying.png": fx("sample.png"), "/err.png": None, "/page.html": None,
}


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ctype, body, extra = ROUTES.get(self.path, ("text/plain", b"nope", {}))
        self.send_response(200 if self.path in ROUTES else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % up.server_address[1]

    flows = {}
    proxy = R.InterceptProxy(port=free_port(),
                             on_node=lambda f: flows.__setitem__(f.path, f),
                             on_status=lambda m: None)
    check("P0", "proxy starts on a free port", proxy.start())
    sess = requests.Session()
    sess.trust_env = False                          # ignore corporate HTTP_PROXY
    px = {"http": "http://127.0.0.1:%d" % proxy.port}
    client_ok = True
    for path in ROUTES:
        r = sess.get(base + path, proxies=px, timeout=10)
        if path in EXPECT and EXPECT[path] is not None and r.content != EXPECT[path]:
            client_ok = False
    check("P1", "client receives the media bytes unchanged through the proxy",
          client_ok)
    deadline = time.time() + 5
    while len(flows) < len(ROUTES) and time.time() < deadline:
        time.sleep(0.05)
    check("P2", "every transaction recorded", len(flows) == len(ROUTES),
          sorted(set(ROUTES) - set(flows)))

    records = []
    for path, want in EXPECT.items():
        f = flows.get(path)
        got = f.media_fields().get("resp_bytes") if f else "MISSING"
        if want is None:
            check("P3", f"{path}: no resp_bytes (not media)", got is None, type(got))
        else:
            check("P3", f"{path}: resp_bytes == served (decoded) bytes",
                  got == want, None if got == want else (len(got or b""), len(want)))
        if f:
            rec = {"id": f.id, "source": "proxy", "method": f.method, "url": f.url,
                   "status": f.status, "reason": f.reason,
                   "req_headers": dict(f.req_headers),
                   "resp_headers": dict(f.resp_headers),
                   "req_head": "GET %s HTTP/1.1" % f.path, "req_body": "",
                   "resp_head": "HTTP/1.1 %s %s" % (f.status, f.reason),
                   "resp_body": f.resp_body.decode("utf-8", "replace"),
                   "tags": [], "note": "", "flag": ""}
            rec.update(f.media_fields())
            records.append(rec)

    # page.html: the data: URI is found from the body text by the viewer
    page = flows.get("/page.html")
    items = R.detect_media(page.resp_ctype, page.resp_body,
                           page.resp_body.decode()) if page else []
    check("P4", "HTML page: embedded data: URI detected from the captured body",
          [i["source"] for i in items] == ["data-uri"]
          and items[0]["data"] == fx("sample.png"))

    har = json.loads(json.dumps(R.build_har(records)))
    back = {r["url"]: r for r in R.parse_har(har)}
    ok = all(back[r["url"]].get("resp_bytes") == r.get("resp_bytes") for r in records)
    check("P5", "captured records survive HAR export → import", ok)

    tmp = tempfile.mkdtemp(prefix="mitmagick-e2e-")
    store = R.SessionStore(os.path.join(tmp, "s.db"))
    for r in records:
        store.put_history(r)
    store.close()
    store = R.SessionStore(os.path.join(tmp, "s.db"))
    loaded = {r["url"]: r for r in store.load_history()}
    store.close()
    ok = all(loaded[r["url"]].get("resp_bytes") == r.get("resp_bytes") for r in records)
    check("P6", "captured records survive SessionStore close/reopen (restart)", ok)

    proxy.stop()
    up.shutdown()
    fails = [r for r in RESULTS if not r[2]]
    print("\n%d checks, %d failed" % (len(RESULTS), len(fails)))
    return len(fails)


if __name__ == "__main__":
    sys.exit(main())
