# ── mitmagick/raceengine.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Loaded right AFTER `helpers`, so names from earlier files
# (requests, socket, ssl, parse_raw_request, inject_custom_headers,
# auth_requests_kwargs, body_from_text, csrf_body_has_token, csrf_refresh_body,
# helper, urlparse, …) are already defined. NOT meant to import standalone.
#
# The race-condition send ENGINE — a full-match port of Burp/Turbo Intruder's
# parallel-send techniques, so MitMagick can trigger limit-overrun and
# multi-endpoint race conditions. The Fuzzer UI (frontend) builds the finished
# list of raw requests and calls send_parallel(); everything here is transport.
#
# Three techniques, selected by `mode`:
#   • 'threadpool'   — one concurrent connection per request (bounded pool).
#                      Simple; good enough for loose races.
#   • 'lastbyte'     — HTTP/1.1 last-byte synchronization. Open N sockets, send
#                      every request except its final byte, wait until all are
#                      primed, then release every final byte back-to-back so the
#                      server completes the requests near-simultaneously.
#   • 'singlepacket' — HTTP/2 single-packet attack (the real Turbo Intruder
#                      technique). Over ONE TLS socket (ALPN 'h2'), send every
#                      stream's HEADERS (and body-minus-final-frame), then write
#                      all the END_STREAM frames concatenated into ONE sendall()
#                      so they arrive in a single TCP segment. Falls back to
#                      'lastbyte' (with a note in each result) when the server
#                      doesn't negotiate h2.
#
# Every mode returns the SAME shape as helpers.send_raw_request:
#   list[(response_or_None, raw_text)], in the SAME order as `reqs`.
# `response_or_None` is a requests.Response (so the Fuzzer loop reads .status_code
# / .text / .content / .headers and record_history/media work unchanged); it
# carries `.mm_time_ms` like upstream_request's result.

import socket as _socket
import ssl as _ssl
import time as _time
import threading as _threading
from concurrent.futures import ThreadPoolExecutor as _ThreadPoolExecutor

# Optional: the h2 library drives the single-packet (HTTP/2) attack at the frame
# level. Absent → 'singlepacket' degrades to 'lastbyte' with a note (the rest of
# the engine, and MitMagick, is unaffected).
try:
    import h2.connection as _h2_connection
    import h2.config as _h2_config
    H2_AVAILABLE = True
except Exception:
    dbg_warn('h2 library unavailable; single-packet degrades to last-byte',
             cat='race')
    H2_AVAILABLE = False

# A bounded ceiling on concurrent sockets, so a huge batch can't exhaust FDs.
_RACE_MAX_CONNS = 256


# ── wire preparation (shared by every mode) ──────────────────────────────────
def _race_prepare(raw, base_url, csrf=None):
    """Turn ONE fully-substituted raw request into the pieces the socket modes
    need, applying the same header/CSRF logic as helpers.send_raw_request so a
    race send is consistent with a normal Fuzzer send:
        (method, url, scheme, host, port, headers_dict, body_bytes)
    or None when the request line can't be parsed.

    Custom "Add Headers" are merged in; a stale anti-CSRF token in the body is
    refreshed from its source page when `csrf` is given; Host and Content-Length
    are recomputed per connection, so they're dropped here. `headers_dict`
    preserves the caller's header order (a dict, 3.7+ ordered)."""
    parsed = parse_raw_request(raw, base_url)
    if not parsed:
        dbg_warn('race prepare: unparseable raw request', cat='race',
                 raw_len=len(raw or ''))
        return None
    method, url, headers, body = parsed

    # Anti-CSRF auto-refresh — mirrors send_raw_request: pull a fresh token from
    # the source page and swap it into the body when the body carries one.
    if csrf and body:
        fields = csrf.get('fields') or []
        if csrf_body_has_token(body, fields):
            src = (csrf.get('source_url')
                   or next((v for k, v in headers.items()
                            if k.lower() == 'referer'), '') or url)
            fresh = helper._fetch_csrf_tokens(src, fields, headers)
            if fresh:
                dbg('race prepare: refreshed anti-csrf token in body',
                    cat='race', fields_n=len(fields))
                body = csrf_refresh_body(body, fresh)

    # Recompute Host / Content-Length per connection; keep everything else. Then
    # merge the user's "Add Headers" (case-insensitive override) exactly as the
    # normal send path does.
    headers = {k: v for k, v in headers.items()
               if k.lower() not in ('host', 'content-length')}
    apply_anon(headers)                         # anonymise UA/client hints when ON
    inject_custom_headers(headers)
    inject_replace_headers(headers)
    apply_force_fresh(headers)

    pu = urlparse(url)
    scheme = (pu.scheme or 'https').lower()
    try:
        host, port = pu.hostname, pu.port
    except ValueError:
        dbg_warn('race prepare: malformed authority in url', cat='race')
        return None             # malformed authority (e.g. a non-numeric port)
    if not host:
        # Fall back to the Host header's authority, then the base URL's.
        hv = next((v for k, v in headers.items() if k.lower() == 'host'), '')
        hb = urlparse(base_url) if base_url else None
        netloc = hv or (hb.netloc if hb else '')
        if ':' in netloc:
            host, _, pstr = netloc.rpartition(':')
            try:
                port = int(pstr)
            except ValueError:
                host, port = netloc, None
        else:
            host = netloc or ''
    if not host:
        dbg_warn('race prepare: no host could be resolved', cat='race',
                 scheme=scheme)
        return None
    if port is None:
        port = 443 if scheme == 'https' else 80
    body_bytes = body_from_text(body, False, headers) if body else b''
    dbg('race prepared request', cat='race', method=method, scheme=scheme,
        host=host, port=port, header_count=len(headers),
        body_len=len(body_bytes))
    return method, url, scheme, host, port, headers, body_bytes


def _authority(host, port, scheme):
    """The Host / :authority value — omit the port when it's the scheme default."""
    if (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80):
        return host
    return f'{host}:{port}'


def _http1_head_bytes(method, path, host, port, scheme, headers, body_len):
    """Build the HTTP/1.1 request head (request line + headers + blank line) as
    bytes, with a recomputed Host and Content-Length (the latter only when there
    is a body). Connection: close keeps each race socket single-shot."""
    lines = [f'{method} {path} HTTP/1.1',
             f'Host: {_authority(host, port, scheme)}']
    have_cl = any(k.lower() == 'content-length' for k in headers)
    for k, v in headers.items():
        if k.lower() == 'host':
            continue
        lines.append(f'{k}: {v}')
    if body_len and not have_cl:
        lines.append(f'Content-Length: {body_len}')
    lines.append('Connection: close')
    lines.append('')
    lines.append('')
    return '\r\n'.join(lines).encode('latin-1', 'replace')


def _req_path(url):
    """The origin-form path+query for a request line, from a full URL."""
    pu = urlparse(url)
    return (pu.path or '/') + (('?' + pu.query) if pu.query else '')


# ── HTTP/1.1 response reader (minimal, race-sufficient) ──────────────────────
def _read_http1_response(sock, timeout):
    """Read one full HTTP/1.1 response from `sock` and return
    (status, reason, header_pairs, body_bytes), or None on failure. Handles
    Content-Length, chunked transfer-encoding, and read-until-close."""
    sock.settimeout(timeout)
    buf = b''
    try:
        while b'\r\n\r\n' not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 8 * 1024 * 1024:
                break
    except Exception:
        dbg_exc('race: reading http1 response head', cat='race')
        if not buf:
            return None
    if b'\r\n\r\n' not in buf:
        return None
    head, rest = buf.split(b'\r\n\r\n', 1)
    head_lines = head.split(b'\r\n')
    try:
        parts = head_lines[0].decode('latin-1').split(' ', 2)
        status = int(parts[1])
        reason = parts[2] if len(parts) > 2 else ''
    except Exception:
        dbg_exc('race: parsing http1 status line', cat='race')
        return None
    pairs = []
    for ln in head_lines[1:]:
        if b':' in ln:
            k, v = ln.split(b':', 1)
            pairs.append((k.decode('latin-1').strip(),
                          v.decode('latin-1').strip()))
    hl = {k.lower(): v for k, v in pairs}

    body = rest
    try:
        if hl.get('transfer-encoding', '').lower().find('chunked') != -1:
            body = _read_chunked(sock, rest, timeout)
        elif 'content-length' in hl:
            need = int(hl['content-length'])
            while len(body) < need:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
            body = body[:need]
        else:
            # No length and not chunked → read until the server closes.
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
    except Exception:
        dbg_exc('race: reading http1 response body', cat='race',
                body_len=len(body))
    return status, reason, pairs, body


def _read_chunked(sock, rest, timeout):
    """Decode a chunked body, continuing to read from `sock` as needed."""
    out = b''
    buf = rest
    while True:
        while b'\r\n' not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            buf += chunk
        size_line, buf = buf.split(b'\r\n', 1)
        try:
            size = int(size_line.split(b';', 1)[0].strip(), 16)
        except ValueError as e:
            dbg_warn('race: bad chunk size line', cat='race', err=e)
            return out
        if size == 0:
            break
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        out += buf[:size]
        buf = buf[size + 2:]
    return out


# ── requests.Response assembly (so the Fuzzer/history consume it unchanged) ──
def _build_response(url, status, reason, header_pairs, body_bytes, elapsed_ms):
    """Assemble a requests.Response from parsed parts so every downstream reader
    (.status_code / .text / .content / .headers, response_time_ms, record_history,
    media_record_fields) works exactly as with a real send."""
    r = requests.Response()
    r.status_code = status
    r.reason = reason or ''
    r.url = url
    r._content = body_bytes if body_bytes is not None else b''
    r.headers = requests.structures.CaseInsensitiveDict()
    for k, v in header_pairs:
        # Fold duplicate headers the way requests does (comma-join).
        if k in r.headers:
            r.headers[k] = r.headers[k] + ', ' + v
        else:
            r.headers[k] = v
    try:
        r.mm_time_ms = float(elapsed_ms)
    except Exception:
        dbg_exc('race: setting response timing', cat='race')
    return r


def _open_socket(scheme, host, port, timeout, server_hostname=None, alpn=None,
                 auth=None):
    """Open a TCP (and, for https, TLS) socket with TCP_NODELAY set, so the race
    modes control exactly when bytes hit the wire. `alpn` offers ALPN protocols
    (e.g. ['h2']); `auth` applies an mTLS client certificate when present.
    Returns the connected socket."""
    raw = _socket.create_connection((host, port), timeout=timeout)
    raw.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_NODELAY, 1)
    if scheme != 'https':
        return raw
    ctx = _ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    if alpn:
        try:
            ctx.set_alpn_protocols(alpn)
        except Exception:
            dbg_exc('race: set_alpn_protocols failed', cat='race', alpn=alpn)
    # mTLS client certificate (feature #8): the only transport-level auth that
    # fits a single-shot race. NTLM is multi-round-trip and can't be primed, so
    # it's not applied here (header-based auth is already in the raw request).
    if auth:
        akw = auth_requests_kwargs(auth)
        cert = akw.get('cert')
        try:
            if isinstance(cert, (tuple, list)):
                ctx.load_cert_chain(cert[0], cert[1] if len(cert) > 1 else None)
            elif cert:
                ctx.load_cert_chain(cert)
        except Exception:
            dbg_exc('race: mTLS client cert load failed', cat='race')
    tls = ctx.wrap_socket(raw, server_hostname=server_hostname or host)
    return tls


# ── mode 1: threadpool ───────────────────────────────────────────────────────
def _race_threadpool(prepared, timeout, auth, note=''):
    """Fire every prepared request on its own connection concurrently (bounded
    pool). Results returned in input order."""
    results = [None] * len(prepared)

    def one(i, p):
        method, url, scheme, host, port, headers, body = p
        t0 = _time.perf_counter()
        try:
            sock = _open_socket(scheme, host, port, timeout,
                                server_hostname=host, auth=auth)
        except Exception as e:
            dbg_exc('race threadpool: connect failed', cat='race', n=i,
                    host=host, port=port)
            return i, (None, f'[Race connect error: {e}]{note}')
        try:
            head = _http1_head_bytes(method, _req_path(url), host, port, scheme,
                                     headers, len(body))
            sock.sendall(head + body)
            resp = _read_http1_response(sock, timeout)
        except Exception as e:
            dbg_exc('race threadpool: send/read failed', cat='race', n=i,
                    host=host, port=port)
            return i, (None, f'[Race send error: {e}]{note}')
        finally:
            try:
                sock.close()
            except Exception:
                dbg_exc('race threadpool: socket close', cat='race', n=i)
        if resp is None:
            dbg_warn('race threadpool: no response', cat='race', n=i, host=host)
            return i, (None, f'[Race: no response]{note}')
        status, reason, pairs, body_b = resp
        ms = (_time.perf_counter() - t0) * 1000.0
        r = _build_response(url, status, reason, pairs, body_b, ms)
        dbg('race threadpool: response', cat='race', n=i, status=status,
            body_len=len(body_b), elapsed_ms=round(ms, 1))
        return i, (r, format_raw_response(r) + note)

    workers = max(1, min(len(prepared), _RACE_MAX_CONNS))
    ok = 0
    with dbg_timer('race threadpool batch', cat='race', n=len(prepared),
                   workers=workers):
        with _ThreadPoolExecutor(max_workers=workers) as ex:
            for i, out in ex.map(lambda a: one(*a), list(enumerate(prepared))):
                results[i] = out
                if out[0] is not None:
                    ok += 1
    dbg_ok('race threadpool batch complete', cat='race', n=len(prepared),
           ok=ok, failed=len(prepared) - ok)
    return results


# ── mode 2: lastbyte (HTTP/1.1 last-byte synchronization) ────────────────────
def _race_lastbyte(prepared, timeout, auth, note=''):
    """Open one socket per request, send each request except its final byte,
    barrier-wait until ALL are primed, then release every final byte at once so
    the server completes them near-simultaneously."""
    n = len(prepared)
    results = [None] * n
    # The gate opens once every connection has sent all-but-the-last byte.
    primed = _threading.Barrier(n + 1)
    go = _threading.Event()
    send_ts = [None] * n        # when each final byte was written (diagnostics)

    def one(i, p):
        method, url, scheme, host, port, headers, body = p
        t0 = _time.perf_counter()
        try:
            sock = _open_socket(scheme, host, port, timeout,
                                server_hostname=host, auth=auth)
            payload = _http1_head_bytes(method, _req_path(url), host, port,
                                        scheme, headers, len(body)) + body
            # Everything except the final byte goes now; the last byte is held.
            head, last = payload[:-1], payload[-1:]
            sock.sendall(head)
            dbg('race lastbyte: primed', cat='race', n=i, host=host,
                primed_len=len(head))
        except Exception as e:
            dbg_exc('race lastbyte: prime failed', cat='race', n=i, host=host,
                    port=port)
            try:
                primed.wait(timeout=timeout)
            except Exception:
                dbg_exc('race lastbyte: barrier wait after prime failure',
                        cat='race', n=i)
            results[i] = (None, f'[Race prime error: {e}]{note}')
            return
        # Signal primed, then wait for the synchronized release.
        try:
            primed.wait(timeout=max(timeout, 5.0))
        except Exception:
            dbg_exc('race lastbyte: prime barrier wait', cat='race', n=i)
        go.wait(timeout=max(timeout, 5.0))
        try:
            send_ts[i] = _time.perf_counter()
            sock.sendall(last)
            resp = _read_http1_response(sock, timeout)
        except Exception as e:
            dbg_exc('race lastbyte: release/read failed', cat='race', n=i,
                    host=host)
            results[i] = (None, f'[Race release error: {e}]{note}')
            try:
                sock.close()
            except Exception:
                dbg_exc('race lastbyte: socket close after release error',
                        cat='race', n=i)
            return
        try:
            sock.close()
        except Exception:
            dbg_exc('race lastbyte: socket close', cat='race', n=i)
        if resp is None:
            dbg_warn('race lastbyte: no response', cat='race', n=i, host=host)
            results[i] = (None, f'[Race: no response]{note}')
            return
        status, reason, pairs, body_b = resp
        ms = (_time.perf_counter() - t0) * 1000.0
        r = _build_response(url, status, reason, pairs, body_b, ms)
        dbg('race lastbyte: response', cat='race', n=i, status=status,
            body_len=len(body_b), elapsed_ms=round(ms, 1))
        results[i] = (r, format_raw_response(r) + note)

    dbg_info('race lastbyte: launching', cat='race', n=n,
             timeout=round(timeout, 1))
    t_batch = _time.perf_counter()
    threads = [_threading.Thread(target=one, args=(i, p), daemon=True)
               for i, p in enumerate(prepared)]
    for t in threads:
        t.start()
    # Wait for every connection to prime (or time out), then fire the gate.
    try:
        primed.wait(timeout=max(timeout, 5.0) * 2)
        dbg('race lastbyte: sync barrier reached, releasing', cat='race', n=n)
    except _threading.BrokenBarrierError:
        dbg_warn('race lastbyte: sync barrier broken (a conn failed to prime)',
                 cat='race', n=n)
    except Exception:
        dbg_exc('race lastbyte: barrier wait', cat='race', n=n)
    go.set()
    for t in threads:
        t.join(timeout=max(timeout, 5.0) * 2)
    # Any thread that never recorded a result (timed out) gets a placeholder.
    timed_out = 0
    for i in range(n):
        if results[i] is None:
            timed_out += 1
            results[i] = (None, f'[Race: timed out]{note}')
    ms = (_time.perf_counter() - t_batch) * 1000.0
    ok = sum(1 for r in results if r[0] is not None)
    dbg_ok('race lastbyte batch complete', cat='race', n=n, ok=ok,
           timed_out=timed_out, elapsed_ms=round(ms, 1))
    return results


# ── mode 3: singlepacket (HTTP/2 single-packet attack) ───────────────────────
def _race_singlepacket(prepared, timeout, auth):
    """The real Turbo Intruder technique. Over one TLS socket (ALPN 'h2'):
      1. send every stream's HEADERS (end_stream=False), flushed to prime;
      2. for a request with a body, send all but its last byte as DATA;
      3. send every stream's FINAL frame (empty END_STREAM DATA, or the last
         body byte with END_STREAM) concatenated into ONE sock.sendall() — one
         TCP segment — so the server sees them arrive together.
    Falls back to lastbyte (noted in each result) when h2 is missing or the
    server doesn't negotiate 'h2'."""
    if not H2_AVAILABLE:
        dbg_warn('race singlepacket: h2 not installed, falling back to '
                 'last-byte', cat='race', n=len(prepared))
        return _race_lastbyte(
            prepared, timeout, auth,
            note='\n[single-packet unavailable: h2 not installed — '
                 'used last-byte sync instead]')

    # All requests in a single-packet attack must share one h2 connection, hence
    # one origin. Group by (scheme, host, port); a batch that spans origins is
    # sent per-origin (each its own single packet) and recombined in order.
    groups = {}
    for i, p in enumerate(prepared):
        key = (p[2], p[3], p[4])
        groups.setdefault(key, []).append(i)

    results = [None] * len(prepared)
    dbg_info('race singlepacket: launching', cat='race', n=len(prepared),
             origins=len(groups))
    for (scheme, host, port), idxs in groups.items():
        if scheme != 'https':
            # h2 cleartext (h2c) isn't negotiated here; fall back for this origin.
            dbg_warn('race singlepacket: non-https origin, last-byte fallback',
                     cat='race', host=host, port=port, n=len(idxs))
            sub = _race_lastbyte(
                [prepared[i] for i in idxs], timeout, auth,
                note='\n[single-packet needs HTTPS/h2 — used last-byte sync]')
            for j, i in enumerate(idxs):
                results[i] = sub[j]
            continue
        try:
            sock = _open_socket(scheme, host, port, timeout,
                                server_hostname=host, alpn=['h2'], auth=auth)
        except Exception as e:
            dbg_exc('race singlepacket: connect failed', cat='race', host=host,
                    port=port, n=len(idxs))
            for i in idxs:
                results[i] = (None, f'[Race connect error: {e}]')
            continue
        negotiated = None
        try:
            negotiated = sock.selected_alpn_protocol()
        except Exception:
            dbg_exc('race singlepacket: reading negotiated alpn', cat='race',
                    host=host)
        if negotiated != 'h2':
            dbg_warn('race singlepacket: server did not negotiate h2, '
                     'last-byte fallback', cat='race', host=host,
                     alpn=negotiated, n=len(idxs))
            try:
                sock.close()
            except Exception:
                dbg_exc('race singlepacket: socket close before fallback',
                        cat='race', host=host)
            sub = _race_lastbyte(
                [prepared[i] for i in idxs], timeout, auth,
                note='\n[server did not negotiate h2 (ALPN=%r) — '
                     'used last-byte sync]' % negotiated)
            for j, i in enumerate(idxs):
                results[i] = sub[j]
            continue
        try:
            dbg('race singlepacket: h2 negotiated, sending packet', cat='race',
                host=host, n=len(idxs))
            sub = _singlepacket_h2(sock, [prepared[i] for i in idxs], timeout)
        except Exception as e:
            dbg_exc('race singlepacket: h2 attack failed', cat='race',
                    host=host, n=len(idxs))
            sub = [(None, f'[Race h2 error: {e}]') for _ in idxs]
        finally:
            try:
                sock.close()
            except Exception:
                dbg_exc('race singlepacket: socket close', cat='race',
                        host=host)
        for j, i in enumerate(idxs):
            results[i] = sub[j]
    ok = sum(1 for r in results if r is not None and r[0] is not None)
    dbg_ok('race singlepacket batch complete', cat='race', n=len(prepared),
           ok=ok, failed=len(prepared) - ok)
    return results


def _singlepacket_h2(sock, prepared, timeout):
    """Drive the single-packet attack on one negotiated-h2 socket for `prepared`
    (all same origin). Returns results in order."""
    conn = _h2_connection.H2Connection(
        config=_h2_config.H2Configuration(client_side=True))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())

    t0 = _time.perf_counter()
    stream_ids = []
    finals = []                 # (stream_id, last_byte_or_empty)
    for method, url, scheme, host, port, headers, body in prepared:
        sid = conn.get_next_available_stream_id()
        stream_ids.append(sid)
        h2_headers = [
            (':method', method),
            (':authority', _authority(host, port, scheme)),
            (':scheme', scheme),
            (':path', _req_path(url)),
        ]
        for k, v in headers.items():
            lk = k.lower()
            if lk in ('host', 'connection', 'proxy-connection', 'keep-alive',
                      'transfer-encoding', 'upgrade', 'content-length'):
                continue
            h2_headers.append((lk, v))
        # HEADERS now (prime); hold END_STREAM for the synchronized release.
        conn.send_headers(sid, h2_headers, end_stream=False)
        if body:
            # Send all but the last byte as DATA; the last byte carries
            # END_STREAM in the release packet.
            if len(body) > 1:
                conn.send_data(sid, body[:-1], end_stream=False)
            finals.append((sid, body[-1:]))
        else:
            finals.append((sid, b''))
    # Flush the primed HEADERS/DATA — this is NOT the race; it wakes the server's
    # per-stream handlers so only the END_STREAM arrival decides ordering.
    primed = conn.data_to_send()
    if primed:
        sock.sendall(primed)
    dbg('race h2: primed headers/data', cat='race', streams=len(stream_ids),
        primed_len=len(primed or b''))

    # Build every stream's END_STREAM frame WITHOUT flushing between them, so
    # they coalesce into one write (one TCP segment under TCP_NODELAY).
    for sid, last in finals:
        conn.send_data(sid, last, end_stream=True)
    packet = conn.data_to_send()
    sock.sendall(packet)          # ← the single packet
    dbg_info('race h2: single packet sent', cat='race', streams=len(stream_ids),
             packet_len=len(packet))

    # Collect responses per stream.
    status = {sid: None for sid in stream_ids}
    reason = {sid: '' for sid in stream_ids}
    hdrs = {sid: [] for sid in stream_ids}
    bodies = {sid: b'' for sid in stream_ids}
    done = set()
    sock.settimeout(timeout)
    try:
        while len(done) < len(stream_ids):
            data = sock.recv(65536)
            if not data:
                break
            for ev in conn.receive_data(data):
                sid = getattr(ev, 'stream_id', None)
                name = type(ev).__name__
                if name == 'ResponseReceived' and sid in status:
                    for k, v in ev.headers:
                        k = k.decode() if isinstance(k, bytes) else k
                        v = v.decode() if isinstance(v, bytes) else v
                        if k == ':status':
                            try:
                                status[sid] = int(v)
                            except ValueError:
                                pass
                        elif not k.startswith(':'):
                            hdrs[sid].append((k, v))
                elif name == 'DataReceived' and sid in bodies:
                    bodies[sid] += ev.data
                    try:
                        conn.acknowledge_received_data(
                            ev.flow_controlled_length, sid)
                    except Exception:
                        dbg_exc('race h2: acknowledge_received_data',
                                cat='race', sid=sid)
                elif name == 'StreamEnded' and sid in status:
                    done.add(sid)
            out = conn.data_to_send()
            if out:
                sock.sendall(out)
    except Exception:
        dbg_exc('race h2: receive loop', cat='race', done=len(done),
                streams=len(stream_ids))
    ms = (_time.perf_counter() - t0) * 1000.0
    dbg('race h2: responses collected', cat='race', done=len(done),
        streams=len(stream_ids), elapsed_ms=round(ms, 1))

    out = []
    for k, (method, url, *_rest) in zip(stream_ids, prepared):
        if status[k] is None:
            dbg_warn('race h2: no response on stream', cat='race', sid=k)
            out.append((None, '[Race h2: no response on stream %d]' % k))
            continue
        r = _build_response(url, status[k], reason[k], hdrs[k], bodies[k], ms)
        out.append((r, format_raw_response(r)))
    return out


# ── public entry point ───────────────────────────────────────────────────────
def send_parallel(reqs, base_url, mode, timeout=15.0, csrf=None, auth=None,
                  follow_redirects=False):
    """Send `reqs` (fully-substituted raw HTTP request strings) concurrently and
    return list[(response_or_None, raw_text)] in the SAME order.

    `mode` ∈ {'threadpool', 'lastbyte', 'singlepacket'}. `csrf` / `auth` /
    custom "Add Headers" are applied as in helpers.send_raw_request.

    `follow_redirects` is accepted for signature parity but NOT honoured: a race
    captures each request's immediate response — following a 3xx would send a
    second, un-raced request and hide the signal. Redirects therefore appear
    as-is (3xx responses). The caller that wants to follow a hit can replay it in
    the Repeater.

    An empty `reqs` returns []. An unparseable request yields (None, '[…]') in
    its slot; the rest still run."""
    reqs = list(reqs or [])
    if not reqs:
        dbg_warn('send_parallel: empty request list, nothing to do', cat='race')
        return []
    mode = (mode or 'threadpool').lower()
    dbg_info('send_parallel: starting race', cat='race', mode=mode,
             count=len(reqs), timeout=round(timeout, 1),
             has_csrf=bool(csrf), has_auth=bool(auth))

    prepared = []
    bad = {}            # index → error tuple, for requests that won't parse
    for i, raw in enumerate(reqs):
        p = _race_prepare(raw, base_url, csrf=csrf)
        if p is None:
            bad[i] = (None, '[Could not parse request — first line must be: '
                            'METHOD path HTTP/1.1]')
            prepared.append(None)
        else:
            prepared.append(p)

    live_idx = [i for i in range(len(reqs)) if prepared[i] is not None]
    live = [prepared[i] for i in live_idx]

    if not live:
        dbg_warn('send_parallel: no parseable requests', cat='race',
                 bad=len(bad))
        return [bad.get(i) for i in range(len(reqs))]
    if bad:
        dbg_warn('send_parallel: some requests unparseable', cat='race',
                 bad=len(bad), live=len(live))

    if mode == 'singlepacket':
        sub = _race_singlepacket(live, timeout, auth)
    elif mode == 'lastbyte':
        sub = _race_lastbyte(live, timeout, auth)
    else:
        sub = _race_threadpool(live, timeout, auth)

    # Re-interleave live results with the unparseable placeholders, in order.
    out = [None] * len(reqs)
    for j, i in enumerate(live_idx):
        out[i] = sub[j]
    for i, err in bad.items():
        out[i] = err
    return out
