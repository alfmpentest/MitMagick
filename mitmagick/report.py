# ── mitmagick/report.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, json,
# datetime, _html, …) are already defined when this runs; this file is NOT meant
# to import standalone.

# ─────────────────────────────────────────────
# Reports — turn the current scan (graph nodes + proxy history + technology
# fingerprints) into a formatted, shareable document. Four formats, NO new deps:
# HTML, Markdown, and XML / JSON (stdlib only).
#
# The exporters are PURE: each takes a normalised `report` dict (see
# report_build) and returns a string — no Tk, no I/O, deterministic for a given
# input — so QA can snapshot-test them via `import mitmagick`. The Report dialog
# (dialogs.py) is a thin wrapper: it collects live state with
# report_collect_from_app(), then calls render_report() and writes the file.
# ─────────────────────────────────────────────

import xml.etree.ElementTree as _ET
from xml.dom import minidom as _minidom

REPORT_FORMATS = (
    ('html',     'HTML (.html)'),
    ('markdown', 'Markdown (.md)'),
    ('xml',      'XML (.xml)'),
    ('json',     'JSON (.json)'),
)
# File extension per format key (used by the dialog's Save As default).
REPORT_EXT = {'html': '.html', 'markdown': '.md', 'xml': '.xml', 'json': '.json'}


# ── normalisation ───────────────────────────────────────────────────
def _as_node_dict(n):
    """Accept a SiteNode (has .to_dict) or an already-plain dict; return a dict."""
    if hasattr(n, 'to_dict'):
        try:
            return n.to_dict()
        except Exception:
            dbg_exc('node to_dict failed', cat='report')
    return dict(n) if isinstance(n, dict) else {}


def _node_url(nd):
    """The URL a node row shows: the real request URL, method-prefixed for a
    non-GET — never the graph key (a proxied POST is keyed 'url [POST]')."""
    req = nd.get('request') or {}
    url = req.get('url') or nd.get('url') or ''
    method = (req.get('method') or '').upper()
    return f'{method} {url}' if method and method != 'GET' else url


def _node_status(nd):
    """The status code of a node dict (top-level or under 'response'), or None."""
    st = nd.get('status_code')
    if st is None:
        st = (nd.get('response') or {}).get('status')
    return st


def _status_class(st):
    """'2xx'…'5xx' bucket for a status code, or 'other' (None/0/non-numeric)."""
    try:
        return '%dxx' % (int(st) // 100)
    except (TypeError, ValueError):
        return 'other'


def report_build(meta=None, nodes=None, history=None, fingerprints=None):
    """PURE: assemble the normalised `report` dict the exporters consume.

    - meta: dict (title, target, generated, tool); missing keys are filled with
      sensible defaults (generated defaults to now() ONLY if absent — pass it for
      deterministic snapshots).
    - nodes: iterable of SiteNode or node dicts.
    - history: iterable of history record dicts (may carry tags/note/flag).
    - fingerprints: a {target: text} dict, a {target: {'fp': text}} cache (the
      app's fingerprint_cache shape), or an iterable of {'target','text'} dicts.

    Also computes a deterministic `summary` (counts). Input order is preserved."""
    meta = dict(meta or {})
    meta.setdefault('tool', 'MitMagick')
    meta.setdefault('title', 'MitMagick reconnaissance report')
    meta.setdefault('target', '')
    if 'generated' not in meta:
        meta['generated'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    node_dicts = [_as_node_dict(n) for n in (nodes or [])]

    hist = []
    for r in (history or []):
        rec = dict(r)
        rec.setdefault('tags', rec.get('tags') or [])
        rec.setdefault('note', rec.get('note') or '')
        rec.setdefault('flag', rec.get('flag') or '')
        hist.append(rec)

    fps = []
    if isinstance(fingerprints, dict):
        for target, val in fingerprints.items():
            text = val.get('fp', '') if isinstance(val, dict) else (val or '')
            fps.append({'target': target, 'text': text})
    else:
        for item in (fingerprints or []):
            if isinstance(item, dict):
                fps.append({'target': item.get('target', ''),
                            'text': item.get('text', '')})

    by_type, by_status = {}, {}
    flagged = 0
    for nd in node_dicts:
        by_type[nd.get('node_type', 'page') or 'page'] = \
            by_type.get(nd.get('node_type', 'page') or 'page', 0) + 1
        cls = _status_class(_node_status(nd))
        by_status[cls] = by_status.get(cls, 0) + 1
    for rec in hist:
        if rec.get('flag'):
            flagged += 1

    summary = {
        'node_count': len(node_dicts),
        'history_count': len(hist),
        'fingerprint_count': len(fps),
        'flagged_count': flagged,
        'by_type': by_type,
        'by_status': by_status,
    }
    dbg_info('report built', cat='report', nodes=len(node_dicts),
             history=len(hist), fingerprints=len(fps), flagged=flagged)
    return {'meta': meta, 'summary': summary, 'nodes': node_dicts,
            'history': hist, 'fingerprints': fps}


# ── HTML ─────────────────────────────────────────────────────────────
def _h(s):
    """HTML-escape any value (stringified first)."""
    return _html.escape('' if s is None else str(s), quote=True)


_HTML_CSS = """
body{font:13px/1.45 'Segoe UI',Tahoma,sans-serif;color:#111;background:#f4f4f4;margin:0}
.wrap{max-width:1000px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px;border-bottom:2px solid #000080;padding-bottom:3px;color:#000080}
.meta{color:#555;font-size:12px;margin-bottom:16px}
table{border-collapse:collapse;width:100%;background:#fff;margin:6px 0 2px;font-size:12px}
th,td{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#000080;color:#fff;font-weight:600}
tr:nth-child(even) td{background:#fafafa}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:8px 0}
.card{background:#fff;border:1px solid #ccc;border-radius:4px;padding:8px 14px;min-width:92px}
.card .n{font-size:20px;font-weight:700;color:#000080}.card .l{font-size:11px;color:#666}
.s2xx{color:#2e7d32}.s3xx{color:#b8860b}.s4xx,.s5xx{color:#b71c1c}
.flag{display:inline-block;width:10px;height:10px;border-radius:50%;vertical-align:middle}
pre{white-space:pre-wrap;background:#fff;border:1px solid #ccc;padding:8px;font:12px/1.4 'Courier New',monospace;margin:4px 0}
.muted{color:#888}
"""
_FLAG_RGB = {'red': '#b71c1c', 'orange': '#e67e22', 'yellow': '#f1c40f',
             'green': '#2e7d32', 'blue': '#4a9eff', 'purple': '#9b59b6'}


def report_to_html(report):
    """PURE: render `report` (from report_build) as a standalone HTML document."""
    m, s = report['meta'], report['summary']
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<title>%s</title><style>%s</style></head><body><div class="wrap">'
           % (_h(m.get('title')), _HTML_CSS)]
    out.append('<h1>%s</h1>' % _h(m.get('title')))
    out.append('<div class="meta">Tool: %s &nbsp;·&nbsp; Target: %s '
               '&nbsp;·&nbsp; Generated: %s</div>'
               % (_h(m.get('tool')), _h(m.get('target') or '—'),
                  _h(m.get('generated'))))

    # summary cards
    out.append('<h2>Summary</h2><div class="cards">')
    for label, key in (('Nodes', 'node_count'), ('History', 'history_count'),
                       ('Fingerprints', 'fingerprint_count'),
                       ('Flagged', 'flagged_count')):
        out.append('<div class="card"><div class="n">%d</div>'
                   '<div class="l">%s</div></div>' % (s[key], label))
    out.append('</div>')
    if s['by_type']:
        out.append('<p class="muted">By type: ' + ', '.join(
            '%s&nbsp;%d' % (_h(k), v) for k, v in sorted(s['by_type'].items()))
            + '</p>')
    if s['by_status']:
        out.append('<p class="muted">By status: ' + ', '.join(
            '%s&nbsp;%d' % (_h(k), v) for k, v in sorted(s['by_status'].items()))
            + '</p>')

    # nodes
    out.append('<h2>Discovered nodes (%d)</h2>' % s['node_count'])
    if report['nodes']:
        out.append('<table><tr><th>#</th><th>Type</th><th>Status</th>'
                   '<th>URL</th><th>Title</th></tr>')
        for i, nd in enumerate(report['nodes'], 1):
            st = _node_status(nd)
            out.append('<tr><td>%d</td><td>%s</td><td class="%s">%s</td>'
                       '<td>%s</td><td>%s</td></tr>'
                       % (i, _h(nd.get('node_type')),
                          's' + _status_class(st), _h(st if st is not None else '—'),
                          _h(_node_url(nd)), _h(nd.get('title'))))
        out.append('</table>')
    else:
        out.append('<p class="muted">No nodes.</p>')

    # history
    out.append('<h2>Proxy history (%d)</h2>' % s['history_count'])
    if report['history']:
        out.append('<table><tr><th>#</th><th>Flag</th><th>Method</th>'
                   '<th>Status</th><th>URL</th><th>Note / tags</th></tr>')
        for i, rec in enumerate(report['history'], 1):
            flag = rec.get('flag') or ''
            dot = ('<span class="flag" style="background:%s"></span>'
                   % _FLAG_RGB[flag]) if flag in _FLAG_RGB else ''
            tags = ' '.join(rec.get('tags') or [])
            note = rec.get('note') or ''
            notetags = _h((note + ('  [' + tags + ']' if tags else '')).strip())
            out.append('<tr><td>%s</td><td>%s</td><td>%s</td>'
                       '<td class="%s">%s</td><td>%s</td><td>%s</td></tr>'
                       % (_h(rec.get('id', i)), dot, _h(rec.get('method')),
                          's' + _status_class(rec.get('status')),
                          _h(rec.get('status') if rec.get('status') is not None else '—'),
                          _h(rec.get('url')), notetags))
        out.append('</table>')
    else:
        out.append('<p class="muted">No history.</p>')

    # fingerprints
    out.append('<h2>Technology fingerprints (%d)</h2>' % s['fingerprint_count'])
    for fp in report['fingerprints']:
        out.append('<h3>%s</h3><pre>%s</pre>'
                   % (_h(fp.get('target') or '—'), _h(fp.get('text'))))
    if not report['fingerprints']:
        out.append('<p class="muted">No fingerprints.</p>')

    out.append('</div></body></html>')
    return '\n'.join(out)


# ── Markdown ─────────────────────────────────────────────────────────
def _md_cell(s):
    """Escape a value for a Markdown table cell (pipes/newlines)."""
    return ('' if s is None else str(s)).replace('|', '\\|').replace('\n', ' ')


def report_to_markdown(report):
    """PURE: render `report` as a Markdown document."""
    m, s = report['meta'], report['summary']
    L = ['# %s' % (m.get('title') or 'Report'), '',
         '- **Tool:** %s' % m.get('tool'),
         '- **Target:** %s' % (m.get('target') or '—'),
         '- **Generated:** %s' % m.get('generated'), '',
         '## Summary', '',
         '| Nodes | History | Fingerprints | Flagged |',
         '|------:|--------:|-------------:|--------:|',
         '| %d | %d | %d | %d |' % (s['node_count'], s['history_count'],
                                    s['fingerprint_count'], s['flagged_count']),
         '']
    if s['by_type']:
        L.append('By type: ' + ', '.join('`%s` %d' % (k, v)
                 for k, v in sorted(s['by_type'].items())) + '\n')
    if s['by_status']:
        L.append('By status: ' + ', '.join('`%s` %d' % (k, v)
                 for k, v in sorted(s['by_status'].items())) + '\n')

    L += ['## Discovered nodes (%d)' % s['node_count'], '']
    if report['nodes']:
        L += ['| # | Type | Status | URL | Title |',
              '|--:|------|-------|-----|-------|']
        for i, nd in enumerate(report['nodes'], 1):
            st = _node_status(nd)
            L.append('| %d | %s | %s | %s | %s |' % (
                i, _md_cell(nd.get('node_type')),
                _md_cell(st if st is not None else '—'),
                _md_cell(_node_url(nd)), _md_cell(nd.get('title'))))
        L.append('')
    else:
        L += ['_No nodes._', '']

    L += ['## Proxy history (%d)' % s['history_count'], '']
    if report['history']:
        L += ['| # | Flag | Method | Status | URL | Note / tags |',
              '|--:|------|--------|-------|-----|-------------|']
        for i, rec in enumerate(report['history'], 1):
            tags = ' '.join(rec.get('tags') or [])
            note = (rec.get('note') or '') + (('  [' + tags + ']') if tags else '')
            L.append('| %s | %s | %s | %s | %s | %s |' % (
                _md_cell(rec.get('id', i)), _md_cell(rec.get('flag') or ''),
                _md_cell(rec.get('method')),
                _md_cell(rec.get('status') if rec.get('status') is not None else '—'),
                _md_cell(rec.get('url')), _md_cell(note.strip())))
        L.append('')
    else:
        L += ['_No history._', '']

    L += ['## Technology fingerprints (%d)' % s['fingerprint_count'], '']
    for fp in report['fingerprints']:
        L += ['### %s' % (fp.get('target') or '—'), '',
              '```', (fp.get('text') or '').rstrip(), '```', '']
    if not report['fingerprints']:
        L += ['_No fingerprints._', '']
    return '\n'.join(L)


# ── XML / JSON ───────────────────────────────────────────────────────
def report_to_json(report):
    """PURE: the normalised report as pretty JSON (deterministic)."""
    return json.dumps(report, indent=2, ensure_ascii=False, default=str,
                      sort_keys=False)


def _xml_sub(parent, tag, text=None, **attrs):
    e = _ET.SubElement(parent, tag, {k: str(v) for k, v in attrs.items()})
    if text is not None:
        e.text = str(text)
    return e


def report_to_xml(report):
    """PURE: render `report` as a well-formed, pretty-printed XML document.
    ElementTree escapes all text/attributes, so hostile values are safe."""
    m, s = report['meta'], report['summary']
    root = _ET.Element('mitmagickReport')
    meta = _ET.SubElement(root, 'meta')
    for k in ('title', 'tool', 'target', 'generated'):
        _xml_sub(meta, k, m.get(k, ''))

    summ = _ET.SubElement(root, 'summary')
    for k in ('node_count', 'history_count', 'fingerprint_count',
              'flagged_count'):
        _xml_sub(summ, k, s[k])
    bt = _ET.SubElement(summ, 'byType')
    for k, v in sorted(s['by_type'].items()):
        _xml_sub(bt, 'type', v, name=k)
    bs = _ET.SubElement(summ, 'byStatus')
    for k, v in sorted(s['by_status'].items()):
        _xml_sub(bs, 'status', v, **{'class': k})

    nodes = _ET.SubElement(root, 'nodes', count=str(s['node_count']))
    for nd in report['nodes']:
        st = _node_status(nd)
        n = _ET.SubElement(nodes, 'node', type=str(nd.get('node_type', '')),
                           status=('' if st is None else str(st)))
        _xml_sub(n, 'url', _node_url(nd))
        _xml_sub(n, 'title', nd.get('title', ''))

    hist = _ET.SubElement(root, 'history', count=str(s['history_count']))
    for rec in report['history']:
        h = _ET.SubElement(hist, 'entry',
                           id=str(rec.get('id', '')),
                           method=str(rec.get('method', '')),
                           status=('' if rec.get('status') is None
                                   else str(rec.get('status'))),
                           flag=str(rec.get('flag') or ''))
        _xml_sub(h, 'url', rec.get('url', ''))
        if rec.get('note'):
            _xml_sub(h, 'note', rec.get('note'))
        for t in (rec.get('tags') or []):
            _xml_sub(h, 'tag', t)

    fps = _ET.SubElement(root, 'fingerprints',
                         count=str(s['fingerprint_count']))
    for fp in report['fingerprints']:
        f = _ET.SubElement(fps, 'fingerprint', target=str(fp.get('target', '')))
        f.text = fp.get('text', '')

    rough = _ET.tostring(root, encoding='unicode')
    return _minidom.parseString(rough).toprettyxml(indent='  ')


# ── dispatch + app collector ─────────────────────────────────────────
_RENDERERS = {
    'html': report_to_html, 'markdown': report_to_markdown,
    'xml': report_to_xml, 'json': report_to_json,
}


def render_report(report, fmt):
    """PURE: render `report` in `fmt` ∈ ('html','markdown','xml','json')."""
    dbg_info('render report', cat='report', fmt=fmt)
    try:
        out = _RENDERERS[fmt](report)
    except KeyError:
        dbg_warn('unknown report format', cat='report', fmt=fmt)
        raise ValueError('unknown report format: %r' % (fmt,))
    dbg_ok('report rendered', cat='report', fmt=fmt, size=len(out))
    return out


def report_collect_from_app(app, meta=None):
    """Thin, defensive glue (NOT pure): gather the live graph nodes, proxy
    history and fingerprint cache off `app` and build a report dict. Every pull
    is guarded so a partially-built app still yields a report."""
    nodes = []
    try:
        gp = getattr(app, 'graph_panel', None)
        raw = getattr(gp, 'nodes', None) if gp is not None else None
        if isinstance(raw, dict):
            nodes = list(raw.values())
        elif raw:
            nodes = list(raw)
        # A fuzz sweep's 404 guesses are not discoveries.
        nodes = [n for n in nodes if not getattr(n, 'probe_miss', False)]
    except Exception:
        dbg_exc('collecting graph nodes for report', cat='report')
        nodes = []

    history = []
    for attr in ('proxy_panel', 'proxy_controller', 'proxy'):
        obj = getattr(app, attr, None)
        h = getattr(obj, 'history', None) if obj is not None else None
        if h:
            history = list(h)
            break

    fingerprints = {}
    try:
        fingerprints = dict(getattr(app, 'fingerprint_cache', {}) or {})
    except Exception:
        dbg_exc('collecting fingerprint cache for report', cat='report')
        fingerprints = {}

    meta = dict(meta or {})
    if not meta.get('target'):
        if fingerprints:
            meta['target'] = next(iter(fingerprints))
        elif nodes:
            first = _as_node_dict(nodes[0])
            meta['target'] = ((first.get('request') or {}).get('url')
                              or first.get('url', ''))
    return report_build(meta, nodes, history, fingerprints)
