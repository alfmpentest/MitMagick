"""Possible Attack Surface — passive heuristics over ONE captured request /
response pair (a SiteNode). Nothing is sent: the request's inputs, how the
response treats them and what the response itself exposes are matched against
known patterns, and each match becomes a lead to test — never a confirmed
vulnerability.

Pure (no Tk). The Node Inspector's Overview lists `attack_surface(node)`, one
row per finding (`surface_row`).

The rules are a registry (`SURFACE_RULES`): each one names the OWASP WSTG
tests it covers, its CWE and the catalog it comes from (ZAP passive rules,
Bugcrowd HUNT, Gf-Patterns, gitleaks, retire.js, web security research). The coverage
target — every WSTG test that leaves a trace in one request/response pair —
and the sources are documented in docs/attack-surface-research.md;
`SURFACE_WSTG_OBSERVABLE` lists those tests, `SURFACE_WSTG_NOT_OBSERVABLE`
the ones one pair can never show (never claimed here)."""
import base64 as _as_b64
import json as _as_json
import math as _as_math
import re as _as_re
from urllib.parse import parse_qsl as _as_parse_qsl, urlparse as _as_urlparse

SURFACE_SEVERITIES = ('High', 'Medium', 'Low', 'Info')

# WSTG tests with a direct signal (Yes) or a hint (Partial) in one pair — see
# the coverage matrix in docs/attack-surface-research.md.
SURFACE_WSTG_OBSERVABLE = frozenset('''
INFO-02 INFO-03 INFO-04 INFO-05 INFO-06 INFO-08 INFO-09
CONF-01 CONF-02 CONF-03 CONF-04 CONF-05 CONF-06 CONF-08 CONF-09 CONF-10 CONF-11
CONF-12 CONF-13 CONF-14
IDNT-01 IDNT-02 IDNT-03 IDNT-04 IDNT-05
ATHN-01 ATHN-03 ATHN-04 ATHN-05 ATHN-06 ATHN-07 ATHN-08 ATHN-10 ATHN-11 ATHN-12
ATHN-13
ATHZ-01 ATHZ-02 ATHZ-03 ATHZ-04 ATHZ-05
SESS-01 SESS-02 SESS-03 SESS-04 SESS-05 SESS-06 SESS-07 SESS-09 SESS-10
INJT-01 INJT-02 INJT-03 INJT-04 INJT-05 INJT-06 INJT-07 INJT-08 INJT-09 INJT-10
INJT-11 INJT-12 INJT-14 INJT-15 INJT-16 INJT-17 INJT-18 INJT-19 INJT-20 INJT-21
INJT-22 INJT-23 INJT-24 INJT-25 INJT-26 INJT-27
ERRH-01 CRYP-02 CRYP-03 CRYP-04
BUSL-01 BUSL-02 BUSL-03 BUSL-06 BUSL-08 BUSL-09 BUSL-10
CLNT-01 CLNT-02 CLNT-03 CLNT-04 CLNT-05 CLNT-06 CLNT-07 CLNT-08 CLNT-09 CLNT-10
CLNT-11 CLNT-12 CLNT-13 CLNT-14 CLNT-15 CLNT-16 CLNT-17 CLNT-18
APIT-01 APIT-02 APIT-03 APIT-04 APIT-05 APIT-06 APIT-07 APIT-09 APIT-10 APIT-99
WASM-01 WASM-02 WASM-03
'''.split())
SURFACE_WSTG_NOT_OBSERVABLE = frozenset('''
INFO-01 INFO-07 CONF-07 ATHN-02 ATHN-09 SESS-08 SESS-11 INJT-13 CRYP-01
BUSL-04 BUSL-05 BUSL-07 BUSL-11 CLNT-19
'''.split())

# ── rule registry ─────────────────────────────────────────────────────────
SURFACE_RULES = {}          # rule id → {'wstg', 'cwe', 'src', 'burp'}
_AS_CHECKS = []             # (rule id, check function(ctx))


def _surface_rule(rule_id, wstg, cwe=None, src='MitMagick', burp=()):
    """Register a rule: `wstg` the WSTG test ids it covers ('INJT-18', …),
    `cwe` its CWE number, `src` the catalog it comes from, `burp` the scanner
    issue types it corresponds to. The decorated function gets the
    parsed pair (_AsCtx) and reports through ctx.add()."""
    wstg = tuple(wstg)

    def deco(fn):
        SURFACE_RULES[rule_id] = {'wstg': wstg, 'cwe': cwe, 'src': src,
                                  'burp': tuple(burp)}
        _AS_CHECKS.append((rule_id, fn))
        return fn
    return deco


def _as_meta(rule_id, wstg, cwe=None, src='MitMagick', burp=()):
    """Register a rule whose findings are reported by another check (a data-
    driven family such as the parameter-name buckets)."""
    SURFACE_RULES[rule_id] = {'wstg': tuple(wstg), 'cwe': cwe, 'src': src,
                              'burp': tuple(burp)}


def _as_burp(rule_id, *names):
    """Add scanner issue types to an already registered rule."""
    meta = SURFACE_RULES[rule_id]
    meta['burp'] = tuple(dict.fromkeys(meta.get('burp', ()) + names))


# ── parameter-name buckets ────────────────────────────────────────────────
# Merged from Bugcrowd HUNT (issues.json), Gf-Patterns (1ndianl33t) and
# MitMagick's own lists. A name match alone is a weak lead (its own severity);
# value evidence (a URL, a path, an id…) raises it in the value rules.
# key: (category, severity, wstg, cwe, src, names)
_AS_NAME_BUCKETS = {
    'name.ssrf': ('SSRF / Open Redirect', 'Low', ('INJT-18', 'INJT-23'), 918,
                  'HUNT, Gf-Patterns', {
        'url', 'uri', 'u', 'link', 'href', 'src', 'redirect', 'redirect_uri',
        'redirect_url', 'redirecturl', 'redirect_to', 'redir', 'return',
        'return_url', 'returnurl', 'return_to', 'returnto', 'return_path',
        'next', 'next_url', 'next_page', 'dest', 'destination', 'continue',
        'goto', 'go', 'target', 'callback_url', 'forward', 'out', 'site',
        'domain', 'feed', 'image_url', 'img_url', 'lmage_url', 'webhook',
        'webhook_url', 'proxy', 'fetch', 'endpoint', 'origin', 'to',
        'success_url', 'failure_url', 'cancel_url', 'back', 'backurl',
        'checkout_url', 'file_url', 'folder_url', 'from_url', 'load_url',
        'load_file', 'login_url', 'logout_url', 'page_url', 'rt', 'rurl',
        'navigation', 'open', 'reference', 'window', 'host', 'port', 'callback',
        'uri_path', 'image', 'avatar_url', 'icon_url', 'pdf_url', 'remote'}),
    'name.lfi': ('LFI / Path traversal', 'Low', ('ATHZ-01',), 22,
                 'HUNT, Gf-Patterns', {
        'file', 'filename', 'file_name', 'filepath', 'path', 'page', 'pg',
        'template', 'tpl', 'include', 'inc', 'dir', 'folder', 'doc',
        'document', 'load', 'read', 'lang', 'locale', 'conf', 'config',
        'style', 'layout', 'module', 'mod', 'download', 'view', 'show',
        'attachment', 'pdf', 'img', 'theme', 'skin', 'root', 'location',
        'php_path', 'prefix', 'locate', 'board', 'detail', 'action'}),
    'name.cmdi': ('Command injection', 'Low', ('INJT-11',), 78,
                  'HUNT, Gf-Patterns', {
        'cmd', 'exec', 'exe', 'command', 'execute', 'ping', 'run', 'process',
        'shell', 'ip', 'host', 'hostname', 'daemon', 'arg', 'args', 'option',
        'func', 'function', 'payload', 'cli', 'jump', 'reg', 'req', 'do',
        'print', 'step', 'upload', 'log', 'feature', 'module', 'query_cmd'}),
    'name.sqli': ('SQL injection', 'Low', ('INJT-04',), 89, 'HUNT, Gf-Patterns', {
        'id', 'ids', 'q', 'query', 'search', 'keyword', 'keywords', 'sort',
        'sortby', 'sort_by', 'order', 'orderby', 'order_by', 'column', 'col',
        'filter', 'where', 'limit', 'offset', 'table', 'category', 'cat',
        'select', 'sel', 'group', 'groupby', 'having', 'field', 'fields',
        'report', 'month', 'year', 'from', 'num', 'number', 'item', 'pid',
        'cid', 'row', 'results', 'sleep', 'string', 'params', 'process',
        'update', 'delete', 'fetch', 'user', 'name', 'role', 'view'}),
    'name.ssti': ('SSTI', 'Low', ('INJT-17',), 1336, 'HUNT, Gf-Patterns', {
        'template', 'tpl', 'preview', 'activity', 'content', 'message',
        'greeting', 'subject', 'body', 'text', 'render'}),
    'name.idor': ('IDOR', 'Low', ('ATHZ-04', 'APIT-02'), 639,
                  'HUNT, Gf-Patterns', {
        'id', 'uid', 'user', 'user_id', 'userid', 'account', 'account_id',
        'number', 'order', 'order_id', 'no', 'doc', 'doc_id', 'key', 'email',
        'group', 'group_id', 'profile', 'profile_id', 'edit', 'report',
        'invoice', 'invoice_id', 'customer', 'customer_id', 'ticket',
        'message_id', 'file_id', 'item_id', 'pid', 'cid', 'oid', 'rid'}),
    'name.debug': ('Debug / logic parameter', 'Low',
                   ('ATHZ-03', 'CONF-13', 'CONF-02'), 284, 'HUNT, Gf-Patterns', {
        'access', 'adm', 'admin', 'dbg', 'debug', 'edit', 'grant', 'test',
        'alter', 'clone', 'create', 'delete', 'disable', 'enable', 'exec',
        'execute', 'load', 'make', 'modify', 'rename', 'reset', 'shell',
        'toggle', 'root', 'cfg', 'config', 'internal', 'dev', 'beta',
        'preview', 'verbose', 'trace', 'feature', 'flag', 'flags'}),
    'name.privilege': ('Privilege escalation / Mass assignment', 'Medium',
                       ('ATHZ-03', 'INJT-19', 'APIT-07', 'IDNT-01'), 915,
                       'MitMagick (mass assignment)', {
        'admin', 'is_admin', 'isadmin', 'role', 'roles', 'is_staff', 'isstaff',
        'superuser', 'is_superuser', 'privilege', 'privileges', 'permission',
        'permissions', 'access_level', 'user_type', 'usertype', 'group_id',
        'account_type', 'verified', 'is_verified', 'email_verified',
        'approved', 'is_active', 'active', 'owner', 'owner_id', 'tenant',
        'tenant_id', 'org_id', 'plan', 'tier', 'scope', 'scopes'}),
    'name.business': ('Client-trusted business value', 'Medium',
                      ('BUSL-01', 'BUSL-02', 'BUSL-03', 'BUSL-10'), 602,
                      'MitMagick (WSTG business logic)', {
        'price', 'amount', 'total', 'subtotal', 'cost', 'discount', 'coupon',
        'voucher', 'promo', 'quantity', 'qty', 'balance', 'credit', 'credits',
        'currency', 'fee', 'tax', 'shipping', 'points', 'rate', 'unit_price'}),
    'name.workflow': ('Workflow step', 'Low', ('BUSL-06',), 841,
                      'MitMagick (WSTG business logic)', {
        'step', 'stage', 'phase', 'next_step', 'current_step', 'wizard_step',
        'state', 'status', 'completed', 'is_paid', 'paid', 'confirmed'}),
    'name.ldap': ('LDAP injection', 'Low', ('INJT-05',), 90, 'MitMagick (WSTG)', {
        'uid', 'cn', 'dn', 'ou', 'ldap', 'ldap_filter', 'basedn', 'base_dn',
        'samaccountname', 'principal'}),
    'name.xpath': ('XPath injection', 'Low', ('INJT-08',), 643, 'MitMagick (WSTG)', {
        'xpath', 'xquery', 'node', 'xml_query'}),
    'name.mail': ('IMAP/SMTP injection', 'Low', ('INJT-09',), 93,
                  'MitMagick (WSTG)', {
        'to', 'cc', 'bcc', 'subject', 'mailto', 'recipient', 'recipients',
        'emailto', 'reply_to', 'replyto', 'sender', 'mail_from', 'mailbox'}),
    'name.code': ('Code injection', 'Low', ('INJT-10',), 94, 'MitMagick (WSTG)', {
        'eval', 'code', 'expr', 'expression', 'formula', 'script', 'lambda',
        'calc', 'calculate', 'compute', 'function', 'func', 'math'}),
    'name.regex': ('ReDoS / user regex', 'Low', ('INJT-27',), 1333,
                   'MitMagick (WSTG)', {
        'regex', 'regexp', 'pattern', 're', 'match', 'mask', 'validator'}),
    'name.render': ('Document rendering injection', 'Low', ('INJT-26',), 74,
                    'MitMagick (WSTG)', {
        'html', 'markup', 'pdf', 'render', 'print', 'export_html', 'invoice_html',
        'document_html', 'svg', 'xslt', 'xsl'}),
    'name.csv': ('CSV / formula injection', 'Info', ('INJT-20',), 1236,
                 'MitMagick (WSTG)', {
        'export', 'csv', 'format', 'download_format', 'export_format'}),
    'name.format': ('Format string', 'Info', ('INJT-12',), 134, 'MitMagick (WSTG)', {
        'format', 'fmt', 'printf', 'sprintf', 'template_string'}),
    'name.unicode': ('Unicode normalization', 'Info', ('INJT-24', 'IDNT-02'), 176,
                     'MitMagick (WSTG)', {
        'username', 'user_name', 'login', 'email', 'nickname', 'handle'}),
}
# Names in a bucket that are strong on their own (raised one level).
_AS_STRONG_NAMES = {
    'name.ssrf': {'url', 'uri', 'redirect', 'redirect_uri', 'redirect_url',
                  'redirecturl', 'redirect_to', 'redir', 'return_url',
                  'returnurl', 'return_to', 'returnto', 'next', 'next_url', 'dest',
                  'destination', 'continue', 'goto', 'callback_url', 'webhook',
                  'webhook_url', 'image_url', 'img_url', 'feed', 'proxy',
                  'success_url', 'failure_url', 'cancel_url', 'file_url',
                  'load_url', 'remote'},
    'name.lfi': {'file', 'filename', 'file_name', 'filepath', 'template',
                 'include', 'inc', 'php_path', 'document', 'folder', 'dir'},
    'name.cmdi': {'cmd', 'exec', 'command', 'execute', 'ping', 'shell', 'cli',
                  'daemon'},
    'name.ssti': {'template', 'tpl', 'preview'},
}
for _k, (_c, _s, _w, _cwe, _src, _n) in _AS_NAME_BUCKETS.items():
    _as_meta(_k, _w, _cwe, _src)
del _k, _c, _s, _w, _cwe, _src, _n

# ── value shapes ──────────────────────────────────────────────────────────
_AS_ID_NAME = _as_re.compile(r'(^|[_\-.])(id|uid|uuid|guid|key|no|num|number)$'
                             r'|^(user|account|order|invoice|doc|file|item|'
                             r'customer|profile|msg|message|ticket)(id|_id)?$',
                             _as_re.I)
_AS_UUID = _as_re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-'
                          r'[0-9a-f]{4}-[0-9a-f]{12}$', _as_re.I)
_AS_NUM = _as_re.compile(r'^\d{1,19}$')
_AS_HEXID = _as_re.compile(r'^[0-9a-f]{24}$', _as_re.I)          # Mongo ObjectId
_AS_URLVAL = _as_re.compile(r'^(?:[a-z][a-z0-9+.\-]*:)?//[^\s]', _as_re.I)
_AS_HOSTVAL = _as_re.compile(r'^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|'
                             r'(?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d{1,5})?$', _as_re.I)
_AS_PATHVAL = _as_re.compile(r'(\.\./|\.\.\\|%2e%2e|^/[\w.\-]+/|^[\w\-/]+\.'
                             r'(?:php|html?|jsp|aspx?|txt|xml|json|ini|conf|'
                             r'log|pdf|tpl|inc|js|css|png|jpe?g|gif|svg|docx?|'
                             r'xlsx?|csv|yml|yaml|cfg)$)', _as_re.I)
_AS_TRAVERSAL = _as_re.compile(r'\.\./|\.\.\\|%2e%2e|\.\.%2f', _as_re.I)
_AS_JWT = _as_re.compile(r'eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.'
                         r'[A-Za-z0-9_\-]*')
_AS_SERIAL = (
    (_as_re.compile(r'^rO0AB'), 'Java serialized object (base64)'),
    (_as_re.compile(r'^aced0005', _as_re.I), 'Java serialized object (hex)'),
    (_as_re.compile(r'^H4sIAAAAAAAA'), 'gzip blob (often a serialized object)'),
    (_as_re.compile(r'^AAEAAAD/////'), '.NET BinaryFormatter (base64)'),
    (_as_re.compile(r'^gA[SNJ][A-Za-z0-9+/=]{8,}$'), 'Python pickle (base64)'),
    (_as_re.compile(r'^(?:[aOs]:\d+:|[bid]:\d)'), 'PHP serialized value'),
    (_as_re.compile(r'^/wE[A-Za-z0-9+/=]{10,}'), 'ASP.NET ViewState'),
    (_as_re.compile(r'^!!python/|^!ruby/|^--- !ruby'), 'YAML object tag'),
)
_AS_CSRF_NAME = _as_re.compile(r'csrf|xsrf|authenticity|__requestverification'
                               r'|anti.?forgery|nonce|_token$|^token$', _as_re.I)
_AS_SENSITIVE_NAME = _as_re.compile(
    r'^(?:pass(?:word|wd)?|pwd|secret|client_secret|api_?key|apikey|token|'
    r'access_token|refresh_token|id_token|auth|auth_token|session|sessionid|'
    r'session_id|sid|jsessionid|phpsessid|ssn|credit_?card|cc_?number|cvv|pin|'
    r'otp|code_verifier)$', _as_re.I)
_AS_SESSION_COOKIE = _as_re.compile(
    r'sess|^sid$|^ssid$|auth|token|jwt|remember|login|connect\.sid|'
    r'jsessionid|phpsessid|asp\.net_sessionid|\.aspxauth|laravel_session|'
    r'_session$|^session', _as_re.I)
_AS_STATE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
_AS_FRAMEWORK_COOKIES = (
    (_as_re.compile(r'^PHPSESSID$', _as_re.I), 'PHP'),
    (_as_re.compile(r'^JSESSIONID$', _as_re.I), 'Java servlet container'),
    (_as_re.compile(r'^ASP\.NET_SessionId$|^\.ASPXAUTH$|^\.AspNetCore\.', _as_re.I),
     'ASP.NET'),
    (_as_re.compile(r'^laravel_session$|^XSRF-TOKEN$'), 'Laravel'),
    (_as_re.compile(r'^csrftoken$|^django_language$'), 'Django'),
    (_as_re.compile(r'^_[a-z0-9_]+_session$'), 'Ruby on Rails'),
    (_as_re.compile(r'^connect\.sid$'), 'Express (Node.js)'),
    (_as_re.compile(r'^CFID$|^CFTOKEN$', _as_re.I), 'ColdFusion'),
    (_as_re.compile(r'^wordpress_|^wp-settings-'), 'WordPress'),
    (_as_re.compile(r'^ci_session$'), 'CodeIgniter'),
    (_as_re.compile(r'^symfony$|^sf_redirect$'), 'Symfony'),
    (_as_re.compile(r'^AWSALB|^AWSELB'), 'AWS load balancer'),
    (_as_re.compile(r'^__cf_bm$|^cf_clearance$|^__cfduid$'), 'Cloudflare'),
)
_AS_STATIC_EXT = _as_re.compile(r'\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|'
                                r'map|txt)$', _as_re.I)
_AS_BACKUP_EXT = _as_re.compile(r'(?:\.(?:bak|backup|bkp|bk|old|orig|save|swp|'
                                r'swo|tmp|temp|copy|dist|sql|sqlite|db|dump|tar|'
                                r'tgz|gz|zip|rar|7z|war|jar|ear|config|cfg|conf|'
                                r'ini|env|log|pem|key|crt|p12|pfx|kdbx|git|svn)'
                                r'|~)$', _as_re.I)
_AS_ADMIN_PATH = _as_re.compile(r'/(?:admin|administrator|adm|manage|manager|'
                                r'management|console|dashboard|cpanel|backoffice|'
                                r'actuator|phpmyadmin|pma|wp-admin|jenkins|'
                                r'_admin|internal|debug|server-status|'
                                r'server-info|jmx-console|web-console|'
                                r'solr|kibana|grafana|swagger|graphiql)(?:/|$)',
                                _as_re.I)

_AS_BODY_CAP = 2_000_000           # scan at most this many response characters
_AS_INPUT_CAP = 500                # at most this many inputs per request
_AS_REFLECT_SKIP = {'true', 'false', 'null', 'none', 'undefined', 'on', 'off',
                    'yes', 'no', 'json', 'html', 'text', 'asc', 'desc', 'get',
                    'post', 'utf-8', 'utf8', 'en', 'en-us', 'keep-alive',
                    'close', 'gzip', 'deflate', 'https', 'http'}


# ── helpers ───────────────────────────────────────────────────────────────
def _as_text(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode('utf-8', 'replace')
    return v if isinstance(v, str) else ''


def _as_header_list(headers):
    """[(lower name, name, value)] with repeated headers (list values or
    newline-joined values) split into one entry each."""
    out = []
    for k, v in (headers or {}).items():
        vals = v if isinstance(v, (list, tuple)) else str(v).split('\n')
        for one in vals:
            one = str(one).strip()
            if one or len(vals) == 1:
                out.append((str(k).lower(), str(k), one))
    return out


def _as_hget(headers, name):
    """Case-insensitive header value ('' when absent; repeats newline-joined)."""
    low = name.lower()
    vals = [v for lk, _k, v in _as_header_list(headers) if lk == low]
    return '\n'.join(vals)


def _as_flatten_json(obj, prefix='', depth=0):
    """(dotted name, leaf key, value-as-text) for every scalar in a JSON value."""
    out = []
    if depth > 12:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            name = f'{prefix}.{k}' if prefix else str(k)
            if isinstance(v, (dict, list)):
                out += _as_flatten_json(v, name, depth + 1)
            else:
                out.append((name, str(k), '' if v is None else str(v)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            out += _as_flatten_json(v, f'{prefix}[{i}]', depth + 1)
    return out


def _as_json_keys(obj, depth=0):
    """Every object key in a JSON value (for operator / pollution checks)."""
    if depth > 12:
        return []
    if isinstance(obj, dict):
        keys = list(obj)
        for v in obj.values():
            keys += _as_json_keys(v, depth + 1)
        return keys
    if isinstance(obj, list):
        keys = []
        for v in obj[:50]:
            keys += _as_json_keys(v, depth + 1)
        return keys
    return []


def _as_dup_json_keys(text):
    """Keys repeated inside one JSON object (parser-differential lead)."""
    dups = []

    def hook(pairs):
        seen = set()
        for k, _v in pairs:
            if k in seen:
                dups.append(k)
            seen.add(k)
        return dict(pairs)
    try:
        _as_json.loads(text, object_pairs_hook=hook)
    except ValueError:
        dbg('duplicate-key scan: text not valid JSON', cat='surface')
        return []
    return dups


def _as_b64_decode(v):
    """Bytes of a base64 / base64url value, or None."""
    if len(v) < 8 or not _as_re.fullmatch(r'[A-Za-z0-9+/_\-]+={0,2}', v):
        return None
    try:
        return _as_b64.urlsafe_b64decode(v.replace('+', '-').replace('/', '_')
                                         + '=' * (-len(v) % 4))
    except Exception:
        return None


def _as_b64_json(v):
    """True when `v` is base64 / base64url that decodes to a JSON object."""
    if len(v) < 16:
        return False
    raw = _as_b64_decode(v)
    if not raw or raw.lstrip()[:1] != b'{':
        return False
    try:
        return isinstance(_as_json.loads(raw.decode('utf-8')), dict)
    except Exception:
        return False


def _as_entropy(data):
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum(c / n * _as_math.log2(c / n) for c in counts.values())


def _as_looks_encrypted(v):
    """A hex / base64 token whose bytes look like block-cipher output: random,
    a multiple of 8 bytes, 16+ long. Lead for padding-oracle / bit-flipping."""
    if len(v) < 22 or _AS_JWT.search(v) or _AS_UUID.match(v):
        return False
    if _as_re.fullmatch(r'[0-9a-fA-F]+', v) and len(v) % 2 == 0:
        raw = bytes.fromhex(v)
    else:
        raw = _as_b64_decode(v)
    if not raw or len(raw) < 16 or len(raw) % 8:
        return False
    if len(raw) in (16, 20, 28, 32, 48, 64) and \
            _as_re.fullmatch(r'[0-9a-fA-F]+', v):
        return False                      # hex the size of a hash digest
    return _as_entropy(raw) > 3.5 and not raw.lstrip()[:1] in (b'{', b'[', b'<')


def _as_jwt_parts(tok):
    """(header dict, payload dict) of a JWT, {} where unreadable."""
    out = []
    for part in tok.split('.')[:2]:
        try:
            out.append(_as_json.loads(_as_b64.urlsafe_b64decode(
                part + '=' * (-len(part) % 4))))
        except Exception:
            out.append({})
    return tuple(d if isinstance(d, dict) else {} for d in out)


def _as_jwt_note(tok):
    """Short note on a JWT's header (alg), for its finding."""
    head, _payload = _as_jwt_parts(tok)
    alg = str(head.get('alg', '?'))
    if alg.lower() == 'none':
        return 'JWT with alg "none"'
    if alg.upper().startswith('HS'):
        return f'JWT signed {alg} (try alg none / weak secret / key confusion)'
    return f'JWT signed {alg} (try alg none / key confusion / kid / jku)'


# ── the parsed pair ───────────────────────────────────────────────────────
class _AsCtx:
    """One node's request/response, parsed once for every rule."""

    def __init__(self, node):
        self.node = node
        self.found = {}
        self.method = (getattr(node, 'req_method', '') or '').upper()
        self.url = getattr(node, 'req_url', '') or getattr(node, 'url', '') or ''
        self.purl = _as_urlparse(self.url)
        self.path = self.purl.path or '/'
        self.host = (self.purl.hostname or '').lower()
        self.is_https = self.url.lower().startswith('https')
        self.rq_h = getattr(node, 'req_headers', None) or {}
        self.rs_h = getattr(node, 'resp_headers', None) or {}
        self.rq_hl = _as_header_list(self.rq_h)
        self.rs_hl = _as_header_list(self.rs_h)
        self.rq_body = _as_text(getattr(node, 'req_body', ''))
        self.rs_body = _as_text(getattr(node, 'resp_body', ''))[:_AS_BODY_CAP]
        self.status = getattr(node, 'resp_status', None)
        self.has_resp = self.status is not None
        self.rq_ctype = self.rq('Content-Type').lower()
        self.rs_ctype = (self.rs('Content-Type')
                         or getattr(node, 'content_type', '') or '').lower()
        self.is_html = 'html' in self.rs_ctype
        self.json_body = None
        self.inputs = self._inputs()
        self.authed = bool(self.rq('Cookie') or self.rq('Authorization'))

    def rq(self, name):
        return _as_hget(self.rq_h, name)

    def rs(self, name):
        return _as_hget(self.rs_h, name)

    def rs_all(self, name):
        low = name.lower()
        return [v for lk, _k, v in self.rs_hl if lk == low]

    def _inputs(self):
        out = []
        for k, v in _as_parse_qsl(self.purl.query, keep_blank_values=True):
            out.append({'kind': 'query', 'name': k, 'key': _as_base_key(k),
                        'value': v})
        for seg in [s for s in self.path.split('/') if s]:
            if _AS_NUM.match(seg) or _AS_UUID.match(seg) or _AS_HEXID.match(seg):
                out.append({'kind': 'path', 'name': seg, 'key': '', 'value': seg})
        body, ctype = self.rq_body, self.rq_ctype
        if body:
            stripped = body.lstrip()
            if 'json' in ctype or stripped[:1] in '{[':
                try:
                    self.json_body = _as_json.loads(stripped)
                except ValueError:
                    dbg('request body not valid JSON', cat='surface',
                        body_len=len(body))
                    self.json_body = None
                if self.json_body is not None:
                    for name, key, v in _as_flatten_json(self.json_body):
                        out.append({'kind': 'json', 'name': name, 'key': key,
                                    'value': v})
            elif 'multipart/form-data' in ctype:
                for m in _as_re.finditer(
                        r'Content-Disposition:[^\r\n]*?name="([^"]*)"'
                        r'(?:[^\r\n]*?filename="([^"]*)")?(?:[^\r\n]*\r?\n)'
                        r'(?:[^\r\n]+\r?\n)*\r?\n([^\r\n]{0,200})', body, _as_re.I):
                    is_file = m.group(2) is not None
                    out.append({'kind': 'multipart', 'name': m.group(1),
                                'key': m.group(1),
                                'value': m.group(2) if is_file else m.group(3),
                                'file': is_file})
            elif '=' in body and ('urlencoded' in ctype or not ctype):
                for k, v in _as_parse_qsl(body, keep_blank_values=True):
                    out.append({'kind': 'body', 'name': k, 'key': _as_base_key(k),
                                'value': v})
        for part in self.rq('Cookie').split(';'):
            k, sep, v = part.strip().partition('=')
            if sep and k:
                out.append({'kind': 'cookie', 'name': k, 'key': k, 'value': v})
        return out[:_AS_INPUT_CAP]

    def add(self, rule_id, sev, cat, where, why, distinct=False):
        """Report a finding. One row per (category, where) — the most severe
        wins — unless `distinct`, for several separate problems on one spot
        (each CSP / cookie / HSTS defect)."""
        key = (cat, where, why) if distinct else (cat, where)
        old = self.found.get(key)
        if old is None or (SURFACE_SEVERITIES.index(sev)
                           < SURFACE_SEVERITIES.index(old['sev'])):
            meta = SURFACE_RULES.get(rule_id, {})
            wstg = tuple(meta.get('wstg', ()))
            pref = _AS_CAT_WSTG.get(cat)
            if pref in wstg:                  # the test this row is about first
                wstg = (pref,) + tuple(w for w in wstg if w != pref)
            self.found[key] = {'sev': sev, 'cat': cat, 'where': where,
                               'why': why, 'rule': rule_id,
                               'wstg': wstg,
                               'cwe': meta.get('cwe'), 'src': meta.get('src', ''),
                               'burp': meta.get('burp', ())}
            dbg('surface finding', cat='surface', rule=rule_id, sev=sev,
                finding=cat, upgraded=old is not None)


# For rules that cover several WSTG tests: the test a row of this category is
# about, so the row's reference (and the hover) leads with the right one.
_AS_CAT_WSTG = {
    'CSRF': 'SESS-05', 'Cleartext credentials': 'CRYP-03',
    'Insecure form post': 'CRYP-03', 'Sensitive data in URL': 'SESS-04',
    'Browser-stored password': 'ATHN-04', 'File upload': 'BUSL-08',
    'Stored XSS': 'INJT-02', 'Client-trusted business value': 'BUSL-02',
    'Hidden field': 'BUSL-02', 'Off-site form': 'INFO-06',
    'Third-party script without SRI': 'CLNT-06', 'Malicious script host': 'CLNT-06',
    'Reverse tabnabbing': 'CLNT-13', 'Backup / sensitive file': 'CONF-03',
    'Admin interface': 'CONF-04', 'Technology disclosure': 'INFO-08',
    'Version disclosure': 'INFO-02', 'Clickjacking': 'CLNT-08',
    'CSP weakness': 'CONF-10', 'XSS amplification': 'CONF-10',
    'Web messaging': 'CLNT-10', 'Browser storage': 'CLNT-11',
    'Service worker': 'CLNT-18', 'WebAssembly': 'WASM-01', 'WebSocket': 'CLNT-09',
    'DOM clobbering': 'CLNT-15', 'Client-side path traversal': 'CLNT-17',
    'Prototype pollution': 'INJT-21', 'Client-side resource manipulation': 'CLNT-06',
    'WebAuthn / passkeys': 'ATHN-12', 'API endpoints in JavaScript': 'APIT-01',
    'DOM-based XSS': 'CLNT-01', 'Dangerous JS function': 'CLNT-02',
    'Vulnerable JS library': 'INFO-08', 'Excessive data exposure': 'APIT-03',
    'Feature flags': 'CONF-13', 'Privilege escalation / Mass assignment': 'INJT-19',
    'Missing API authentication': 'APIT-05', 'Function-level authorization': 'APIT-04',
    'Rate limiting': 'APIT-06', 'Cacheable sensitive response': 'ATHN-05',
    'Web cache': 'CONF-14', 'Cookie flags': 'SESS-02', 'Loosely scoped cookie': 'SESS-02',
    'Long-lived session': 'SESS-07', 'Cleartext session': 'SESS-09',
    'Weak session token': 'SESS-01', 'Remember-me token': 'ATHN-04',
    'Header trust': 'ATHZ-02', 'Host header injection': 'INJT-16',
    'Weak authentication method': 'ATHN-06', 'Information disclosure': 'INFO-05',
    'Debug mode enabled': 'CONF-02', 'Architecture': 'INFO-09',
    'Hidden paths': 'INFO-03', 'Security contact': 'INFO-03',
    'HTTP methods': 'CONF-05', 'Cross-site leaks (XS-Leaks)': 'CLNT-16',
    'Referrer leakage': 'CONF-12', 'MIME sniffing': 'CONF-12',
    'Browser hardening': 'CONF-12', 'Content-Type missing': 'CONF-12',
    'SSRF / Open Redirect': 'INJT-18', 'SSTI': 'INJT-17',
    'Reflected XSS': 'INJT-01', 'HTML injection': 'CLNT-03', 'CSS injection': 'CLNT-05',
    'Client-side open redirect': 'CLNT-04', 'SQL injection': 'INJT-04',
    'Tamperable encoded data': 'BUSL-03', 'Client-side authorization': 'ATHN-03',
    'JWT attacks': 'SESS-10', 'OAuth / OpenID Connect': 'ATHZ-05',
}


def _as_base_key(k):
    """'user[role]' → 'role', 'items[0][price]' → 'price', 'a.b' → 'b'."""
    m = _as_re.findall(r'\[([^\]]*)\]', k)
    if m and m[-1] and not m[-1].isdigit():
        return m[-1]
    return k.split('[', 1)[0].rsplit('.', 1)[-1]


def _as_where(inp):
    kind = inp['kind']
    if kind == 'path':
        return f'path segment "{inp["value"]}"'
    label = {'query': 'param', 'body': 'body param', 'json': 'JSON field',
             'multipart': 'form field', 'cookie': 'cookie',
             'header': 'header'}.get(kind, kind)
    return f'{label} "{inp["name"]}"'


# ══ request side: inputs ══════════════════════════════════════════════════
@_surface_rule('input.names', ('INFO-06', 'INFO-04'), None, 'HUNT, Gf-Patterns')
def _as_check_names(ctx):
    for inp in ctx.inputs:
        if inp['kind'] == 'path':
            continue
        key = inp['key'].lower()
        for rid, (cat, sev, _w, _cwe, _src, names) in _AS_NAME_BUCKETS.items():
            if key in names:
                if key in _AS_STRONG_NAMES.get(rid, ()) and sev == 'Low':
                    sev = 'Medium'
                ctx.add(rid, sev, cat, _as_where(inp), 'parameter name')


@_surface_rule('value.url', ('INJT-18', 'INJT-23', 'CLNT-04'), 918)
def _as_check_url_values(ctx):
    for inp in ctx.inputs:
        val = inp['value']
        if _AS_URLVAL.match(val):
            ctx.add('value.url', 'High', 'SSRF / Open Redirect', _as_where(inp),
                    'value is a URL')
        elif _AS_HOSTVAL.match(val) and inp['key'].lower() in (
                'host', 'hostname', 'domain', 'ip', 'server', 'target', 'site',
                'addr', 'address', 'dns', 'proxy', 'endpoint'):
            ctx.add('value.url', 'Medium', 'SSRF / Open Redirect', _as_where(inp),
                    'value is a host name / IP')


@_surface_rule('value.path', ('ATHZ-01',), 22)
def _as_check_path_values(ctx):
    for inp in ctx.inputs:
        val = inp['value']
        if inp['kind'] == 'path' or not val:
            continue
        if _AS_TRAVERSAL.search(val):
            ctx.add('value.path', 'High', 'LFI / Path traversal', _as_where(inp),
                    'value already contains a traversal sequence')
        elif _AS_PATHVAL.search(val) and not _AS_URLVAL.match(val):
            ctx.add('value.path', 'High', 'LFI / Path traversal', _as_where(inp),
                    'value is a file path')


@_surface_rule('value.id', ('ATHZ-04', 'APIT-02'), 639)
def _as_check_ids(ctx):
    for inp in ctx.inputs:
        key, val = inp['key'].lower(), inp['value']
        if inp['kind'] == 'path':
            ctx.add('value.id', 'Medium', 'IDOR', _as_where(inp),
                    'object id in the URL path')
        elif (_AS_NUM.match(val) or _AS_UUID.match(val) or _AS_HEXID.match(val)) \
                and (_AS_ID_NAME.search(key) or key in ('id', 'ids')):
            ctx.add('value.id', 'Medium', 'IDOR', _as_where(inp), 'object id value')


@_surface_rule('value.jwt', ('SESS-10',), 347)
def _as_check_jwt_values(ctx):
    for inp in ctx.inputs:
        tok = _AS_JWT.search(inp['value'])
        if tok:
            ctx.add('value.jwt', 'High', 'JWT attacks', _as_where(inp),
                    _as_jwt_note(tok.group(0)))
    for name in ('Authorization', 'X-Api-Key', 'X-Auth-Token', 'X-Access-Token'):
        v = ctx.rq(name)
        tok = _AS_JWT.search(v) if v else None
        if tok:
            ctx.add('value.jwt', 'High', 'JWT attacks', f'header "{name}"',
                    _as_jwt_note(tok.group(0)))


@_surface_rule('value.serialized', ('INJT-22',), 502, 'ZAP 90002, 10032')
def _as_check_serialized(ctx):
    for inp in ctx.inputs:
        val = inp['value']
        for rx, what in _AS_SERIAL:
            if rx.match(val):
                ctx.add('value.serialized', 'High', 'Insecure deserialization',
                        _as_where(inp), what)
                break


@_surface_rule('value.encoded', ('BUSL-03', 'SESS-01', 'ATHN-03'), 565,
               'ZAP 10029 (cookie poisoning)')
def _as_check_encoded(ctx):
    for inp in ctx.inputs:
        val = inp['value']
        if _as_b64_json(val):
            ctx.add('value.encoded', 'Medium', 'Tamperable encoded data',
                    _as_where(inp), 'base64-encoded JSON value')
        elif inp['kind'] == 'cookie' and _as_re.fullmatch(
                r'(?i)(?:admin|user|guest|true|false|[01])', val) and \
                _as_re.search(r'(?i)admin|role|auth|logged|user|level|priv',
                              inp['name']):
            ctx.add('value.encoded', 'High', 'Client-side authorization',
                    _as_where(inp), f'cookie carries an access decision ("{val}")')


@_surface_rule('value.cipher', ('CRYP-02',), 649)
def _as_check_cipher(ctx):
    for inp in ctx.inputs:
        if inp['kind'] != 'path' and _as_looks_encrypted(inp['value']):
            ctx.add('value.cipher', 'Low', 'Padding oracle / bit flipping',
                    _as_where(inp), 'block-cipher-looking token')


@_surface_rule('input.nosql', ('INJT-04',), 943, 'Web security research (NoSQL injection)')
def _as_check_nosql(ctx):
    for inp in ctx.inputs:
        if _as_re.search(r'\[\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists)\]',
                         inp['name']):
            ctx.add('input.nosql', 'High', 'NoSQL injection', _as_where(inp),
                    'MongoDB operator in the parameter name')
    if ctx.json_body is not None:
        ops = [k for k in _as_json_keys(ctx.json_body)
               if isinstance(k, str) and k.startswith('$')]
        if ops:
            ctx.add('input.nosql', 'High', 'NoSQL injection', 'JSON body',
                    'MongoDB operator key: ' + ', '.join(sorted(set(ops))[:4]))


@_surface_rule('input.proto', ('INJT-21',), 1321, 'Web security research (prototype pollution)')
def _as_check_proto(ctx):
    keys = [i['name'] for i in ctx.inputs]
    if ctx.json_body is not None:
        keys += [str(k) for k in _as_json_keys(ctx.json_body)]
    bad = [k for k in keys if _as_re.search(r'__proto__|constructor\W*prototype', k)]
    if bad:
        ctx.add('input.proto', 'High', 'Prototype pollution', 'request',
                f'"{bad[0]}" already sent')
    elif any(_as_re.search(r'\w\[[A-Za-z_]\w*\]', i['name'])
             for i in ctx.inputs if i['kind'] in ('query', 'body')):
        ctx.add('input.proto', 'Low', 'Prototype pollution', 'query string',
                'nested-object parameter syntax (a[b]=…) — server-side merge')


@_surface_rule('input.hpp', ('INJT-03',), 235, 'ZAP 10026')
def _as_check_hpp(ctx):
    seen = {}
    for inp in ctx.inputs:
        if inp['kind'] in ('query', 'body'):
            seen.setdefault((inp['kind'], inp['name']), []).append(inp['value'])
    for (kind, name), vals in seen.items():
        if len(vals) > 1 and not name.endswith('[]'):
            sev = 'Medium' if len(set(vals)) > 1 else 'Low'
            ctx.add('input.hpp', sev, 'HTTP parameter pollution',
                    _as_where({'kind': kind, 'name': name, 'value': ''}),
                    f'sent {len(vals)} times')


@_surface_rule('input.dupjson', ('INJT-25',), 436, 'MitMagick (WSTG)')
def _as_check_dup_json(ctx):
    if ctx.json_body is not None:
        dups = _as_dup_json_keys(ctx.rq_body.lstrip())
        if dups:
            ctx.add('input.dupjson', 'Medium', 'JSON parser differential',
                    'JSON body', 'duplicate key: ' + ', '.join(sorted(set(dups))[:4]))


@_surface_rule('input.override', ('CONF-05',), 650, 'MitMagick (WSTG)')
def _as_check_method_override(ctx):
    for inp in ctx.inputs:
        if inp['key'].lower() in ('_method', 'method', '_httpmethod'):
            ctx.add('input.override', 'Medium', 'HTTP method override',
                    _as_where(inp), f'method chosen by a parameter ("{inp["value"]}")')
    for name in ('X-HTTP-Method-Override', 'X-HTTP-Method', 'X-Method-Override'):
        if ctx.rq(name):
            ctx.add('input.override', 'Medium', 'HTTP method override',
                    f'header "{name}"', 'method override header honoured?')


@_surface_rule('input.upload', ('BUSL-08', 'BUSL-09'), 434)
def _as_check_upload(ctx):
    for inp in ctx.inputs:
        if inp.get('file'):
            val = inp['value']
            ctx.add('input.upload', 'High', 'File upload', _as_where(inp),
                    f'multipart file "{val}"' if val else 'multipart file field')


@_surface_rule('input.xml', ('INJT-06',), 611, 'ZAP 90030 (WSDL)')
def _as_check_xml(ctx):
    body = ctx.rq_body.lstrip()
    if 'xml' in ctx.rq_ctype or body.startswith('<?xml') or (
            body.startswith('<') and not body.lower().startswith('<!doctype html')
            and 'html' not in ctx.rq_ctype and ctx.method in _AS_STATE_METHODS):
        why = 'SOAP request' if (ctx.rq('SOAPAction') or 'soap' in body[:400].lower()) \
            else 'XML request body'
        ctx.add('input.xml', 'High', 'XXE', 'request body', why)
    for inp in ctx.inputs:
        if inp['value'].lstrip().startswith('<?xml') or \
                inp['key'].lower() in ('xml', 'soap', 'svg', 'xsl', 'xslt'):
            ctx.add('input.xml', 'Medium', 'XXE', _as_where(inp),
                    'XML carried in a parameter')


@_surface_rule('input.graphql', ('APIT-99',), 200)
def _as_check_graphql(ctx):
    if 'graphql' in ctx.path.lower() or _as_re.search(
            r'"query"\s*:\s*"\s*(?:query|mutation|subscription|\{)', ctx.rq_body):
        ctx.add('input.graphql', 'Medium', 'GraphQL', 'request',
                'GraphQL endpoint (introspection / batching / field suggestions)')


@_surface_rule('req.csrf', ('SESS-05',), 352, 'ZAP 10202')
def _as_check_csrf(ctx):
    if ctx.method not in _AS_STATE_METHODS:
        return
    has_token = any(_AS_CSRF_NAME.search(i['name']) for i in ctx.inputs
                    if i['kind'] != 'cookie') or any(
        _AS_CSRF_NAME.search(k) for _lk, k, _v in ctx.rq_hl)
    if ctx.rq('Cookie') and not ctx.rq('Authorization') and not has_token:
        sev = 'Low' if 'json' in ctx.rq_ctype else 'Medium'
        ctx.add('req.csrf', sev, 'CSRF', f'{ctx.method} request',
                'state-changing request with cookie auth and no CSRF token')


@_surface_rule('req.massassign', ('INJT-19', 'APIT-07'), 915)
def _as_check_mass_assign(ctx):
    if 'json' in ctx.rq_ctype and ctx.method in ('POST', 'PUT', 'PATCH'):
        ctx.add('req.massassign', 'Low', 'Privilege escalation / Mass assignment',
                'JSON body', 'object written from JSON (try extra fields: role, '
                'is_admin…)')
    for inp in ctx.inputs:
        if inp['kind'] == 'json' and \
                inp['key'].lower() in _AS_NAME_BUCKETS['name.privilege'][5]:
            ctx.add('req.massassign', 'Medium',
                    'Privilege escalation / Mass assignment', _as_where(inp),
                    'privileged-looking JSON field')


@_surface_rule('req.proxyhdr', ('ATHZ-02', 'CONF-14', 'INJT-16'), 290)
def _as_check_proxy_headers(ctx):
    for name in ('X-Forwarded-For', 'X-Forwarded-Host', 'X-Original-URL',
                 'X-Rewrite-URL', 'X-Host', 'X-Real-IP', 'Forwarded',
                 'X-Forwarded-Server', 'X-Client-IP', 'True-Client-IP'):
        if ctx.rq(name):
            ctx.add('req.proxyhdr', 'Low', 'Header trust', f'header "{name}"',
                    'proxy header sent (try spoofing for access / cache / host '
                    'bypass)')


@_surface_rule('req.smuggling', ('INJT-15',), 444, 'Web security research (request smuggling)')
def _as_check_smuggling(ctx):
    te = ctx.rq('Transfer-Encoding')
    cl = ctx.rq('Content-Length')
    if te and cl:
        ctx.add('req.smuggling', 'Medium', 'HTTP request smuggling', 'request',
                'both Content-Length and Transfer-Encoding sent')
    elif te and te.strip().lower() != 'chunked':
        ctx.add('req.smuggling', 'Medium', 'HTTP request smuggling', 'request',
                f'unusual Transfer-Encoding "{te[:40]}"')
    elif ctx.has_resp and (ctx.rs('Via') or ctx.rs('X-Cache')
                           or ctx.rs('CF-Ray') or ctx.rs('X-Served-By')
                           or ctx.rs('X-Amz-Cf-Id')) and ctx.method == 'POST':
        ctx.add('req.smuggling', 'Info', 'HTTP request smuggling', 'request',
                'POST through a front-end proxy / CDN (CL.TE / TE.CL candidate)')


@_surface_rule('req.sensitive_url', ('SESS-04', 'ATHN-06', 'CRYP-03'), 598,
               'ZAP 10024, 3')
def _as_check_sensitive_in_url(ctx):
    for inp in ctx.inputs:
        if inp['kind'] == 'query' and inp['value'] and \
                _AS_SENSITIVE_NAME.match(inp['key']):
            ctx.add('req.sensitive_url', 'Medium', 'Sensitive data in URL',
                    _as_where(inp), 'secret / session value in the query string '
                    '(logs, Referer, history)')
    m = _as_re.search(r';(jsessionid|phpsessid|sid)=', ctx.url.split('?', 1)[0],
                      _as_re.I)
    if m:
        ctx.add('req.sensitive_url', 'High', 'Session ID in URL', 'URL path',
                f'session id rewritten into the URL (;{m.group(1)}=)')


@_surface_rule('req.referer', ('SESS-04',), 598, 'ZAP 10025, 3-3')
def _as_check_referer(ctx):
    ref = ctx.rq('Referer')
    if not ref:
        return
    for k, v in _as_parse_qsl(_as_urlparse(ref).query, keep_blank_values=True):
        if v and _AS_SENSITIVE_NAME.match(_as_base_key(k)):
            ctx.add('req.referer', 'Medium', 'Sensitive data in Referer',
                    'header "Referer"', f'carries "{k}" to this host')
            break


@_surface_rule('req.cleartext', ('CRYP-03', 'SESS-09', 'ATHN-06'), 319,
               'ZAP 10105, 10041')
def _as_check_cleartext(ctx):
    if not ctx.url.lower().startswith('http://'):
        return
    has_pw = any(_as_re.search(r'pass|pwd|secret|token', i['name'], _as_re.I)
                 for i in ctx.inputs if i['kind'] in ('body', 'json', 'query',
                                                     'multipart'))
    if has_pw or ctx.rq('Authorization'):
        ctx.add('req.cleartext', 'High', 'Cleartext credentials', 'request',
                'credentials sent over plain HTTP')
    elif any(_AS_SESSION_COOKIE.search(i['name']) for i in ctx.inputs
             if i['kind'] == 'cookie'):
        ctx.add('req.cleartext', 'Medium', 'Cleartext session', 'request',
                'session cookie sent over plain HTTP')


@_surface_rule('req.authscheme', ('ATHN-06',), 287, 'ZAP 10105')
def _as_check_auth_scheme(ctx):
    auth = ctx.rq('Authorization')
    scheme = auth.split(' ', 1)[0].lower() if auth else ''
    if scheme == 'basic':
        ctx.add('req.authscheme', 'Medium', 'Weak authentication method',
                'header "Authorization"', 'HTTP Basic — reusable, decodable '
                'credentials on every request')
    elif scheme in ('digest', 'ntlm', 'negotiate'):
        ctx.add('req.authscheme', 'Low', 'Weak authentication method',
                'header "Authorization"', f'HTTP {scheme.title()} authentication')
    for v in ctx.rs_all('WWW-Authenticate'):
        s = v.split(' ', 1)[0].lower()
        if s in ('basic', 'digest', 'ntlm', 'negotiate'):
            ctx.add('req.authscheme', 'Medium' if s == 'basic' else 'Low',
                    'Weak authentication method', 'header "WWW-Authenticate"',
                    f'server offers HTTP {s.title()} (brute force / relay)')


@_surface_rule('req.path', ('CONF-03', 'CONF-04', 'APIT-04'), 530,
               'Gf-Patterns (interestingEXT)')
def _as_check_path(ctx):
    if _AS_BACKUP_EXT.search(ctx.path):
        ctx.add('req.path', 'Medium', 'Backup / sensitive file', 'URL path',
                'backup / config / archive file extension')
    if _AS_ADMIN_PATH.search(ctx.path):
        ctx.add('req.path', 'Low', 'Admin interface', 'URL path',
                'administrative / debug path')


# ══ request reflected in the response ═════════════════════════════════════
@_surface_rule('reflect.body', ('INJT-01', 'CLNT-03', 'INJT-17'), 79,
               'ZAP 10031, 10043')
def _as_check_reflection(ctx):
    if not ctx.has_resp:
        return
    loc = ctx.rs('Location')
    other_h = '\n'.join(v for lk, _k, v in ctx.rs_hl
                        if lk not in ('location', 'date', 'content-length'))
    # a cookie's own value coming back in Set-Cookie is the server re-setting it
    other_cookie = '\n'.join(v for lk, _k, v in ctx.rs_hl
                             if lk not in ('location', 'date', 'content-length',
                                           'set-cookie'))
    for inp in ctx.inputs:
        val = inp['value']
        if (inp['kind'] == 'path' or len(val) < 4
                or val.lower() in _AS_REFLECT_SKIP or _AS_NUM.match(val)):
            continue
        where = _as_where(inp)
        if loc and val in loc:
            ctx.add('reflect.header', 'High', 'SSRF / Open Redirect', where,
                    'value reflected in the Location header')
        elif val in (other_cookie if inp['kind'] == 'cookie' else other_h):
            ctx.add('reflect.header', 'Medium', 'Header injection (CRLF)', where,
                    'value reflected in a response header')
        charset = _as_re.search(r'charset=([^;\s]+)', ctx.rs_ctype)
        if charset and charset.group(1).lower() == val.lower():
            ctx.add('reflect.body', 'Medium', 'User-controllable charset', where,
                    'value chooses the response charset (ZAP 10030)')
        if ctx.rs_body and val in ctx.rs_body:
            if ctx.is_html:
                # the XSS row per context (script / attribute / …) comes from
                # reflect.context; here only the server-side template lead
                ctx.add('reflect.body', 'Medium', 'SSTI', where,
                        'value reflected in a rendered page (try {{7*7}})')
            elif 'javascript' in ctx.rs_ctype or 'json' in ctx.rs_ctype:
                ctx.add('reflect.body', 'Medium', 'Reflected XSS', where,
                        'value reflected in a %s response'
                        % ctx.rs_ctype.split(';')[0])


_as_meta('reflect.header', ('INJT-14', 'INJT-23'), 113)


@_surface_rule('reflect.host', ('INJT-16', 'ATHN-08', 'CONF-14'), 644,
               'Web security research (host header attacks)')
def _as_check_host_reflection(ctx):
    if not ctx.has_resp:
        return
    for name in ('Host', 'X-Forwarded-Host', 'X-Host', 'X-Forwarded-Server'):
        v = ctx.rq(name).strip()
        if not v or len(v) < 4:
            continue
        in_loc = v in ctx.rs('Location')
        in_body = ctx.rs_body and _as_re.search(
            r'(?:https?:)?//' + _as_re.escape(v), ctx.rs_body)
        if in_loc or in_body:
            sev = 'Medium' if name == 'Host' else 'High'
            ctx.add('reflect.host', sev, 'Host header injection',
                    f'header "{name}"',
                    'used to build absolute URLs in the %s (reset links, cache '
                    'poisoning)' % ('Location header' if in_loc else 'body'))


# ══ response headers ══════════════════════════════════════════════════════
_AS_CSP_FETCH = ('script-src', 'style-src', 'img-src', 'connect-src', 'font-src',
                 'object-src', 'media-src', 'frame-src', 'child-src',
                 'worker-src', 'manifest-src')


def _as_csp_parse(value):
    out = {}
    for part in value.split(';'):
        bits = part.strip().split()
        if bits:
            out.setdefault(bits[0].lower(), [b.lower() for b in bits[1:]])
    return out


@_surface_rule('hdr.csp', ('CONF-10', 'INJT-01'), 693, 'ZAP 10038, 10055')
def _as_check_csp(ctx):
    if not ctx.has_resp:
        return
    for name, rid in (('X-Content-Security-Policy', '10055-1'),
                      ('X-WebKit-CSP', '10055-2')):
        if ctx.rs(name):
            ctx.add('hdr.csp', 'Low', 'CSP weakness', f'header "{name}"',
                    'obsolete CSP header (ZAP %s)' % rid)
    csp = ctx.rs('Content-Security-Policy')
    if not csp:
        if ctx.is_html:
            if ctx.rs('Content-Security-Policy-Report-Only'):
                ctx.add('hdr.csp', 'Low', 'XSS amplification', 'response headers',
                        'CSP is report-only — nothing is enforced')
            else:
                ctx.add('hdr.csp', 'Low', 'XSS amplification', 'response headers',
                        'no Content-Security-Policy on an HTML page')
        return
    pol = _as_csp_parse(csp.replace('\n', ';'))
    default = pol.get('default-src')
    script = pol.get('script-src', pol.get('script-src-elem', default)) or []
    style = pol.get('style-src', default) or []
    probs = []
    if "'unsafe-inline'" in script and not any(
            s.startswith(("'nonce-", "'sha")) or s == "'strict-dynamic'"
            for s in script):
        probs.append(('Medium', "script-src allows 'unsafe-inline'"))
    if "'unsafe-eval'" in script:
        probs.append(('Medium', "script-src allows 'unsafe-eval'"))
    if "'unsafe-hashes'" in script:
        probs.append(('Medium', "script-src allows 'unsafe-hashes'"))
    wild = [s for s in script if s in ('*', 'http:', 'https:', 'data:', 'blob:')
            or s.startswith('*.')]
    if wild:
        probs.append(('Medium', 'script-src allows ' + ', '.join(wild[:3])))
    if "'unsafe-inline'" in style:
        probs.append(('Low', "style-src allows 'unsafe-inline' (CSS injection)"))
    if default is None:
        missing = [d for d in ('script-src', 'object-src') if d not in pol]
        if missing:
            probs.append(('Medium', 'no default-src and no ' + ', '.join(missing)))
    for d in ('base-uri', 'form-action'):
        if d not in pol and ctx.is_html:
            probs.append(('Low', f'no {d} (no fallback to default-src)'))
    for d, srcs in pol.items():
        if d in _AS_CSP_FETCH + ('default-src',) and '*' in srcs and d != 'img-src':
            probs.append(('Medium', f'{d} has a wildcard "*"'))
    for sev, why in probs:
        ctx.add('hdr.csp', sev, 'CSP weakness', 'Content-Security-Policy', why,
                distinct=True)


@_surface_rule('hdr.frame', ('CLNT-08',), 1021, 'ZAP 10020')
def _as_check_framing(ctx):
    if not ctx.has_resp or not ctx.is_html:
        return
    xfo = ctx.rs_all('X-Frame-Options')
    csp = ctx.rs('Content-Security-Policy')
    if not xfo and 'frame-ancestors' not in csp.lower():
        ctx.add('hdr.frame', 'Low', 'Clickjacking', 'response headers',
                'no X-Frame-Options / CSP frame-ancestors on an HTML page')
    elif len(xfo) > 1:
        ctx.add('hdr.frame', 'Low', 'Clickjacking', 'X-Frame-Options',
                'sent more than once (browsers may ignore it)')
    elif xfo and xfo[0].strip().upper() not in ('DENY', 'SAMEORIGIN') and \
            'frame-ancestors' not in csp.lower():
        ctx.add('hdr.frame', 'Low', 'Clickjacking', 'X-Frame-Options',
                f'malformed value "{xfo[0][:30]}"')


@_surface_rule('hdr.hsts', ('CONF-06',), 319, 'ZAP 10035')
def _as_check_hsts(ctx):
    if not ctx.has_resp:
        return
    vals = ctx.rs_all('Strict-Transport-Security')
    if not ctx.is_https:
        if vals:
            ctx.add('hdr.hsts', 'Info', 'HSTS', 'Strict-Transport-Security',
                    'sent on plain HTTP (ignored by browsers)')
        return
    if not vals:
        ctx.add('hdr.hsts', 'Low', 'HSTS', 'response headers',
                'no Strict-Transport-Security (SSL stripping)')
        return
    if len(vals) > 1:
        ctx.add('hdr.hsts', 'Low', 'HSTS', 'Strict-Transport-Security',
                'sent more than once')
    m = _as_re.search(r'max-age\s*=\s*"?([^;"\s]*)', vals[0], _as_re.I)
    if not m:
        ctx.add('hdr.hsts', 'Low', 'HSTS', 'Strict-Transport-Security',
                'no max-age')
    elif not m.group(1).isdigit():
        ctx.add('hdr.hsts', 'Low', 'HSTS', 'Strict-Transport-Security',
                f'malformed max-age "{m.group(1)[:20]}"')
    elif int(m.group(1)) == 0:
        ctx.add('hdr.hsts', 'Low', 'HSTS', 'Strict-Transport-Security',
                'max-age=0 disables HSTS')


@_surface_rule('hdr.browser', ('CONF-12', 'CLNT-16'), 693,
               'ZAP 10021, 10063, 90004')
def _as_check_browser_headers(ctx):
    if not ctx.has_resp or ctx.status in (204, 304):
        return
    if ctx.rs_body and not ctx.rs_ctype:
        ctx.add('hdr.browser', 'Low', 'Content-Type missing', 'response headers',
                'body without Content-Type (MIME sniffing)')
    if ctx.rs_body and _as_re.search(r'html|javascript|json|css|xml|text/plain',
                                     ctx.rs_ctype) and \
            ctx.rs('X-Content-Type-Options').strip().lower() != 'nosniff':
        ctx.add('hdr.browser', 'Low', 'MIME sniffing', 'response headers',
                'no X-Content-Type-Options: nosniff')
    if not ctx.is_html:
        return
    if not ctx.rs('Referrer-Policy'):
        ctx.add('hdr.browser', 'Info', 'Referrer leakage', 'response headers',
                'no Referrer-Policy (URLs with tokens leak cross-site)')
    if ctx.rs('Feature-Policy') and not ctx.rs('Permissions-Policy'):
        ctx.add('hdr.browser', 'Info', 'Browser hardening', 'Feature-Policy',
                'deprecated Feature-Policy instead of Permissions-Policy')
    missing = [h for h in ('Cross-Origin-Opener-Policy',
                           'Cross-Origin-Resource-Policy') if not ctx.rs(h)]
    if missing:
        ctx.add('hdr.browser', 'Info', 'Cross-site leaks (XS-Leaks)',
                'response headers', 'no ' + ' / '.join(missing))


@_surface_rule('hdr.cors', ('CLNT-07',), 942, 'ZAP 10098')
def _as_check_cors(ctx):
    if not ctx.has_resp:
        return
    acao = ctx.rs('Access-Control-Allow-Origin').strip()
    acac = ctx.rs('Access-Control-Allow-Credentials').strip().lower()
    origin = ctx.rq('Origin').strip()
    if acao:
        if acao == 'null':
            ctx.add('hdr.cors', 'High', 'CORS misconfiguration',
                    'Access-Control-Allow-Origin', 'allows the "null" origin')
        elif origin and acao == origin and \
                _as_urlparse(origin).netloc != ctx.purl.netloc:
            ctx.add('hdr.cors', 'High' if acac == 'true' else 'Medium',
                    'CORS misconfiguration', 'Access-Control-Allow-Origin',
                    'reflects the request Origin' + (' with credentials'
                                                     if acac == 'true' else ''))
        elif acao == '*' and acac == 'true':
            ctx.add('hdr.cors', 'Medium', 'CORS misconfiguration',
                    'Access-Control-Allow-Origin', '"*" with credentials allowed')
        elif acao == '*':
            ctx.add('hdr.cors', 'Info', 'CORS misconfiguration',
                    'Access-Control-Allow-Origin', 'any origin may read this response')
        elif ctx.is_https and acao.lower().startswith('http://'):
            ctx.add('hdr.cors', 'Medium', 'CORS misconfiguration',
                    'Access-Control-Allow-Origin',
                    'trusts a plain-HTTP origin (MITM can read the response)')
    acam = ctx.rs('Access-Control-Allow-Methods').upper()
    risky = [m for m in ('PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT')
             if m in acam.replace(' ', '').split(',')]
    if risky:
        ctx.add('hdr.cors', 'Info', 'HTTP methods', 'Access-Control-Allow-Methods',
                'allows ' + ', '.join(risky))


@_surface_rule('hdr.methods', ('CONF-05',), 650, 'MitMagick (WSTG)')
def _as_check_allow(ctx):
    allow = (ctx.rs('Allow') or ctx.rs('Public')).upper()
    risky = [m for m in ('PUT', 'DELETE', 'PATCH', 'TRACE', 'TRACK', 'CONNECT',
                         'PROPFIND', 'MOVE', 'COPY')
             if m in allow.replace(' ', '').split(',')]
    if risky:
        ctx.add('hdr.methods', 'Medium' if {'TRACE', 'PUT'} & set(risky) else 'Low',
                'HTTP methods', 'header "Allow"', 'server allows ' + ', '.join(risky))


@_surface_rule('hdr.cookies', ('SESS-02', 'SESS-06', 'SESS-07', 'SESS-09'),
               1004, 'ZAP 10010, 10011, 10054, 90033')
def _as_check_cookies(ctx):
    for line in ctx.rs_all('Set-Cookie'):
        if not line.strip():
            continue
        name = line.split('=', 1)[0].strip()
        attrs = {}
        for part in line.split(';')[1:]:
            k, _s, v = part.strip().partition('=')
            attrs[k.strip().lower()] = v.strip()
        session = bool(_AS_SESSION_COOKIE.search(name))
        missing = []
        if 'httponly' not in attrs:
            missing.append('HttpOnly')
        if ctx.is_https and 'secure' not in attrs:
            missing.append('Secure')
        ss = attrs.get('samesite')
        if ss is None:
            missing.append('SameSite')
        if missing:
            ctx.add('hdr.cookies', 'Medium' if session and 'HttpOnly' in missing
                    else 'Low', 'Cookie flags', f'cookie "{name}"',
                    'missing ' + ', '.join(missing))
        if ss is not None and ss.lower() == 'none':
            ctx.add('hdr.cookies', 'Low', 'Cookie flags', f'cookie "{name}"',
                    'SameSite=None (sent cross-site: CSRF)', distinct=True)
        elif ss is not None and ss.lower() not in ('lax', 'strict', 'none'):
            ctx.add('hdr.cookies', 'Low', 'Cookie flags', f'cookie "{name}"',
                    f'invalid SameSite "{ss[:20]}"', distinct=True)
        dom = attrs.get('domain', '').lstrip('.').lower()
        if dom and ctx.host and dom != ctx.host and ctx.host.endswith('.' + dom):
            ctx.add('hdr.cookies', 'Info', 'Loosely scoped cookie',
                    f'cookie "{name}"', f'Domain={dom} — every subdomain gets it')
        age = attrs.get('max-age', '')
        if session and age.isdigit() and int(age) > 30 * 86400:
            ctx.add('hdr.cookies', 'Low', 'Long-lived session', f'cookie "{name}"',
                    f'Max-Age {int(age) // 86400} days')
        if session and not ctx.is_https and ctx.url.lower().startswith('http://'):
            ctx.add('hdr.cookies', 'Medium', 'Cleartext session', f'cookie "{name}"',
                    'session cookie set over plain HTTP')


# Headers a cache / CDN adds to say how it handled the response (hit, miss,
# stale, bypass, …) — RFC 9211 Cache-Status plus the common vendor ones.
_AS_CACHE_STATUS_HEADERS = ('X-Cache', 'Cache-Status', 'CF-Cache-Status',
                            'X-Cache-Status', 'X-Proxy-Cache', 'X-Cache-Lookup',
                            'X-Drupal-Cache', 'X-Varnish-Cache', 'X-Fastly-Cache',
                            'X-Akamai-Cache-Status', 'X-Vercel-Cache',
                            'X-Nginx-Cache', 'X-Rack-Cache')


@_surface_rule('hdr.cache', ('ATHN-05', 'CONF-14'), 525, 'ZAP 10015, 10049')
def _as_check_cache(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    cc = ctx.rs('Cache-Control').lower()
    sensitive = ctx.authed or bool(ctx.rs('Set-Cookie'))
    if sensitive and 'no-store' not in cc and 'private' not in cc and \
            ctx.status == 200 and not _AS_STATIC_EXT.search(ctx.path):
        ctx.add('hdr.cache', 'Low', 'Cacheable sensitive response',
                'Cache-Control', 'authenticated response without no-store / '
                'private (shared or browser cache)')
    # A cache-status header of ANY value — hit or miss — shows a cache sits in
    # front: a miss on a cacheable response is the one the next request gets.
    status = next(((h, ctx.rs(h).strip()) for h in _AS_CACHE_STATUS_HEADERS
                   if ctx.rs(h).strip()), None)
    if status or ctx.rs('Age') or 'public' in cc or 's-maxage' in cc:
        vary = ctx.rs('Vary')
        seen = (f'{status[0]}: {status[1][:30]}' if status else
                'Age' if ctx.rs('Age') else 'Cache-Control: ' + cc[:30])
        ctx.add('hdr.cache', 'Info', 'Web cache', 'response headers',
                f'a shared cache is in front ({seen})'
                + (f'; Vary: {vary[:40]}' if vary else '; no Vary')
                + ' — check unkeyed inputs for poisoning, static paths for '
                'deception')


@_surface_rule('hdr.deception', ('CONF-11',), 524, 'Web security research (web cache deception)')
def _as_check_cache_deception(ctx):
    if ctx.has_resp and ctx.status == 200 and _AS_STATIC_EXT.search(ctx.path) and \
            _as_re.search(r'html|json', ctx.rs_ctype):
        ctx.add('hdr.deception', 'Medium', 'Web cache deception', 'URL path',
                'static-looking path returns %s' % ctx.rs_ctype.split(';')[0])


@_surface_rule('hdr.banner', ('INFO-02', 'INFO-08'), 497,
               'ZAP 10036, 10037, 10039, 10061')
def _as_check_banners(ctx):
    if not ctx.has_resp:
        return
    for name in ('Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version',
                 'X-Generator', 'X-Drupal-Cache', 'X-Runtime', 'X-Version',
                 'X-Backend-Server', 'X-Server', 'X-Varnish', 'X-Pingback',
                 'X-Turbo-Charged-By', 'X-Shopify-Stage', 'X-Litespeed-Cache'):
        v = ctx.rs(name).strip()
        if not v:
            continue
        if name in ('X-Backend-Server', 'X-Server'):
            ctx.add('hdr.banner', 'Low', 'Information disclosure',
                    f'header "{name}"', f'backend host leaked: {v[:60]}')
        elif _as_re.search(r'\d', v) or name.startswith('X-AspNet'):
            ctx.add('hdr.banner', 'Low', 'Version disclosure', f'header "{name}"',
                    v[:60])
        else:
            ctx.add('hdr.banner', 'Info', 'Technology disclosure',
                    f'header "{name}"', v[:60])


@_surface_rule('hdr.debug', ('CONF-02', 'ERRH-01'), 489, 'ZAP 10052, 10056')
def _as_check_debug_headers(ctx):
    if not ctx.has_resp:
        return
    for name, why in (('X-Debug-Token', 'Symfony profiler token (open '
                       '/_profiler/<token>)'),
                      ('X-Debug-Token-Link', 'Symfony profiler link'),
                      ('X-ChromeLogger-Data', 'server-side debug log to the browser'),
                      ('X-ChromePhp-Data', 'server-side debug log to the browser'),
                      ('X-Debug', 'debug header'),
                      ('X-AspNet-Debug', 'ASP.NET debug'),
                      ('X-Clockwork-Id', 'Clockwork profiler (/__clockwork/<id>)'),
                      ('X-Debugbar-Id', 'Laravel debugbar')):
        if ctx.rs(name):
            ctx.add('hdr.debug', 'Medium', 'Debug mode enabled', f'header "{name}"',
                    why)


@_surface_rule('hdr.arch', ('INFO-09', 'CONF-01'), 200, 'MitMagick (WSTG)')
def _as_check_architecture(ctx):
    if not ctx.has_resp:
        return
    seen = []
    for name, what in (('Via', 'proxy'), ('CF-Ray', 'Cloudflare'),
                       ('X-Amz-Cf-Id', 'CloudFront'), ('X-Served-By', 'Fastly'),
                       ('X-Akamai-Transformed', 'Akamai'), ('X-Azure-Ref', 'Azure '
                       'Front Door'), ('X-Envoy-Upstream-Service-Time', 'Envoy'),
                       ('X-Kong-Upstream-Latency', 'Kong gateway'),
                       ('X-Amzn-RequestId', 'AWS API Gateway / Lambda'),
                       ('X-Sucuri-ID', 'Sucuri WAF'), ('X-CDN', 'CDN')):
        if ctx.rs(name):
            seen.append(what)
    if seen:
        ctx.add('hdr.arch', 'Info', 'Architecture', 'response headers',
                'behind ' + ', '.join(dict.fromkeys(seen)) + ' (WAF / cache / '
                'smuggling surface)')


@_surface_rule('hdr.framework', ('INFO-08',), 200, 'MitMagick (Wappalyzer-style)')
def _as_check_framework_cookies(ctx):
    names = [i['name'] for i in ctx.inputs if i['kind'] == 'cookie']
    names += [line.split('=', 1)[0].strip() for line in ctx.rs_all('Set-Cookie')]
    found = []
    for n in names:
        for rx, what in _AS_FRAMEWORK_COOKIES:
            if rx.search(n) and what not in found:
                found.append(what)
    if found:
        ctx.add('hdr.framework', 'Info', 'Framework fingerprint', 'cookies',
                ', '.join(found))


@_surface_rule('hdr.redirect', ('INJT-23',), 601, 'ZAP 10028')
def _as_check_offsite_redirect(ctx):
    loc = ctx.rs('Location')
    if not loc or not ctx.has_resp or not (300 <= ctx.status < 400):
        return
    dest = _as_urlparse(loc)
    if dest.netloc and dest.hostname and dest.hostname.lower() != ctx.host:
        ctx.add('hdr.redirect', 'Info', 'SSRF / Open Redirect', 'header "Location"',
                f'redirects off-site to {dest.hostname}')


@_surface_rule('resp.status', ('ATHZ-02',), 284)
def _as_check_status(ctx):
    if ctx.status in (401, 403):
        ctx.add('resp.status', 'Low', 'Access control', f'status {ctx.status}',
                'try verb / path / header bypasses')


# ══ response body: error / disclosure patterns ═══════════════════════════
_AS_BODY_RULES = (
    ('body.sqlerr', 'SQL injection', 'High', 'database error message in the response',
     _as_re.compile(r'You have an error in your SQL syntax|mysql_fetch_|'
                    r'mysqli?_\w+\(|ORA-\d{5}|PG::\w+Error|PostgreSQL.{0,40}ERROR|'
                    r'SQLite3?::|SQLSTATE\[|Unclosed quotation mark|'
                    r'Microsoft OLE DB Provider for|ODBC SQL Server Driver|'
                    r'quoted string not properly terminated|SQLException',
                    _as_re.I)),
    ('body.trace', 'Information disclosure', 'Medium',
     'stack trace / debug error page',
     _as_re.compile(r'Traceback \(most recent call last\)|'
                    r'Exception in thread "|\bat (?:java|org|com)\.[\w.$]+\(|'
                    r'<b>(?:Fatal error|Warning|Parse error)</b>:|'
                    r'\.php on line \d+|Whoops, looks like something went wrong|'
                    r'Server Error in \'/\' Application|DEBUG = True|'
                    r'Werkzeug Debugger|Laravel\b.{0,40}Exception|'
                    r'System\.\w+Exception', _as_re.I)),
    ('body.listing', 'Information disclosure', 'Medium', 'directory listing',
     _as_re.compile(r'<title>\s*Index of /|Directory listing for /', _as_re.I)),
    ('body.privip', 'Information disclosure', 'Low', 'internal IP address',
     _as_re.compile(r'(?<![\d.])(?:10\.\d{1,3}|192\.168|'
                    r'172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])')),
)
_as_meta('body.sqlerr', ('INJT-04', 'ERRH-01'), 89, 'ZAP 90022')
_as_meta('body.trace', ('ERRH-01', 'INFO-05'), 209, 'ZAP 10023, 90022')
_as_meta('body.secret', ('INFO-05',), 798, 'gitleaks')
_as_meta('body.listing', ('CONF-02',), 548, 'ZAP 10033')
_as_meta('body.privip', ('INFO-05',), 497, 'ZAP 2')


# Used only when the bundled gitleaks data is missing (see _as_secret_rules).
_AS_FALLBACK_SECRETS = (
    ('body.secret', 'Exposed secret', 'High', 'AWS access key id',
     _as_re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
    ('body.secret', 'Exposed secret', 'High', 'private key block',
     _as_re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY')),
    ('body.secret', 'Exposed secret', 'Medium', 'Google API key',
     _as_re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b')),
    ('body.secret', 'Exposed secret', 'High', 'Slack token',
     _as_re.compile(r'\bxox[baprs]-[0-9A-Za-z\-]{10,}')),
    ('body.secret', 'Exposed secret', 'High', 'GitHub token',
     _as_re.compile(r'\bgh[pousr]_[0-9A-Za-z]{36}\b')),
    ('body.secret', 'Exposed secret', 'Medium', 'hard-coded credential-like assignment',
     _as_re.compile(r'''(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token|'''
                    r'''client[_-]?secret)["']?\s*[:=]\s*["'][^"'\s]{12,}["']''',
                    _as_re.I)),
)


@_surface_rule('body.patterns', ('INFO-05',), 200)
def _as_check_body(ctx):
    if not ctx.rs_body:
        return
    for rid, cat, sev, why, rx in _AS_BODY_RULES:
        if rx.search(ctx.rs_body):
            ctx.add(rid, sev, cat, 'response body', why, distinct=True)


@_surface_rule('body.jsonp', ('CLNT-12',), 352, 'MitMagick (WSTG XSSI)')
def _as_check_jsonp(ctx):
    cb = next((i for i in ctx.inputs if i['key'].lower() in
               ('callback', 'jsonp', 'cb', 'jsoncallback')
               and _as_re.fullmatch(r'[\w.$]+', i['value'] or '')), None)
    if cb and ctx.rs_body.lstrip().startswith(cb['value'] + '('):
        ctx.add('body.jsonp', 'Medium', 'JSONP', _as_where(cb),
                'response wraps data in the callback (cross-site data read)')


# ══ response body: HTML structure ═════════════════════════════════════════
import html.parser as _as_htmlparser
import os as _as_os

_AS_HTML_CAP = 1_000_000           # parse at most this much HTML


class _AsHTML(_as_htmlparser.HTMLParser):
    """Collects what the HTML rules need: forms (+ inputs), scripts (src,
    integrity, inline text), links / resources, metas, comments, styles."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.scripts, self.links, self.resources = [], [], [], []
        self.metas, self.comments, self.attrs = [], [], []
        self.script_text, self.ng = [], False
        self._form = None
        self._in_script = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or '') for k, v in attrs}
        self.attrs.append((tag, a))
        if 'ng-app' in a or 'ng-controller' in a or 'v-app' in a or \
                any(k.startswith('v-') or k.startswith(':') for k in a):
            self.ng = True
        if tag == 'form':
            self._form = {'action': a.get('action', ''),
                          'method': a.get('method', 'get').lower(),
                          'autocomplete': a.get('autocomplete', ''), 'inputs': []}
            self.forms.append(self._form)
        elif tag in ('input', 'textarea', 'select', 'button'):
            inp = {'tag': tag, 'name': a.get('name', ''),
                   'type': a.get('type', 'text' if tag == 'input' else tag).lower(),
                   'value': a.get('value', ''),
                   'autocomplete': a.get('autocomplete', ''),
                   'formaction': a.get('formaction', '')}
            if self._form is not None:
                self._form['inputs'].append(inp)
            elif inp['type'] == 'hidden':
                self.forms.append({'action': '', 'method': 'get', 'orphan': True,
                                   'autocomplete': '', 'inputs': [inp]})
        elif tag == 'script':
            self._in_script = {'src': a.get('src', ''),
                               'integrity': a.get('integrity', ''),
                               'type': a.get('type', ''), 'text': []}
            self.scripts.append(self._in_script)
            if a.get('src'):
                self.resources.append(('script', a['src']))
        elif tag == 'a' or tag == 'area':
            self.links.append(a)
        elif tag == 'meta':
            self.metas.append(a)
        if tag in ('img', 'iframe', 'frame', 'embed', 'audio', 'video', 'source',
                   'object') and (a.get('src') or a.get('data')):
            self.resources.append((tag, a.get('src') or a.get('data')))
        if tag == 'link' and a.get('href'):
            self.resources.append(('link:' + a.get('rel', ''), a['href']))
            if 'stylesheet' in a.get('rel', '').lower() or a.get('as') == 'script':
                self.scripts.append({'src': '', 'css': a['href'],
                                     'integrity': a.get('integrity', ''),
                                     'type': 'css', 'text': []})

    def handle_endtag(self, tag):
        if tag == 'form':
            self._form = None
        elif tag == 'script' and self._in_script is not None:
            self.script_text.append(''.join(self._in_script['text']))
            self._in_script = None

    def handle_data(self, data):
        if self._in_script is not None:
            self._in_script['text'].append(data)

    def handle_comment(self, data):
        self.comments.append(data)


def _as_html(ctx):
    """The parsed HTML of the response (cached), or None when not HTML."""
    if getattr(ctx, '_html', False) is not False:
        return ctx._html
    ctx._html = None
    if ctx.has_resp and ctx.rs_body and (ctx.is_html or
                                         ctx.rs_body.lstrip()[:15].lower()
                                         .startswith(('<!doctype html', '<html'))):
        p = _AsHTML()
        try:
            p.feed(ctx.rs_body[:_AS_HTML_CAP])
            p.close()
        except Exception:
            dbg_warn('HTML parse for surface analysis failed; using partial',
                     cat='surface')
        ctx._html = p
    return ctx._html


def _as_js_texts(ctx):
    """JavaScript to analyse: a JS response body, plus every inline <script>."""
    if getattr(ctx, '_js', None) is not None:
        return ctx._js
    out = []
    if ctx.has_resp and ctx.rs_body and (
            'javascript' in ctx.rs_ctype or 'ecmascript' in ctx.rs_ctype
            or ctx.path.lower().endswith(('.js', '.mjs'))):
        out.append(('response body', ctx.rs_body))
    h = _as_html(ctx)
    if h is not None:
        inline = '\n;\n'.join(t for t in h.script_text if t.strip())
        if inline:
            out.append(('inline script', inline))
    ctx._js = out
    return out


def _as_same_site(ctx, url):
    """True when `url` (absolute or relative) is on the page's own host."""
    p = _as_urlparse(url)
    return not p.netloc or (p.hostname or '').lower() == ctx.host


_AS_FREE_TEXT = {'comment', 'comments', 'message', 'msg', 'bio', 'about', 'title',
                 'description', 'desc', 'content', 'review', 'text', 'body',
                 'note', 'notes', 'name', 'display_name', 'displayname',
                 'nickname', 'signature', 'status', 'subject', 'feedback',
                 'post', 'reply', 'caption', 'address', 'company', 'website'}


@_surface_rule('html.forms', ('INFO-06', 'SESS-05', 'CRYP-03', 'ATHN-04',
                              'BUSL-02', 'BUSL-08', 'INJT-02'), 352,
               'ZAP 10202, 10041, 10042')
def _as_check_forms(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    for i, f in enumerate(h.forms[:30]):
        if f.get('orphan'):
            continue
        action = f['action'] or ctx.url
        where = 'form "%s"' % (f['action'] or '(this page)')[:60]
        names = [x['name'] for x in f['inputs']]
        pw = [x for x in f['inputs'] if x['type'] == 'password']
        has_token = any(_AS_CSRF_NAME.search(n or '') for n in names)
        if f['method'] == 'post' and not has_token and len(f['inputs']) > 0:
            ctx.add('html.forms', 'Medium', 'CSRF', where,
                    'POST form without an anti-CSRF token field (ZAP 10202)')
        act = action.lower()
        if ctx.is_https and act.startswith('http://'):
            ctx.add('html.forms', 'Medium' if not pw else 'High',
                    'Cleartext credentials' if pw else 'Insecure form post',
                    where, 'HTTPS page posts to plain HTTP (ZAP 10041)')
        elif not ctx.is_https and pw and not act.startswith('https://'):
            ctx.add('html.forms', 'High', 'Cleartext credentials', where,
                    'password form on a plain-HTTP page')
        if pw and f['method'] == 'get':
            ctx.add('html.forms', 'Medium', 'Sensitive data in URL', where,
                    'password form submits with GET (password in the URL)')
        for x in pw:
            if x['autocomplete'].lower() not in ('off', 'new-password',
                                                 'current-password') and \
                    f['autocomplete'].lower() != 'off':
                ctx.add('html.forms', 'Info', 'Browser-stored password', where,
                        'password field the browser may remember')
                break
        if any(x['type'] == 'file' for x in f['inputs']):
            ctx.add('html.forms', 'Medium', 'File upload', where,
                    'form with a file input')
        if action and not _as_same_site(ctx, action):
            ctx.add('html.forms', 'Info', 'Off-site form', where,
                    'posts to %s' % (_as_urlparse(action).hostname or '?'))
        free = [n for n in names if n and _as_base_key(n).lower() in _AS_FREE_TEXT]
        if free and f['method'] == 'post':
            ctx.add('html.forms', 'Low', 'Stored XSS', where,
                    'stores free text (%s) — check where it is shown later'
                    % ', '.join(free[:3]))
    # hidden fields the client is trusted with (whole page)
    for f in h.forms:
        for x in f['inputs']:
            n = x['name']
            if x['type'] != 'hidden' or not n or _AS_CSRF_NAME.search(n):
                continue
            key = _as_base_key(n).lower()
            if n.lower() == '__viewstate':
                ctx.add('html.viewstate', 'Medium', 'Insecure deserialization',
                        'hidden field "__VIEWSTATE"', 'ASP.NET ViewState — check '
                        'MAC / encryption (ZAP 10032)')
            elif n.lower() == 'javax.faces.viewstate' and ':' not in x['value']:
                ctx.add('html.viewstate', 'High', 'Insecure deserialization',
                        'hidden field "javax.faces.ViewState"',
                        'client-side JSF state (ZAP 90001)')
            elif key in _AS_NAME_BUCKETS['name.business'][5] or \
                    key in _AS_NAME_BUCKETS['name.privilege'][5]:
                ctx.add('html.hidden', 'Medium', 'Client-trusted business value',
                        f'hidden field "{n}"', 'value the server trusts from the '
                        'page (= %s)' % x['value'][:30])
            else:
                ctx.add('html.hidden', 'Info', 'Hidden field', f'hidden field "{n}"',
                        'tamperable input not shown to the user')


_as_meta('html.viewstate', ('INJT-22',), 642, 'ZAP 10032, 90001')
_as_meta('html.hidden', ('BUSL-02', 'BUSL-01'), 472, 'MitMagick (WSTG)')


_AS_POLYFILL = _as_re.compile(r'(?:^|//|\.)(?:polyfill\.io|bootcss\.com|bootcdn\.net|'
                              r'staticfile\.org|staticfile\.net|unionadjs\.com|'
                              r'xhsbpza\.com|union\.macoms\.la|newcrbpc\.com)(?:/|$)',
                              _as_re.I)


@_surface_rule('html.scripts', ('CLNT-06', 'CONF-12'), 829, 'ZAP 10017, 90003, 10115')
def _as_check_scripts(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    for sc in h.scripts:
        src = sc.get('src') or sc.get('css') or ''
        if not src or _as_same_site(ctx, src):
            continue
        host = _as_urlparse(src if '//' in src else '//' + src).hostname or src
        if _AS_POLYFILL.search(src):
            ctx.add('html.scripts', 'High', 'Malicious script host',
                    f'script "{src[:80]}"', 'compromised polyfill.io-family CDN '
                    '(ZAP 10115)')
        elif not sc.get('integrity'):
            ctx.add('html.scripts', 'Low', 'Third-party script without SRI',
                    f'{"script" if sc.get("src") else "stylesheet"} from {host}',
                    'cross-domain include without integrity= (supply chain, '
                    'ZAP 10017 / 90003)')


@_surface_rule('html.mixed', ('CRYP-03',), 311, 'ZAP 10040')
def _as_check_mixed(ctx):
    h = _as_html(ctx)
    if h is None or not ctx.is_https:
        return
    for kind, url in h.resources:
        if url.lower().startswith('http://'):
            active = kind in ('script', 'iframe', 'frame', 'object', 'embed') or \
                'stylesheet' in kind
            ctx.add('html.mixed', 'Medium' if active else 'Low', 'Mixed content',
                    f'{kind.split(":")[0]} "{url[:70]}"',
                    'plain-HTTP resource on an HTTPS page')


@_surface_rule('html.links', ('CLNT-13', 'CONF-03', 'CONF-04'), 1022, 'ZAP 10108')
def _as_check_links(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    tab, backup, admin = 0, [], []
    for a in h.links:
        href = a.get('href', '')
        if a.get('target', '').lower() == '_blank' and \
                not _as_re.search(r'noopener|noreferrer', a.get('rel', ''), _as_re.I) \
                and href and not _as_same_site(ctx, href):
            tab += 1
        path = _as_urlparse(href).path
        if path and _AS_BACKUP_EXT.search(path):
            backup.append(path)
        if path and _AS_ADMIN_PATH.search(path) and _as_same_site(ctx, href):
            admin.append(path)
    if tab:
        ctx.add('html.links', 'Low', 'Reverse tabnabbing', 'links',
                f'{tab} off-site target=_blank link(s) without rel=noopener')
    if backup:
        ctx.add('html.links', 'Medium', 'Backup / sensitive file', 'links',
                'links to ' + ', '.join(dict.fromkeys(backup[:3])))
    if admin:
        ctx.add('html.links', 'Low', 'Admin interface', 'links',
                'links to ' + ', '.join(dict.fromkeys(admin[:3])))


@_surface_rule('html.meta', ('INFO-08', 'CONF-10', 'CLNT-08'), 200, 'ZAP 10020-3, 10055, 90011')
def _as_check_meta(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    for m in h.metas:
        name = m.get('name', '').lower()
        equiv = m.get('http-equiv', '').lower()
        if name == 'generator' and m.get('content'):
            ctx.add('html.meta', 'Info' if not _as_re.search(r'\d', m['content'])
                    else 'Low', 'Technology disclosure', 'meta generator',
                    m['content'][:60])
        elif equiv == 'x-frame-options':
            ctx.add('html.meta', 'Low', 'Clickjacking', 'meta X-Frame-Options',
                    'X-Frame-Options in a <meta> is ignored by browsers')
        elif equiv == 'content-security-policy' and \
                not ctx.rs('Content-Security-Policy'):
            ctx.add('html.meta', 'Info', 'CSP weakness', 'meta CSP',
                    'CSP only in <meta> (no frame-ancestors / report-uri / '
                    'sandbox there)')
        elif m.get('charset') or equiv == 'content-type':
            cs = (m.get('charset') or _as_re.search(
                r'charset=([\w-]+)', m.get('content', ''), _as_re.I) and
                _as_re.search(r'charset=([\w-]+)', m.get('content', ''),
                              _as_re.I).group(1) or '').lower()
            hc = _as_re.search(r'charset=([\w-]+)', ctx.rs_ctype)
            if cs and hc and hc.group(1).lower() != cs and \
                    {cs, hc.group(1).lower()} != {'utf-8', 'utf8'}:
                ctx.add('html.meta', 'Info', 'Charset mismatch', 'meta charset',
                        f'header says {hc.group(1)}, page says {cs} (ZAP 90011)')


_AS_COMMENT_WORDS = _as_re.compile(
    r'\b(?:TODO|FIXME|BUG|HACK|XXX|password|passwd|pwd|admin|debug|secret|'
    r'api[_-]?key|token|username|user|db|database|select\s.+\sfrom|query|'
    r'internal|staging|backdoor|temp(?:orary)?|remove\s+before)\b', _as_re.I)


@_surface_rule('html.comments', ('INFO-05',), 615, 'ZAP 10027')
def _as_check_comments(ctx):
    h = _as_html(ctx)
    comments = list(h.comments) if h is not None else []
    for _where, js in _as_js_texts(ctx):
        comments += _as_re.findall(r'/\*(.{0,400}?)\*/', js, _as_re.S)[:200]
        comments += _as_re.findall(r'(?<![:"\'\w])//([^\n]{0,200})', js)[:500]
    hits = []
    for c in comments:
        m = _AS_COMMENT_WORDS.search(c)
        if m and not c.strip().startswith(('[if', '<![endif]', '#')):
            hits.append(' '.join(c.split())[:60])
    if hits:
        ctx.add('html.comments', 'Info', 'Suspicious comment', 'comments',
                f'{len(hits)} comment(s), e.g. "{hits[0]}"')


@_surface_rule('html.angular', ('CLNT-14',), 1336, 'Web security research (client-side template injection)')
def _as_check_csti(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    fw = h.ng or any(_as_re.search(r'angular(?:\.min)?\.js|/vue(?:\.min)?\.js|'
                                   r'vue@|angularjs', sc.get('src') or '', _as_re.I)
                     for sc in h.scripts)
    if not fw:
        return
    refl = [i for i in ctx.inputs if len(i['value']) >= 4 and i['kind'] != 'path'
            and i['value'] in ctx.rs_body]
    if refl:
        ctx.add('html.angular', 'High', 'Client-side template injection',
                _as_where(refl[0]), 'reflected into an AngularJS / Vue page '
                '(try {{constructor.constructor(\'alert(1)\')()}})')
    else:
        ctx.add('html.angular', 'Info', 'Client-side template injection',
                'page', 'AngularJS / Vue templates in the page')


# ── where a reflected value lands (XSS context) ──────────────────────────
def _as_reflect_context(body, pos, length):
    """'script' / 'style' / 'comment' / 'event:<attr>' / 'url:<attr>' /
    'attr:<attr>' / 'html' for the reflection at `pos`."""
    before = body[max(0, pos - 4000):pos]
    low = before.lower()
    for open_t, close_t, ctxname in (('<script', '</script', 'script'),
                                     ('<style', '</style', 'style'),
                                     ('<!--', '-->', 'comment')):
        o, c = low.rfind(open_t), low.rfind(close_t)
        if o > c:
            return ctxname
    lt, gt = before.rfind('<'), before.rfind('>')
    if lt > gt:                                    # inside a tag
        tag = before[lt:]
        m = (_as_re.search(r'([\w:-]+)\s*=\s*"[^"]*$', tag)
             or _as_re.search(r"([\w:-]+)\s*=\s*'[^']*$", tag)
             or _as_re.search(r'([\w:-]+)\s*=\s*[^\s"\'>]*$', tag))
        if m:
            attr = m.group(1).lower()
            if attr.startswith('on'):
                return 'event:' + attr
            if attr in ('href', 'src', 'action', 'formaction', 'data', 'srcdoc',
                        'poster', 'background', 'xlink:href'):
                return 'url:' + attr
            if attr == 'style':
                return 'style'
            return 'attr:' + attr
        return 'tag'
    return 'html'


_AS_CTX_FINDING = {
    'script': ('High', 'Reflected XSS', 'inside a <script> block (break out of '
               'the JS string)', ('INJT-01', 'CLNT-02')),
    'event': ('High', 'Reflected XSS', 'inside an event handler (ZAP 10043)',
              ('INJT-01',)),
    'url': ('High', 'Reflected XSS', 'in a URL attribute (javascript: URL)',
            ('INJT-01', 'CLNT-04')),
    'attr': ('Medium', 'Reflected XSS', 'inside an HTML attribute (ZAP 10031)',
             ('INJT-01',)),
    'tag': ('High', 'Reflected XSS', 'inside a tag (inject an attribute)',
            ('INJT-01',)),
    'style': ('Medium', 'CSS injection', 'inside CSS', ('CLNT-05',)),
    'comment': ('Low', 'HTML injection', 'inside an HTML comment (close it)',
                ('CLNT-03',)),
    'html': ('High', 'Reflected XSS', 'in the HTML text', ('INJT-01', 'CLNT-03')),
}
for _k, (_s, _c, _w, _t) in _AS_CTX_FINDING.items():
    _as_meta('reflect.ctx.' + _k, _t, 79, 'ZAP 10031, 10043')
del _k, _s, _c, _w, _t


@_surface_rule('reflect.context', ('INJT-01', 'CLNT-05'), 79, 'ZAP 10031, 10043')
def _as_check_reflect_context(ctx):
    if not ctx.has_resp or not ctx.is_html or not ctx.rs_body:
        return
    body = ctx.rs_body
    for inp in ctx.inputs:
        val = inp['value']
        if (inp['kind'] == 'path' or len(val) < 4
                or val.lower() in _AS_REFLECT_SKIP or _AS_NUM.match(val)):
            continue
        seen = set()
        start = 0
        for _n in range(20):
            pos = body.find(val, start)
            if pos < 0:
                break
            start = pos + len(val)
            kind = _as_reflect_context(body, pos, len(val))
            base = kind.split(':', 1)[0]
            if base in seen:
                continue
            seen.add(base)
            sev, cat, why, _w = _AS_CTX_FINDING[base]
            attr = kind.split(':', 1)[1] if ':' in kind else ''
            ctx.add('reflect.ctx.' + base, sev, cat, _as_where(inp),
                    'reflected ' + why + (f' [{attr}]' if attr else ''),
                    distinct=True)


# ══ JavaScript: DOM sources / sinks and browser features ══════════════════
_AS_JS_SOURCE = _as_re.compile(
    r'location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|'
    r'referrer|baseURI)|window\.name|URLSearchParams|\bevent\.data\b|'
    r'\be\.data\b|\bmsg\.data\b')
_AS_JS_SINK = _as_re.compile(
    r'\.innerHTML\s*[+]?=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|'
    r'document\.write(?:ln)?\s*\(|\beval\s*\(|new\s+Function\s*\(|'
    r'set(?:Timeout|Interval)\s*\(\s*["\'`]|\.html\s*\(|\$\(\s*(?:location|'
    r'decodeURI)|\.srcdoc\s*=|\bjQuery\.parseHTML\s*\(|\.append\s*\(\s*['
    r'"`]<|dangerouslySetInnerHTML|v-html|\[innerHTML\]|bypassSecurityTrust')
_AS_JS_REDIRECT = _as_re.compile(
    r'(?:location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|'
    r'window\.open\s*\()[^;\n]{0,160}?(?:location\.(?:hash|search)|'
    r'URLSearchParams|getParameter|\.get\(\s*["\'](?:url|next|redirect|return)'
    r')', _as_re.I)


_AS_JS_NAV = _as_re.compile(r'location(?:\.href)?\s*=(?!=)|location\.(?:assign|'
                            r'replace)\s*\(|window\.open\s*\(')


def _as_js_window(js, m, span=200):
    return js[max(0, m.start() - span):m.end() + span]


@_surface_rule('js.domxss', ('CLNT-01', 'CLNT-02'), 79, 'ZAP 10110 (dangerous JS functions)')
def _as_check_dom(ctx):
    for where, js in _as_js_texts(ctx):
        sinks = list(_AS_JS_SINK.finditer(js[:_AS_BODY_CAP]))
        if not sinks:
            continue
        flow = next((m for m in sinks if _AS_JS_SOURCE.search(_as_js_window(js, m))),
                    None)
        if flow is not None:
            ctx.add('js.domxss', 'High', 'DOM-based XSS', where,
                    'URL / message data near the sink "%s"'
                    % ' '.join(flow.group(0).split())[:30])
        elif _AS_JS_SOURCE.search(js):
            ctx.add('js.domxss', 'Medium', 'DOM-based XSS', where,
                    'DOM sources and sinks in the same script (%s)'
                    % ', '.join(dict.fromkeys(' '.join(m.group(0).split())[:16]
                                              for m in sinks[:3])))
        else:
            ctx.add('js.domxss', 'Low', 'Dangerous JS function', where,
                    ' '.join(sinks[0].group(0).split())[:30])


@_surface_rule('js.redirect', ('CLNT-04',), 601, 'MitMagick (WSTG)')
def _as_check_js_redirect(ctx):
    for where, js in _as_js_texts(ctx):
        js = js[:_AS_BODY_CAP]
        sink = next((m for m in _AS_JS_NAV.finditer(js)
                     if _AS_JS_SOURCE.search(_as_js_window(js, m, 240))), None)
        if _AS_JS_REDIRECT.search(js) or sink is not None:
            ctx.add('js.redirect', 'Medium', 'Client-side open redirect', where,
                    'navigates to a URL taken from the page URL')


@_surface_rule('js.features', ('CLNT-09', 'CLNT-10', 'CLNT-11', 'CLNT-15',
                               'CLNT-17', 'CLNT-18', 'WASM-01', 'INJT-21',
                               'CLNT-06', 'APIT-01', 'ATHN-12'), 749,
               'MitMagick (WSTG client side)')
def _as_check_js_features(ctx):
    for where, js in _as_js_texts(ctx):
        js = js[:_AS_BODY_CAP]
        for m in _as_re.finditer(r'addEventListener\(\s*["\']message["\']', js):
            if 'origin' not in js[m.end():m.end() + 600]:
                ctx.add('js.features', 'Medium', 'Web messaging', where,
                        'message listener without an origin check')
                break
        if _as_re.search(r'postMessage\([^;]{0,300},\s*["\']\*["\']', js):
            ctx.add('js.features', 'Low', 'Web messaging', where + ' (postMessage)',
                    'postMessage to any origin ("*")')
        m = _as_re.search(r'(?:local|session)Storage\.setItem\(\s*["\']([^"\']*(?:'
                          r'token|jwt|auth|sess|pass|secret|key|user)[^"\']*)',
                          js, _as_re.I)
        if m:
            ctx.add('js.features', 'Low', 'Browser storage', where,
                    f'stores "{m.group(1)[:30]}" in web storage (readable by XSS)')
        if 'serviceWorker.register' in js:
            ctx.add('js.features', 'Info', 'Service worker', where,
                    'registers a service worker (scope / importScripts)')
        if _as_re.search(r'WebAssembly\.(?:instantiate|compile)|["\'][^"\']+\.wasm["\']',
                         js):
            ctx.add('js.features', 'Info', 'WebAssembly', where,
                    'loads WebAssembly (Send to Disassembler)')
        ws = _as_re.findall(r'["\'`](wss?://[^"\'`\s]{3,120})', js) or \
            (['new WebSocket(…)'] if 'new WebSocket(' in js else [])
        if ws:
            ctx.add('js.features', 'Info', 'WebSocket', where,
                    'opens ' + ws[0][:70])
        if _as_re.search(r'window\.\w+\s*\|\|\s*[{\[]|document\.\w+\s*\|\|\s*[{\[]', js):
            ctx.add('js.features', 'Info', 'DOM clobbering', where,
                    'globals read through window.x || {} (clobberable by HTML)')
        if _as_re.search(r'(?:fetch|\.open|axios\.\w+|\$\.(?:get|post|ajax))\(\s*'
                         r'(?:["\'`][^"\'`]*["\'`]\s*\+|`[^`]*\$\{)[^)]{0,80}'
                         r'(?:location|URLSearchParams|params|query|hash)', js):
            ctx.add('js.features', 'Low', 'Client-side path traversal', where,
                    'request path built from URL data')
        if _as_re.search(r'(?:\$\.extend\(\s*true|_\.merge|_\.defaultsDeep|'
                         r'deepmerge|deepExtend)\s*\([^;]{0,200}(?:location|'
                         r'URLSearchParams|JSON\.parse)', js):
            ctx.add('js.features', 'Medium', 'Prototype pollution', where,
                    'deep merge of URL / JSON data (client-side gadget)')
        if _as_re.search(r'(?:script|iframe|img|link)\w*\.(?:src|href)\s*=\s*[^;]{0,120}'
                         r'(?:location\.(?:hash|search)|URLSearchParams)', js):
            ctx.add('js.features', 'Medium', 'Client-side resource manipulation',
                    where, 'script / frame URL taken from the page URL')
        if _as_re.search(r'navigator\.credentials\.(?:create|get)|'
                         r'PublicKeyCredential', js):
            ctx.add('js.features', 'Info', 'WebAuthn / passkeys', where,
                    'WebAuthn ceremony in the page')


# ══ secrets (gitleaks) and vulnerable libraries (retire.js) ═══════════════
_AS_DATA = {'loaded': False, 'gitleaks': None, 'retire': None}


def _as_load_data():
    """The bundled mitmagick_surface_data.json (build-surface-data.py), compiled
    once. Missing / unreadable → fallback secret rules, no library check."""
    if _AS_DATA['loaded']:
        return _AS_DATA
    _AS_DATA['loaded'] = True
    try:
        path = globals().get('resource_path', lambda *p: _as_os.path.join(*p))(
            'mitmagick_surface_data.json')
        with open(path, encoding='utf-8') as fh:
            data = _as_json.load(fh)
    except (OSError, ValueError) as e:
        dbg_warn('surface data file missing/unreadable; using fallback rules',
                 cat='surface', err=e)
        return _AS_DATA
    import warnings as _w
    rules = []
    with _w.catch_warnings():
        _w.simplefilter('ignore')
        for r in data.get('gitleaks', []):
            try:
                rules.append((r, _as_re.compile(r['regex']),
                              [_as_re.compile(a) for a in r.get('allow', [])]))
            except _as_re.error:
                continue
    _AS_DATA['gitleaks'] = rules
    libs = {}
    vrx = '[0-9][0-9a-z._\\-]*'
    for name, lib in (data.get('retire') or {}).items():
        ex = {}
        for kind, pats in lib['extractors'].items():
            comp = []
            for p in pats:
                try:
                    comp.append(_as_re.compile(p.replace('§§version§§',
                                                         '(?P<v>' + vrx + ')', 1)
                                               .replace('§§version§§', vrx)))
                except _as_re.error:
                    pass
            ex[kind] = comp
        libs[name] = {'extractors': ex, 'vulnerabilities': lib['vulnerabilities']}
    _AS_DATA['retire'] = libs
    dbg_ok('surface data loaded', cat='surface', gitleaks_rules=len(rules),
           retire_libs=len(libs))
    return _AS_DATA


def _as_secret_matches(text, limit=20):
    """[(description, masked match, severity)] for secrets in `text`."""
    data = _as_load_data()
    out = []
    if data['gitleaks'] is None:
        for _rid, _cat, sev, why, rx in _AS_FALLBACK_SECRETS:
            m = rx.search(text)
            if m:
                out.append((why, _as_mask(m.group(0)), sev))
        return out
    low = text.lower()
    for r, rx, allow in data['gitleaks']:
        kws = r.get('keywords') or []
        if kws and not any(k in low for k in kws):
            continue
        for m in rx.finditer(text):
            g = r.get('secretGroup') or (1 if m.re.groups else 0)
            try:
                secret = m.group(g) or m.group(0)
            except IndexError:
                secret = m.group(0)
            if r.get('entropy') and _as_entropy(secret.encode()) < r['entropy']:
                continue
            if any(a.search(secret) for a in allow) or any(
                    sw.lower() in secret.lower() for sw in r.get('stopwords', [])):
                continue
            sev = 'Medium' if r['id'].startswith('generic') else 'High'
            desc = r['id'].replace('-', ' ')
            out.append((desc, _as_mask(secret), sev))
            break
        if len(out) >= limit:
            break
    return out


def _as_mask(s):
    s = s.strip()
    return s[:4] + '…' + s[-2:] if len(s) > 10 else s[:3] + '…'


@_surface_rule('body.secrets', ('INFO-05', 'APIT-03'), 798, 'gitleaks')
def _as_check_secrets(ctx):
    texts = []
    if ctx.has_resp and ctx.rs_body:
        texts.append(('response body', ctx.rs_body))
    for where, text in texts:
        for desc, masked, sev in _as_secret_matches(text):
            ctx.add('body.secrets', sev, 'Exposed secret', where,
                    f'{desc} ({masked})', distinct=True)


def _as_version_key(v):
    """Sortable key: numeric parts compare as numbers, trailing .0s are
    ignored (3.5 == 3.5.0) and a pre-release tag sorts below the release
    (3.5.0-beta1 < 3.5.0) — retire.js' semantics."""
    nums, tags = [], []
    for p in _as_re.split(r'[.\-+_]', v or ''):
        m = _as_re.match(r'(\d+)(.*)', p)
        if m and not tags:
            nums.append((1, int(m.group(1)), m.group(2)))
        elif p:
            tags.append((0, 0, p))            # pre-release tag: below a number
    while nums and nums[-1] == (1, 0, ''):
        nums.pop()
    return nums + tags + [(0.5, 0, '')]       # end of version: above a tag


def _as_vulnerable(version, vulns):
    out = []
    vk = _as_version_key(version)
    for v in vulns:
        below, above = v.get('below'), v.get('atOrAbove')
        if below and not vk < _as_version_key(below):
            continue
        if above and vk < _as_version_key(above):
            continue
        out.append(v)
    return out


def _as_clean_version(v):
    """'3.4.1.min' / '2.2.4-slim.min' / '1.0.js' → the version number alone
    (the version pattern is greedy, so a file name's suffix can stick to it)."""
    return _as_re.sub(r'[.\-](?:min|js|slim|umd|esm|prod|production|dev|'
                      r'debug|bundle|full|core|pack(?:ed)?)\b.*$', '', v,
                      flags=_as_re.I).rstrip('.-_')


def _as_detect_libs(ctx):
    """{(library, version, where)} from script URLs / file names / contents."""
    data = _as_load_data()
    libs = data['retire'] or {}
    found = {}
    urls = [ctx.url]
    h = _as_html(ctx)
    if h is not None:
        urls += [sc['src'] for sc in h.scripts if sc.get('src')]
    js = [(w, t[:300_000]) for w, t in _as_js_texts(ctx)]
    for name, lib in libs.items():
        ex = lib['extractors']
        for u in urls:
            fname = u.rsplit('/', 1)[-1].split('?', 1)[0]
            for kind, target in (('uri', u), ('filename', fname)):
                for rx in ex.get(kind, ()):
                    m = rx.search(target)
                    if m and m.groupdict().get('v'):
                        where = ('script ' + fname) if u != ctx.url else 'this file'
                        found[(name, _as_clean_version(m.group('v')))] = where
        for where, text in js:
            for rx in ex.get('filecontent', ()):
                m = rx.search(text)
                if m and m.groupdict().get('v'):
                    found.setdefault((name, _as_clean_version(m.group('v'))), where)
                    break
    return found


@_surface_rule('lib.vulnerable', ('INFO-08', 'CLNT-01'), 1395, 'retire.js (ZAP 10003)')
def _as_check_libs(ctx):
    if not ctx.has_resp:
        return
    libs = (_as_load_data()['retire'] or {})
    for (name, version), where in _as_detect_libs(ctx).items():
        vulns = _as_vulnerable(version, libs[name]['vulnerabilities'])
        if not vulns:
            continue
        sevs = [v.get('severity', 'medium').lower() for v in vulns]
        sev = 'High' if {'high', 'critical'} & set(sevs) else \
            'Medium' if 'medium' in sevs else 'Low'
        cves = [c for v in vulns for c in v.get('cve', [])]
        ctx.add('lib.vulnerable', sev, 'Vulnerable JS library',
                f'{name} {version} ({where})',
                f'{len(vulns)} known issue(s)' + (': ' + ', '.join(cves[:3])
                                                   if cves else '')
                + (' — ' + vulns[0]['summary'][:60] if vulns[0].get('summary')
                   else ''))


# ══ response body: more disclosure (ZAP passive rules) ════════════════════
def _as_luhn(digits):
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


_AS_DISCLOSURE = (
    ('disc.hash', 'Password hash', 'High', 'password hash (ZAP 10097)',
     _as_re.compile(r'\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$[156]\$[./0-9A-Za-z]{0,16}'
                    r'\$[./0-9A-Za-z]{22,86}|\$argon2(?:id|i|d)\$[^\s"\'<]{20,}')),
    ('disc.path', 'Information disclosure', 'Low', 'full server path (ZAP 110009)',
     _as_re.compile(r'(?<![\w/])(?:/var/www|/home/[\w.-]+|/usr/local/[\w.-]+|/opt/'
                    r'[\w.-]+|/srv/[\w.-]+|/app/[\w.-]+)/[\w./-]+\.\w{1,6}\b|'
                    r'\b[A-Z]:\\\\?(?:inetpub|Users|Windows|Program Files|xampp|'
                    r'wamp\w*|www|projects?)\\\\?[\w\\\\. -]{3,}')),
    ('disc.php', 'Source code disclosure', 'Medium', 'PHP source in the response '
     '(ZAP 10099)', _as_re.compile(r'<\?php\s|<\?=\s*\$')),
    ('disc.ssi', 'SSI injection', 'Medium', 'server-side include directive',
     _as_re.compile(r'<!--#(?:include|exec|echo|config|set|printenv)\b', _as_re.I)),
    ('disc.cloud', 'Cloud storage', 'Info', 'cloud storage URL in the response',
     _as_re.compile(r'[\w.-]+\.s3[\w.-]*\.amazonaws\.com|s3://[\w.-]+|'
                    r'storage\.googleapis\.com/[\w.-]+|[\w-]+\.blob\.core\.windows\.'
                    r'net|[\w-]+\.digitaloceanspaces\.com', _as_re.I)),
    ('disc.bucket', 'Cloud storage', 'Medium', 'bucket listing / error page',
     _as_re.compile(r'<ListBucketResult|<Code>NoSuchBucket</Code>|<Code>'
                    r'AccessDenied</Code>.{0,200}<RequestId>|'
                    r'<EnumerationResults', _as_re.S)),
    ('disc.takeover', 'Subdomain takeover', 'Medium', 'unclaimed-service page',
     _as_re.compile(r"There isn't a GitHub Pages site here|NoSuchBucket|"
                    r'The specified bucket does not exist|No such app|'
                    r"herokucdn\.com/error-pages/no-such-app|Fastly error: unknown "
                    r'domain|Repository not found|The thing you were looking for is '
                    r'no longer here|Sorry, this shop is currently unavailable|'
                    r'Do you want to register \*?[\w.-]+\.wordpress\.com|'
                    r'project not found|The requested URL was not found on this '
                    r'server\. Did you mean|404 Web Site not found|'
                    r"isn't connected to a domain|Domain mapping upgrade for this "
                    r'domain not found|NXDOMAIN', _as_re.I)),
    ('disc.ssti', 'SSTI', 'Medium', 'template engine error',
     _as_re.compile(r'jinja2\.exceptions|TemplateSyntaxError|freemarker\.core\.|'
                    r'org\.apache\.velocity|Twig_Error|Twig\\\\Error|Smarty error|'
                    r'Liquid (?:syntax )?error|mako\.exceptions|Handlebars error|'
                    r'Thymeleaf|ERB::', _as_re.I)),
    ('disc.ldap', 'LDAP injection', 'Medium', 'LDAP error',
     _as_re.compile(r'javax\.naming\.|LDAPException|Invalid DN syntax|'
                    r'ldap_search\(|Bad search filter|supplied argument is not a '
                    r'valid ldap', _as_re.I)),
    ('disc.xpath', 'XPath injection', 'Medium', 'XPath error',
     _as_re.compile(r'XPathException|xmlXPathEval|SimpleXMLElement::xpath|'
                    r'Invalid predicate|XPath (?:syntax )?error', _as_re.I)),
    ('disc.code', 'Code injection', 'Low', 'interpreter error echoing code',
     _as_re.compile(r"eval\(\)'d code|at eval \(eval at|SyntaxError: (?:unexpected|"
                    r'invalid) .{0,40}line \d|NameError: name \'\w+\' is not defined',
                    _as_re.I)),
    ('disc.nosql', 'NoSQL injection', 'Medium', 'NoSQL / MongoDB error',
     _as_re.compile(r'MongoError|MongoServerError|E11000 duplicate key|CastError: '
                    r'Cast to ObjectId|BSONTypeError|CouchDB.{0,20}error', _as_re.I)),
    ('disc.format', 'Format string', 'Low', 'format-string artefacts in output',
     _as_re.compile(r'\(nil\)|0x[0-9a-f]{8,16}(?:\.0x[0-9a-f]{8,16}){2,}', _as_re.I)),
)
_as_meta('disc.hash', ('CRYP-04', 'INFO-05'), 916, 'ZAP 10097')
_as_meta('disc.path', ('INFO-05', 'ERRH-01'), 209, 'ZAP 110009')
_as_meta('disc.php', ('INFO-05',), 540, 'ZAP 10099')
_as_meta('disc.ssi', ('INJT-07',), 97, 'MitMagick (WSTG)')
_as_meta('disc.cloud', ('CONF-09',), 200, 'MitMagick (WSTG)')
_as_meta('disc.bucket', ('CONF-09',), 284, 'MitMagick (WSTG)')
_as_meta('disc.takeover', ('CONF-08',), 350, 'can-i-take-over-xyz fingerprints')
_as_meta('disc.ssti', ('INJT-17', 'ERRH-01'), 1336, 'MitMagick (WSTG)')
_as_meta('disc.ldap', ('INJT-05', 'ERRH-01'), 90, 'MitMagick (WSTG)')
_as_meta('disc.xpath', ('INJT-08', 'ERRH-01'), 643, 'MitMagick (WSTG)')
_as_meta('disc.code', ('INJT-10', 'ERRH-01'), 94, 'MitMagick (WSTG)')
_as_meta('disc.nosql', ('INJT-04', 'ERRH-01'), 943, 'Web security research (NoSQL injection)')
_as_meta('disc.format', ('INJT-12',), 134, 'MitMagick (WSTG)')


# card-shaped: starts 3/4/5/6, 13–19 digits in groups of 4 (or one run)
_AS_CARD = _as_re.compile(r'(?<![\d.])[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?![\d.])')


@_surface_rule('body.disclosure', ('INFO-05',), 200, 'ZAP passive rules')
def _as_check_disclosure(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    body = ctx.rs_body
    for rid, cat, sev, why, rx in _AS_DISCLOSURE:
        m = rx.search(body)
        if m:
            ctx.add(rid, sev, cat, 'response body',
                    f'{why}: {" ".join(m.group(0).split())[:50]}', distinct=True)
    emails = set(_as_re.findall(r'[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})*\.'
                                r'[a-z]{2,10}\b', body[:500_000], _as_re.I))
    emails = {e for e in emails if not _as_re.search(
        r'@(?:example\.|domain\.|email\.com|sentry|[\w.-]*\.(?:png|jpe?g|gif|svg|'
        r'webp))', e, _as_re.I)}
    if emails:
        ctx.add('body.pii', 'Info', 'PII disclosure', 'response body',
                f'{len(emails)} email address(es), e.g. {sorted(emails)[0]}',
                distinct=True)
    for m in _AS_CARD.finditer(body[:500_000]):
        digits = _as_re.sub(r'\D', '', m.group(0))
        if 13 <= len(digits) <= 19 and digits[0] in '3456' and _as_luhn(digits) \
                and len(set(digits)) > 3:
            ctx.add('body.pii', 'High', 'PII disclosure', 'response body',
                    'credit-card-like number (Luhn valid, ZAP 10062): '
                    + digits[:4] + '…' + digits[-4:], distinct=True)
            break


_as_meta('body.pii', ('INFO-05', 'APIT-03'), 359, 'ZAP 10062')


@_surface_rule('body.exif', ('INFO-05',), 200, 'ZAP 10103')
def _as_check_exif(ctx):
    data = getattr(ctx.node, 'resp_bytes', None)
    if not data or not ctx.rs_ctype.startswith('image/'):
        return
    head = bytes(data[:65536])
    if b'Exif\x00\x00' in head and (b'\x88\x25' in head or b'\x25\x88' in head):
        ctx.add('body.exif', 'Info', 'Image metadata', 'response body',
                'EXIF with GPS location data')
    elif b'Exif\x00\x00' in head:
        ctx.add('body.exif', 'Info', 'Image metadata', 'response body',
                'EXIF metadata (camera / software / author)')


_AS_SENSITIVE_KEYS = _as_re.compile(
    r'^(?:password|passwd|pwd|password_hash|passwordhash|hash|salt|secret|'
    r'client_secret|api_?key|apikey|private_?key|access_token|refresh_token|'
    r'token|otp|otp_secret|mfa_secret|totp_secret|ssn|social_security|cpf|'
    r'credit_?card|card_number|cc_number|cvv|iban|dob|date_of_birth|'
    r'reset_token|verification_code|is_admin|isadmin|role|roles|permissions|'
    r'internal_id|stripe_customer_id)$', _as_re.I)


def _as_resp_json(ctx):
    if getattr(ctx, '_rjson', False) is not False:
        return ctx._rjson
    ctx._rjson = None
    body = ctx.rs_body.lstrip() if ctx.has_resp else ''
    if body[:1] in '{[' and ('json' in ctx.rs_ctype or not ctx.rs_ctype or
                             'javascript' in ctx.rs_ctype or 'text' in ctx.rs_ctype):
        try:
            ctx._rjson = _as_json.loads(body[:_AS_BODY_CAP])
        except ValueError:
            dbg('response body not valid JSON', cat='surface', body_len=len(body))
            ctx._rjson = None
    return ctx._rjson


@_surface_rule('api.exposure', ('APIT-03', 'INJT-19', 'CONF-13'), 213,
               'OWASP API3:2023 (excessive data exposure)')
def _as_check_exposure(ctx):
    data = _as_resp_json(ctx)
    if data is None:
        return
    keys = [str(k) for k in _as_json_keys(data)]
    sens = sorted({k for k in keys if _AS_SENSITIVE_KEYS.match(k)})
    if sens:
        sev = 'High' if any(_as_re.match(r'(?i)pass|hash|salt|secret|private|'
                                         r'otp|mfa|totp|reset|cvv|card|cc_', k)
                            for k in sens) else 'Medium'
        ctx.add('api.exposure', sev, 'Excessive data exposure', 'response JSON',
                'sensitive field(s): ' + ', '.join(sens[:6]))
    flags = sorted({k for k in keys if _as_re.search(
        r'(?i)^(?:feature|flags?|beta|experiment|enable_|is_enabled|toggle)', k)})
    if flags:
        ctx.add('api.exposure', 'Info', 'Feature flags', 'response JSON',
                'client sees flag(s): ' + ', '.join(flags[:5]))
    if ctx.method in _AS_STATE_METHODS and ctx.json_body is not None and \
            isinstance(data, dict):
        sent = {str(k) for k in _as_json_keys(ctx.json_body)}
        extra = [k for k in data if k not in sent and _as_re.search(
            r'(?i)role|admin|owner|verified|status|plan|tier|permission|balance|'
            r'credit|price|scope|group', k)]
        if extra:
            ctx.add('api.exposure', 'Medium',
                    'Privilege escalation / Mass assignment', 'response JSON',
                    'object has writable-looking fields not sent: '
                    + ', '.join(extra[:5]))


@_surface_rule('body.xssi', ('CLNT-12',), 352, 'MitMagick (WSTG XSSI)')
def _as_check_xssi(ctx):
    if not ctx.has_resp or not ctx.rq('Cookie') or ctx.rq('Authorization'):
        return
    body = ctx.rs_body.lstrip()
    if not body or body.startswith((")]}'", 'while(1)', 'for(;;)', '&&&')):
        return
    if 'javascript' in ctx.rs_ctype and _as_re.search(
            r'(?:var|let|const)\s+\w+\s*=\s*[\[{]', body[:4000]):
        ctx.add('body.xssi', 'Low', 'Cross-site script inclusion', 'response body',
                'cookie-authenticated script that assigns data (includable '
                'cross-site)')
    elif body.startswith('[') and ('json' in ctx.rs_ctype or
                                   'javascript' in ctx.rs_ctype):
        ctx.add('body.xssi', 'Low', 'Cross-site script inclusion', 'response body',
                'cookie-authenticated JSON array without an anti-XSSI prefix')


@_surface_rule('body.metafiles', ('INFO-03', 'CONF-04'), 200, 'MitMagick (WSTG)')
def _as_check_metafiles(ctx):
    if not ctx.has_resp or ctx.status != 200 or not ctx.rs_body:
        return
    p = ctx.path.lower()
    if p.endswith('/robots.txt'):
        dis = [line.split(':', 1)[1].strip() for line in ctx.rs_body.splitlines()
               if line.lower().startswith('disallow:') and line.split(':', 1)[1].strip()]
        if dis:
            ctx.add('body.metafiles', 'Low', 'Hidden paths', 'robots.txt',
                    f'{len(dis)} Disallow path(s), e.g. ' + ', '.join(dis[:4]))
    elif p.endswith(('sitemap.xml', 'sitemap_index.xml')):
        n = ctx.rs_body.count('<loc>')
        ctx.add('body.metafiles', 'Info', 'Hidden paths', 'sitemap',
                f'{n} URL(s) listed')
    elif p.endswith('security.txt'):
        ctx.add('body.metafiles', 'Info', 'Security contact', 'security.txt',
                'disclosure policy / contact')
    elif p.endswith(('/.git/head', '/.git/config', '/.svn/entries', '/.env',
                     '/.ds_store', '/web.config', '/phpinfo.php')):
        ctx.add('body.metafiles', 'High', 'Backup / sensitive file', 'URL path',
                'sensitive file served: ' + p.rsplit('/', 1)[-1])
    if _as_re.search(r'<title>phpinfo\(\)|PHP Version \d.*<table', ctx.rs_body[:20000]):
        ctx.add('body.metafiles', 'Medium', 'Information disclosure', 'response body',
                'phpinfo() output')


@_surface_rule('body.csv', ('INJT-20',), 1236, 'MitMagick (WSTG)')
def _as_check_csv(ctx):
    if not ctx.has_resp:
        return
    disp = ctx.rs('Content-Disposition').lower()
    if 'csv' in ctx.rs_ctype or 'spreadsheet' in ctx.rs_ctype or \
            _as_re.search(r'\.(?:csv|xlsx?|ods)\b', disp):
        ctx.add('body.csv', 'Low', 'CSV / formula injection', 'response',
                'spreadsheet export — user data starting with = + - @ runs as a '
                'formula')


# ══ authentication, sessions and APIs ═════════════════════════════════════
import zlib as _as_zlib


def _as_param(ctx, *names):
    """First input (query / body / json) whose bare name is one of `names`."""
    low = {n.lower() for n in names}
    return next((i for i in ctx.inputs if i['kind'] in ('query', 'body', 'json',
                                                       'multipart')
                 and i['key'].lower() in low), None)


def _as_path_has(ctx, rx):
    return bool(_as_re.search(rx, ctx.path, _as_re.I))


@_surface_rule('req.stored', ('INJT-02',), 79, 'MitMagick (WSTG stored XSS)')
def _as_check_stored(ctx):
    if ctx.method not in _AS_STATE_METHODS:
        return
    for inp in ctx.inputs:
        if inp['kind'] in ('body', 'json', 'multipart') and not inp.get('file') \
                and inp['key'].lower() in _AS_FREE_TEXT and inp['value']:
            ctx.add('req.stored', 'Low', 'Stored XSS', _as_where(inp),
                    'free text the server stores — check every page that shows it')


@_surface_rule('auth.jwt', ('SESS-10',), 347, 'Web security research (JWT attacks)')
def _as_check_jwt_deep(ctx):
    seen = set()
    sources = [(_as_where(i), i['value']) for i in ctx.inputs]
    sources += [(f'header "{k}"', v) for _lk, k, v in ctx.rq_hl]
    if ctx.has_resp and ctx.rs_body:
        sources.append(('response body', ctx.rs_body[:200_000]))
    for where, text in sources:
        for m in _AS_JWT.finditer(text or ''):
            tok = m.group(0)
            if (where, tok) in seen:
                continue
            seen.add((where, tok))
            head, payload = _as_jwt_parts(tok)
            alg = str(head.get('alg', '')).lower()
            if alg == 'none' or tok.endswith('.'):
                ctx.add('auth.jwt', 'High', 'JWT attacks', where,
                        'unsigned token (alg none / empty signature)', distinct=True)
            for h, why in (('jku', 'key URL in the header (jku injection / SSRF)'),
                           ('x5u', 'certificate URL in the header (x5u injection)'),
                           ('jwk', 'embedded key (jwk header injection)'),
                           ('kid', 'kid header (path traversal / SQLi in key '
                                   'lookup)')):
                if h in head:
                    ctx.add('auth.jwt', 'High' if h != 'kid' else 'Medium',
                            'JWT attacks', where, why, distinct=True)
            if payload and 'exp' not in payload:
                ctx.add('auth.jwt', 'Medium', 'JWT attacks', where,
                        'no exp claim — the token never expires', distinct=True)
            priv = [k for k in payload if _as_re.match(
                r'(?i)role|roles|admin|is_admin|isadmin|scope|groups|permissions|'
                r'tier|plan', k)]
            if priv:
                ctx.add('auth.jwt', 'Medium', 'JWT attacks', where,
                        'authorization claims in the token: ' + ', '.join(priv[:4]),
                        distinct=True)
            secret = [k for k in payload if _as_re.match(
                r'(?i)pass|pwd|secret|ssn|card|cpf|otp', k)]
            if secret:
                ctx.add('auth.jwt', 'High', 'Excessive data exposure', where,
                        'sensitive claims in a readable token: '
                        + ', '.join(secret[:4]), distinct=True)
            if where == 'response body':
                ctx.add('auth.jwt', 'Info', 'JWT attacks', where,
                        'server issues a JWT here (%s)' % (alg.upper() or '?'),
                        distinct=True)


@_surface_rule('auth.oauth', ('ATHZ-05', 'ATHN-13'), 346, 'Web security research (OAuth), RFC 9700')
def _as_check_oauth(ctx):
    rt = _as_param(ctx, 'response_type')
    cid = _as_param(ctx, 'client_id')
    redir = _as_param(ctx, 'redirect_uri', 'redirect_url')
    if rt or (cid and redir):
        where = 'OAuth request'
        rtv = (rt['value'] if rt else '').lower()
        ctx.add('auth.oauth', 'Medium', 'OAuth / OpenID Connect', where,
                'authorization request — test redirect_uri validation, state, '
                'scope upgrade')
        if not _as_param(ctx, 'state'):
            ctx.add('auth.oauth', 'High', 'OAuth / OpenID Connect', where,
                    'no state parameter (login CSRF / account linking)',
                    distinct=True)
        if 'token' in rtv.split() or 'id_token' in rtv.split():
            ctx.add('auth.oauth', 'Medium', 'OAuth / OpenID Connect', where,
                    'implicit flow (%s) — tokens in the URL fragment' % rtv,
                    distinct=True)
            if 'id_token' in rtv and not _as_param(ctx, 'nonce'):
                ctx.add('auth.oauth', 'Medium', 'OAuth / OpenID Connect', where,
                        'id_token requested without a nonce (replay)', distinct=True)
        if rtv == 'code' and not _as_param(ctx, 'code_challenge'):
            ctx.add('auth.oauth', 'Low', 'OAuth / OpenID Connect', where,
                    'code flow without PKCE (code interception)', distinct=True)
        if redir and redir['value'] and not _as_same_site(ctx, redir['value']):
            ctx.add('auth.oauth', 'Info', 'OAuth / OpenID Connect', where,
                    'redirect_uri points to ' + (_as_urlparse(redir['value']).hostname
                                                 or redir['value'][:40]),
                    distinct=True)
    for name in ('code', 'access_token', 'id_token'):
        i = _as_param(ctx, name)
        if i and i['kind'] == 'query' and i['value'] and (name != 'code' or
                                                          _as_param(ctx, 'state')):
            ctx.add('auth.oauth', 'Medium', 'OAuth / OpenID Connect', _as_where(i),
                    f'{name} in the URL (leaks through Referer / logs)')
    loc = ctx.rs('Location')
    if loc and _as_re.search(r'[#?&](?:access_token|id_token)=', loc):
        ctx.add('auth.oauth', 'Medium', 'OAuth / OpenID Connect', 'header "Location"',
                'token delivered in the redirect URL')
    if ctx.path.lower().endswith(('/.well-known/openid-configuration',
                                  '/.well-known/oauth-authorization-server')):
        ctx.add('auth.oauth', 'Info', 'OAuth / OpenID Connect', 'URL path',
                'provider metadata — lists endpoints, grant types, '
                'registration_endpoint (dynamic client registration SSRF)')


@_surface_rule('auth.saml', ('ATHN-11',), 347, 'ZAP 10070, Web security research (SAML)')
def _as_check_saml(ctx):
    for i in ctx.inputs:
        if i['key'] not in ('SAMLRequest', 'SAMLResponse') or not i['value']:
            continue
        raw = _as_b64_decode(i['value'].replace(' ', '+')) or b''
        xml = ''
        for attempt in (lambda b: b, lambda b: _as_zlib.decompress(b, -15)):
            try:
                xml = attempt(raw).decode('utf-8', 'replace')
                if '<' in xml:
                    break
            except Exception:
                dbg('SAML decode attempt failed; trying next', cat='surface')
                continue
        signed = 'Signature' in xml
        why = 'SAML message' + ('' if not xml else
                                ' — signed' if signed else ' — NO signature found')
        ctx.add('auth.saml', 'High' if xml and not signed and
                i['key'] == 'SAMLResponse' else 'Medium', 'SAML', _as_where(i),
                why + ' (test signature wrapping, comment injection, XXE)')
    rs = _as_param(ctx, 'RelayState')
    if rs and _AS_URLVAL.match(rs['value']):
        ctx.add('auth.saml', 'Medium', 'SSRF / Open Redirect', _as_where(rs),
                'RelayState is a URL (open redirect after login)')


_AS_AUTH_ENDPOINTS = (
    ('reset', r'(?:forgot|reset|recover|lost)[-_]?(?:password|pass|pwd)?|'
              r'password[-_]?(?:reset|recovery)', 'Password reset',
     ('ATHN-08',), 'reset flow — token strength / reuse, Host header in the link, '
                   'user parameter swap'),
    ('register', r'register|sign[-_]?up|create[-_]?account|enrol', 'Registration',
     ('IDNT-02', 'IDNT-01', 'INJT-24'), 'registration — duplicate / Unicode-'
                                         'normalised usernames, role fields'),
    ('invite', r'invite|provision|add[-_]?user|users/new', 'Account provisioning',
     ('IDNT-03',), 'who may create accounts / with which role'),
    ('verify', r'verify|confirm|activate|validate[-_]?email',
     'Email verification', ('IDNT-05',), 'verification link — token reuse, '
                                         'skip, change email after'),
    ('login', r'log[-_]?in|sign[-_]?in|auth(?:enticate)?$|session(?:s)?$|'
              r'/token$', 'Login', ('ATHN-03', 'ATHN-01'),
     'login — default credentials, auth bypass, response manipulation'),
    ('logout', r'log[-_]?out|sign[-_]?out', 'Logout', ('SESS-06',),
     'logout — is the session really invalidated server-side?'),
    ('mfa', r'mfa|2fa|two[-_]?factor|otp|totp|verify[-_]?code', 'MFA',
     ('ATHN-10',), 'second factor — brute force, skip the step, code reuse'),
    ('question', r'security[-_]?question|secret[-_]?question', 'Security questions',
     ('ATHN-07',), 'guessable answers'),
)
for _k, _rx, _c, _w, _why in _AS_AUTH_ENDPOINTS:
    _as_meta('auth.flow.' + _k, _w, 287, 'MitMagick (WSTG identity / authn)')
del _k, _rx, _c, _w, _why


@_surface_rule('auth.flows', ('ATHN-08', 'IDNT-04'), 287, 'MitMagick (WSTG)')
def _as_check_auth_flows(ctx):
    path = ctx.path.lower()
    names = {i['key'].lower() for i in ctx.inputs}
    for key, rx, cat, _w, why in _AS_AUTH_ENDPOINTS:
        if _as_re.search(r'(?:^|/)[\w.-]*(?:%s)[\w.-]*(?:/|$)' % rx, path) or (
                key == 'mfa' and names & {'otp', 'totp', 'mfa_code', '2fa_code',
                                          'verification_code', 'code_2fa'}) or (
                key == 'question' and names & {'security_question',
                                               'security_answer', 'answer'}):
            ctx.add('auth.flow.' + key, 'Low', cat, 'endpoint', why)
            if key in ('reset', 'verify') and any(
                    i['kind'] == 'query' and _as_re.search(r'(?i)token|code|key|hash',
                                                          i['name'])
                    for i in ctx.inputs):
                ctx.add('auth.flow.' + key, 'Medium', 'Sensitive data in URL',
                        'endpoint', f'{cat.lower()} token in the URL (Referer / logs)')
            if key in ('login', 'reset', 'register') and ctx.has_resp and \
                    _as_re.search(r"(?i)user(?:name)? (?:not found|does not exist|"
                                  r"doesn't exist|unknown)|no (?:such )?(?:user|"
                                  r"account)|(?:already|is) (?:registered|taken|in "
                                  r"use)|invalid (?:user|username|email)\b|"
                                  r"incorrect password", ctx.rs_body[:50000]):
                ctx.add('auth.enum', 'Medium', 'Account enumeration', 'response body',
                        'the answer tells whether the account exists')
            if key == 'mfa' and ctx.has_resp and _as_re.search(
                    r'"(?:otp|code|mfa_code|totp)"\s*:\s*"?\d{4,8}', ctx.rs_body[:50000]):
                ctx.add('auth.flow.mfa', 'High', 'MFA', 'response body',
                        'the one-time code is in the response')
            if key == 'logout' and ctx.has_resp:
                cleared = any(_as_re.search(r'(?i)max-age=0|expires=[^;]*19[0-9]{2}|'
                                            r'expires=thu, 01 jan 1970', c)
                              for c in ctx.rs_all('Set-Cookie'))
                if not cleared:
                    ctx.add('auth.flow.logout', 'Low', 'Logout', 'response',
                            'logout response does not expire the session cookie')
            if key == 'login' and ctx.has_resp and ctx.method == 'POST' and \
                    ctx.status in (200, 302, 303) and any(
                        _AS_SESSION_COOKIE.search(i['name']) for i in ctx.inputs
                        if i['kind'] == 'cookie') and not any(
                        _AS_SESSION_COOKIE.search(c.split('=', 1)[0])
                        for c in ctx.rs_all('Set-Cookie')):
                ctx.add('auth.fixation', 'Medium', 'Session fixation', 'response',
                        'login keeps the pre-login session cookie (no new one set)')
    h = _as_html(ctx)
    if h is not None:
        title = _as_re.search(r'<title>([^<]{0,120})', ctx.rs_body[:20000], _as_re.I)
        t = title.group(1) if title else ''
        if any(x['type'] == 'password' for f in h.forms for x in f['inputs']) and \
                _as_re.search(r'(?i)tomcat|jenkins|phpmyadmin|grafana|kibana|'
                              r'rabbitmq|jboss|weblogic|glassfish|webmin|cpanel|'
                              r'plesk|router|airflow|sonarqube|nexus|portainer|'
                              r'pfsense|fortinet|zabbix|nagios|wordpress', t + ' '
                              + ctx.rs('Server')):
            ctx.add('auth.default', 'Medium', 'Default credentials', 'login page',
                    f'product login ("{t.strip()[:40]}") — try its default '
                    'credentials')


_as_meta('auth.enum', ('IDNT-04',), 204, 'MitMagick (WSTG)')
_as_meta('auth.fixation', ('SESS-03',), 384, 'MitMagick (WSTG)')
_as_meta('auth.default', ('ATHN-01',), 1392, 'MitMagick (WSTG)')


@_surface_rule('sess.token', ('SESS-01', 'ATHN-04'), 330, 'MitMagick (WSTG session)')
def _as_check_session_tokens(ctx):
    vals = [(f'cookie "{i["name"]}"', i['name'], i['value']) for i in ctx.inputs
            if i['kind'] == 'cookie']
    for line in ctx.rs_all('Set-Cookie'):
        k, _s, rest = line.partition('=')
        vals.append((f'cookie "{k.strip()}"', k.strip(), rest.split(';', 1)[0]))
    for where, name, v in vals:
        if not _AS_SESSION_COOKIE.search(name) or not v or _AS_JWT.search(v):
            continue
        if _AS_NUM.match(v) or (len(v) < 16 and _as_entropy(v.encode()) < 3.0):
            ctx.add('sess.token', 'High', 'Weak session token', where,
                    f'short / predictable session value ({len(v)} chars)')
        elif _as_b64_json(v) or _as_re.search(r'(?i)(?:user|uid|role|admin)[=:]', v):
            ctx.add('sess.token', 'High', 'Weak session token', where,
                    'session value carries readable user data')
        if _as_re.search(r'(?i)remember|persist|keep', name):
            ctx.add('sess.token', 'Low', 'Remember-me token', where,
                    'long-lived login token — check what it encodes')


@_surface_rule('api.spec', ('APIT-01',), 200, 'MitMagick (WSTG API recon)')
def _as_check_api_spec(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    head = ctx.rs_body[:4000]
    if _as_re.search(r'"(?:swagger|openapi)"\s*:\s*"\d', head) or \
            _as_re.search(r'^(?:swagger|openapi):\s*["\']?\d', head, _as_re.M):
        ctx.add('api.spec', 'Medium', 'API documentation', 'response body',
                'OpenAPI / Swagger document — every endpoint and parameter listed')
    elif _as_re.search(r'<(?:wsdl:)?definitions[^>]+(?:wsdl|soap)', head, _as_re.I):
        ctx.add('api.spec', 'Medium', 'API documentation', 'response body',
                'WSDL — SOAP operations listed (ZAP 90030)')
    elif _as_re.search(r'swagger-ui|redoc|graphiql|graphql-playground|'
                       r'altair-graphql', head, _as_re.I):
        ctx.add('api.spec', 'Medium', 'API documentation', 'response body',
                'interactive API console')
    m = _as_re.search(r'/(?:api/)?v(\d+)(?:\.\d+)?/', ctx.path)
    if m and int(m.group(1)) > 1:
        ctx.add('api.spec', 'Low', 'Old API version', 'URL path',
                f'versioned API (v{m.group(1)}) — older versions may lack fixes')


@_surface_rule('api.auth', ('APIT-05', 'APIT-04', 'APIT-06'), 306, 'OWASP API Top 10 2023')
def _as_check_api_auth(ctx):
    data = _as_resp_json(ctx)
    is_api = data is not None or _as_re.search(r'/(?:api|rest|v\d+)/', ctx.path)
    if not is_api or not ctx.has_resp:
        return
    if not ctx.authed and ctx.status == 200 and isinstance(data, (dict, list)) and \
            any(_as_re.match(r'(?i)email|user|account|phone|address|owner|orders?$',
                             str(k)) for k in _as_json_keys(data)):
        ctx.add('api.auth', 'Medium', 'Missing API authentication', 'request',
                'user data returned to a request with no credentials')
    if _as_re.search(r'/(?:admin|internal|manage|private|debug|actuator)\b',
                     ctx.path, _as_re.I):
        ctx.add('api.auth', 'Medium', 'Function-level authorization', 'URL path',
                'administrative API function — call it as a normal user')
    rl = [k for lk, k, _v in ctx.rs_hl if lk.startswith(('x-ratelimit', 'ratelimit',
                                                         'retry-after'))]
    if rl:
        ctx.add('api.auth', 'Info', 'Rate limiting', 'response headers',
                'rate-limit headers (%s) — check per-IP / per-user, bypass with '
                'X-Forwarded-For' % rl[0])
    elif _as_re.search(r'log[-_]?in|sign[-_]?in|otp|2fa|reset|token|verify',
                       ctx.path, _as_re.I) and ctx.method == 'POST':
        ctx.add('api.auth', 'Low', 'Rate limiting', 'response headers',
                'no rate-limit headers on a credential endpoint (brute force)')


@_surface_rule('api.webhook', ('APIT-09',), 345, 'MitMagick (WSTG)')
def _as_check_webhook(ctx):
    if not _as_re.search(r'webhook|hook|callback|notify|ipn', ctx.path, _as_re.I):
        return
    sig = any(_as_re.search(r'(?i)signature|x-hub-|stripe-|hmac|x-slack-',
                            k) for _lk, k, _v in ctx.rq_hl)
    ctx.add('api.webhook', 'Low' if sig else 'Medium', 'Inbound webhook', 'endpoint',
            'signed (check verification / replay)' if sig else
            'no signature header — forge events')


@_surface_rule('api.grpc', ('APIT-10',), 200, 'MitMagick (WSTG gRPC)')
def _as_check_grpc(ctx):
    ct = ctx.rq_ctype + ' ' + ctx.rs_ctype
    if 'grpc' in ct or ctx.rs('grpc-status') or ctx.rq('grpc-timeout'):
        ctx.add('api.grpc', 'Medium', 'gRPC', 'request',
                'gRPC%s — try server reflection to list services'
                % ('-Web' if 'grpc-web' in ct else ''))


@_surface_rule('api.graphql', ('APIT-99',), 200, 'Web security research (GraphQL)')
def _as_check_graphql_deep(ctx):
    if not ctx.has_resp:
        return
    body = ctx.rs_body[:200_000]
    if '"__schema"' in body or '"__type"' in body:
        ctx.add('api.graphql', 'High', 'GraphQL', 'response body',
                'introspection is enabled — full schema exposed', distinct=True)
    if _as_re.search(r'Did you mean ["\\]', body):
        ctx.add('api.graphql', 'Medium', 'GraphQL', 'response body',
                'field suggestions on (schema recovery without introspection)',
                distinct=True)
    if isinstance(ctx.json_body, list) and ctx.json_body and \
            isinstance(ctx.json_body[0], dict) and 'query' in ctx.json_body[0]:
        ctx.add('api.graphql', 'Medium', 'GraphQL', 'request',
                f'batched queries ({len(ctx.json_body)}) — rate-limit bypass',
                distinct=True)
    if ctx.method == 'GET' and _as_param(ctx, 'query') and \
            'graphql' in ctx.path.lower():
        ctx.add('api.graphql', 'Medium', 'GraphQL', 'request',
                'GraphQL over GET — CSRF on mutations', distinct=True)


@_surface_rule('ws.upgrade', ('CLNT-09',), 1385, 'Web security research (WebSockets)')
def _as_check_websocket(ctx):
    if ctx.rq('Upgrade').lower() != 'websocket':
        return
    origin = ctx.rq('Origin')
    if ctx.rq('Cookie') and not any(i['kind'] == 'query' and _AS_CSRF_NAME.search(
            i['name']) for i in ctx.inputs):
        ctx.add('ws.upgrade', 'Medium', 'WebSocket', 'handshake',
                'cookie-authenticated handshake without a token — cross-site '
                'WebSocket hijacking (check the Origin check)', distinct=True)
    if not origin:
        ctx.add('ws.upgrade', 'Low', 'WebSocket', 'handshake', 'no Origin sent',
                distinct=True)
    if any(i['kind'] == 'query' and _AS_SENSITIVE_NAME.match(i['key'])
           for i in ctx.inputs):
        ctx.add('ws.upgrade', 'Medium', 'WebSocket', 'handshake',
                'credential in the WebSocket URL', distinct=True)
    ctx.add('ws.upgrade', 'Info', 'WebSocket', 'handshake',
            'messages are inputs too — test them in the Repeater (WS mode)',
            distinct=True)


@_surface_rule('api.llm', ('INJT-10', 'APIT-01'), 1427, 'Web security research (Web LLM attacks)')
def _as_check_llm(ctx):
    body = ctx.rq_body[:20000]
    if _as_re.search(r'/(?:chat|completions?|llm|ai|assistant|copilot|prompt|'
                     r'gpt|bot)(?:/|$)', ctx.path, _as_re.I) or _as_re.search(
            r'"role"\s*:\s*"(?:user|system)"|"prompt"\s*:', body):
        ctx.add('api.llm', 'Medium', 'LLM prompt injection', 'endpoint',
                'talks to a language model — prompt injection, tool abuse, '
                'data leakage')


@_surface_rule('body.wasm', ('WASM-01', 'WASM-02', 'WASM-03'), 200, 'MitMagick (WSTG WebAssembly)')
def _as_check_wasm(ctx):
    data = getattr(ctx.node, 'resp_bytes', None) or b''
    if 'wasm' in ctx.rs_ctype or ctx.path.lower().endswith('.wasm') or \
            bytes(data[:4]) == b'\x00asm' or ctx.rs_body[:4] == '\x00asm':
        ctx.add('body.wasm', 'Medium', 'WebAssembly', 'response body',
                'WebAssembly module — Send to Disassembler (imports, memory, '
                'string constants)')


# ══ Scanner issue gaps, batch 1: DOM sink families, requests, cookies ══════
# DOM-based issue families after published DOM-based vulnerability research
# and a scanner's issue list (one family per sink kind). A family is reported when a
# controllable source sits near one of its sinks; the few that are dangerous
# on their own are also reported without one.
_AS_DOM_SOURCES = _as_re.compile(
    r'(?<!\w)location\b(?!\s*=[^=])|document\.(?:URL|documentURI|URLUnencoded|baseURI|'
    r'referrer|cookie)|window\.name|URLSearchParams|(?:local|session)Storage\.'
    r'getItem|indexedDB|\b(?:event|e|evt|msg|message)\.data\b|'
    r'history\.state')

# (key, category, severity with a source near, severity without (None = skip),
#  WSTG, CWE, scanner issue name, sink regex)
_AS_DOM_FAMILIES = (
    ('jsinj', 'DOM-based JavaScript injection', 'High', None, ('CLNT-02',), 94,
     'JavaScript injection (DOM-based)',
     r'\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(|set(?:Timeout|Interval|'
     r'Immediate)\s*\(|execScript\s*\(|msSetImmediate\s*\(|'
     r'createContextualFragment\s*\(|\.globalEval\s*\('),
    ('cookie', 'DOM-based cookie manipulation', 'Low', None, ('CLNT-06',), 565,
     'Cookie manipulation (DOM-based)', r'document\.cookie\s*=(?!=)'),
    ('ajaxhdr', 'DOM-based Ajax header manipulation', 'Low', None, ('CLNT-06',), 116,
     'Ajax request header manipulation (DOM-based)',
     r'setRequestHeader\s*\(|\bheaders\s*:\s*\{'),
    ('wsurl', 'DOM-based WebSocket URL poisoning', 'High', None, ('CLNT-09',), 441,
     'WebSocket URL poisoning (DOM-based)', r'new\s+WebSocket\s*\('),
    ('sql', 'DOM-based client-side SQL injection', 'High', 'Low', ('CLNT-01',), 89,
     'Client-side SQL injection (DOM-based)', r'\.executeSql\s*\('),
    ('xpath', 'DOM-based client-side XPath injection', 'Low', None, ('CLNT-01',), 643,
     'Client-side XPath injection (DOM-based)', r'\.evaluate\s*\('),
    ('json', 'DOM-based client-side JSON injection', 'Low', None, ('CLNT-01',), 116,
     'Client-side JSON injection (DOM-based)',
     r'JSON\.parse\s*\(|(?:jQuery|\$)\.parseJSON\s*\('),
    ('file', 'DOM-based local file path manipulation', 'High', None, ('CLNT-17',), 73,
     'Local file path manipulation (DOM-based)',
     r'readAs(?:ArrayBuffer|BinaryString|DataURL|Text|File)\s*\('),
    ('message', 'DOM-based web message manipulation', 'Info', None, ('CLNT-10',), 20,
     'HTML5 web message manipulation (DOM-based)', r'\.postMessage\s*\('),
    ('storage', 'DOM-based storage manipulation', 'Info', None, ('CLNT-11',), 20,
     'HTML5 storage manipulation (DOM-based)',
     r'(?:local|session)Storage\.setItem\s*\(|(?:local|session)Storage\s*\[[^\]]+\]\s*=(?!=)'),
    ('link', 'DOM-based link manipulation', 'Low', None, ('CLNT-06',), 20,
     'Link manipulation (DOM-based)',
     r'\.(?:href|src|action|formAction|data|codebase)\s*=(?!=)|'
     r'setAttribute\(\s*["\'](?:href|src|action|formaction)["\']'),
    ('domain', 'DOM-based document.domain manipulation', 'Medium', 'Low',
     ('CLNT-06',), 20, 'Document domain manipulation (DOM-based)',
     r'document\.domain\s*=(?!=)'),
    ('data', 'DOM-based DOM data manipulation', 'Info', None, ('CLNT-06',), 20,
     'DOM data manipulation (DOM-based)',
     r'\.(?:textContent|innerText|outerText|value|name|target|method|cssText|'
     r'text)\s*=(?!=)|setAttribute\s*\(|document\.title\s*=(?!=)|'
     r'history\.(?:push|replace)State\s*\(|createHTMLDocument\s*\('),
    ('dos', 'DOM-based denial of service', 'Info', None, ('INJT-27',), 400,
     'Denial of service (DOM-based)',
     r'new\s+RegExp\s*\(|\bRegExp\s*\(|requestFileSystem\s*\('),
)
_AS_DOM_COMPILED = [(k, cat, sev, alone, w, cwe, burp, _as_re.compile(rx))
                    for k, cat, sev, alone, w, cwe, burp, rx in _AS_DOM_FAMILIES]
for _k, _c, _s, _a, _w, _cwe, _b, _rx in _AS_DOM_FAMILIES:
    _as_meta('dom.' + _k, _w, _cwe, 'Web security research (DOM-based)',
             burp=(_b, _b.replace('(DOM-based)', '(reflected DOM-based)'),
                   _b.replace('(DOM-based)', '(stored DOM-based)')))
del _k, _c, _s, _a, _w, _cwe, _b, _rx


def _as_source_near(js, m, span=220):
    """A DOM source within `span` chars of the sink match `m` (the sink text
    itself left out, so document.cookie= isn't its own source)."""
    win = js[max(0, m.start() - span):m.start()] + ' ' + js[m.end():m.end() + span]
    return _AS_DOM_SOURCES.search(win)


@_surface_rule('dom.families', ('CLNT-01',), 79, 'Web security research (DOM-based)')
def _as_check_dom_families(ctx):
    for where, js in _as_js_texts(ctx):
        js = js[:_AS_BODY_CAP]
        for k, cat, sev, alone, _w, _cwe, _burp, rx in _AS_DOM_COMPILED:
            hit = None
            first = None
            for m in rx.finditer(js):
                first = first or m
                src = _as_source_near(js, m)
                if src:
                    hit = (m, src)
                    break
            if hit:
                m, src = hit
                ctx.add('dom.' + k, sev, cat, where,
                        '%s near the sink %s' % (src.group(0)[:24],
                                                 ' '.join(m.group(0).split())[:28]),
                        distinct=True)
            elif first is not None and alone:
                ctx.add('dom.' + k, alone, cat, where,
                        'sink %s (no URL / message source seen nearby)'
                        % ' '.join(first.group(0).split())[:28], distinct=True)


_AS_SQL_IN_VALUE = _as_re.compile(
    r'\bselect\s+(?:[\w*.,\s()]+?)\s+from\s+\w|\bunion\s+(?:all\s+)?select\b|'
    r'\binsert\s+into\s+\w|\bupdate\s+\w+\s+set\s+\w|\bdelete\s+from\s+\w|'
    r'\bdrop\s+table\s+\w|\border\s+by\s+\w+\s+(?:asc|desc)\b|'
    r'\bwhere\s+[\w.]+\s*(?:=|like|in\s*\()', _as_re.I)


@_surface_rule('req.sqlvalue', ('INJT-04',), 89, 'J2EEScan (SQL query rule)',
               burp=('SQL statement in request parameter',))
def _as_check_sql_value(ctx):
    for inp in ctx.inputs:
        if inp['kind'] != 'path' and _AS_SQL_IN_VALUE.search(inp['value'] or ''):
            ctx.add('req.sqlvalue', 'Medium', 'SQL injection', _as_where(inp),
                    'the value is an SQL statement / clause')


@_surface_rule('req.b64text', ('INFO-06', 'BUSL-03'), 311, 'MitMagick',
               burp=('Base64-encoded data in parameter',))
def _as_check_b64_text(ctx):
    for inp in ctx.inputs:
        v = inp['value'] or ''
        if len(v) < 16 or inp['kind'] == 'path' or _as_b64_json(v) or \
                _AS_JWT.search(v) or _as_re.fullmatch(r'[0-9a-fA-F]+|[A-Za-z]+', v):
            continue
        raw = _as_b64_decode(v)
        if not raw or len(raw) < 10:
            continue
        printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw)
        if printable >= 0.9:
            text = raw.decode('ascii', 'replace')
            ctx.add('req.b64text', 'Info', 'Base64-encoded data', _as_where(inp),
                    'decodes to "%s"' % ' '.join(text.split())[:40])


_AS_SERIAL_IN_BODY = _as_re.compile(
    r'rO0AB[A-Za-z0-9+/=]{20,}|\baced0005[0-9a-f]{16,}|\bO:\d{1,4}:"[\w\\]+":\d+:\{|'
    r'AAEAAAD/////[A-Za-z0-9+/=]{10,}|\bgA[SNJ]\w{20,}={0,2}', _as_re.I)


@_surface_rule('resp.serialized', ('INJT-22',), 502, 'Scanner catalog, ZAP 90002',
               burp=('Serialized object in HTTP message',))
def _as_check_serialized_response(ctx):
    if not ctx.has_resp:
        return
    for line in ctx.rs_all('Set-Cookie'):
        name, _s, rest = line.partition('=')
        val = rest.split(';', 1)[0].strip()
        for rx, what in _AS_SERIAL:
            if rx.match(val):
                ctx.add('resp.serialized', 'High', 'Insecure deserialization',
                        f'cookie "{name.strip()}"', what + ' set by the server')
                break
    m = _AS_SERIAL_IN_BODY.search(ctx.rs_body[:500_000]) if ctx.rs_body else None
    if m and not ctx.rs_ctype.startswith(('image/', 'font/', 'audio/', 'video/')):
        ctx.add('resp.serialized', 'Medium', 'Insecure deserialization',
                'response body', 'serialized object: %s…' % m.group(0)[:16])


@_surface_rule('resp.cookies2', ('SESS-02', 'ATHN-04'), 287, 'Scanner catalog',
               burp=('Duplicate cookies set', 'Password value set in cookie'))
def _as_check_cookie_extras(ctx):
    if not ctx.has_resp:
        return
    names = [line.split('=', 1)[0].strip() for line in ctx.rs_all('Set-Cookie')]
    dups = sorted({n for n in names if n and names.count(n) > 1})
    if dups:
        ctx.add('resp.cookies2', 'Info', 'Duplicate cookies', 'Set-Cookie',
                'set more than once: ' + ', '.join(dups[:4]))
    pw_values = {i['value'] for i in ctx.inputs if i['value'] and len(i['value']) >= 4
                 and _as_re.search(r'(?i)pass|pwd', i['name'])
                 and i['kind'] != 'cookie'}
    for line in ctx.rs_all('Set-Cookie'):
        name, _s, rest = line.partition('=')
        val = rest.split(';', 1)[0].strip()
        if (val and val in pw_values) or (_as_re.search(r'(?i)pass(?:wd|word)?$|pwd$',
                                                        name.strip()) and val):
            ctx.add('resp.cookies2', 'Medium', 'Password in cookie',
                    f'cookie "{name.strip()}"', 'the cookie stores a password')


def _as_is_login_request(ctx):
    """A credential submission: password-ish AND user-ish fields (J2EEScan's
    test), or a login-looking path with a password field."""
    names = ' '.join(i['name'].lower() for i in ctx.inputs if i['kind'] != 'cookie')
    pw = _as_re.search(r'pass|pwd', names)
    user = _as_re.search(r'user|uid|mail|login|account', names)
    return bool(ctx.method == 'POST' and pw and (user or _as_re.search(
        r'log[-_]?in|sign[-_]?in|auth', ctx.path, _as_re.I)))


@_surface_rule('auth.login2', ('SESS-03', 'ATHN-03'), 384, 'J2EEScan (session fixation)')
def _as_check_login_fields(ctx):
    if not ctx.has_resp or not _as_is_login_request(ctx):
        return
    sess = [i['name'] for i in ctx.inputs if i['kind'] == 'cookie'
            and _AS_SESSION_COOKIE.search(i['name'])]
    set_names = {c.split('=', 1)[0].strip() for c in ctx.rs_all('Set-Cookie')}
    if sess and ctx.status in (200, 301, 302, 303) and not (set(sess) & set_names):
        ctx.add('auth.fixation', 'Medium', 'Session fixation', 'response',
                'credentials accepted without a new session cookie (%s kept)'
                % sess[0])


@_surface_rule('html.struts', ('SESS-05',), 330, 'J2EEScan (Struts token)')
def _as_check_struts_token(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    names = {x['name'] for f in h.forms for x in f['inputs']}
    if 'struts.token.name' in names or 'struts.token' in names:
        ctx.add('html.struts', 'Low', 'Struts token', 'form',
                'Struts double-submit token — check it is unpredictable '
                '(old Struts used a weak generator)')


@_surface_rule('req.rsc', ('INJT-22', 'APIT-01'), 502, 'Scanner catalog',
               burp=('React Server Components remote code execution (React2Shell)',))
def _as_check_rsc(ctx):
    action = ctx.rq('Next-Action')
    rsc = ctx.rq('RSC') or ctx.rq('Next-Router-State-Tree')
    comp = 'text/x-component' in ctx.rs_ctype or 'text/x-component' in ctx.rq('Accept')
    if action or rsc or comp:
        ctx.add('req.rsc', 'High' if action else 'Medium',
                'React Server Components', 'request',
                ('Next.js Server Action (Next-Action header)' if action else
                 'React Server Components payload')
                + ' — check the framework version for the RSC deserialization RCE')


# ══ Scanner issue gaps, batch 2: responses and headers ═════════════════════
import codecs as _as_codecs


@_surface_rule('aspnet.viewstate_mac', ('INJT-22',), 642, 'Scanner catalog, ZAP 10032',
               burp=('ASP.NET ViewState without MAC enabled',))
def _as_check_viewstate_mac(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    for f in h.forms:
        for x in f['inputs']:
            if x['name'].lower() != '__viewstate' or not x['value']:
                continue
            raw = _as_b64_decode(x['value'].replace(' ', '+')) or b''
            # a serialized ViewState ends with "dd"; with a MAC, 20–64 bytes of
            # HMAC follow — no trailer means the server will deserialize edits
            if raw.startswith(b'\xff\x01') and raw.endswith(b'dd'):
                ctx.add('aspnet.viewstate_mac', 'High', 'Insecure deserialization',
                        'hidden field "__VIEWSTATE"',
                        'ViewState has no MAC — tamperable (ysoserial.net)')


@_surface_rule('aspnet.trace', ('CONF-02',), 11, 'Scanner catalog', burp=('ASP.NET tracing enabled',))
def _as_check_aspnet_trace(ctx):
    if ctx.has_resp and ctx.path.lower().endswith('trace.axd') and \
            _as_re.search(r'Application Trace|Trace Information|Requests to this '
                          r'Application', ctx.rs_body[:20000], _as_re.I):
        ctx.add('aspnet.trace', 'High', 'Debug mode enabled', 'URL path',
                'ASP.NET trace.axd is open — other users\' requests, cookies, '
                'session ids')


@_surface_rule('redir.extra', ('INFO-05', 'CRYP-03', 'CONF-06'), 698,
               'Scanner catalog, ZAP 10044, Additional Scanner Checks',
               burp=('Long redirection response',))
def _as_check_redirect_extra(ctx):
    if not ctx.has_resp or not (300 <= (ctx.status or 0) < 400):
        return
    if len(ctx.rs_body) > 1000 and _as_re.search(r'<(?:form|table|input|div)\b',
                                                  ctx.rs_body[:200000], _as_re.I):
        ctx.add('redir.extra', 'Low', 'Information disclosure', 'redirect body',
                f'{ctx.status} redirect with a full page ({len(ctx.rs_body)} '
                'chars) — content shown before the redirect')
    loc = ctx.rs('Location')
    if ctx.url.lower().startswith('http://') and loc.lower().startswith('https://') \
            and (_as_urlparse(loc).hostname or '').lower() == ctx.host:
        ctx.add('redir.extra', 'Info', 'HTTP to HTTPS redirect', 'header "Location"',
                'first request goes over HTTP — SSL stripping unless HSTS-preloaded')


@_surface_rule('pw.leak', ('ATHN-04', 'SESS-04'), 598, 'Scanner catalog',
               burp=('Password returned in later response',
                     'Password returned in URL query string'))
def _as_check_password_leaks(ctx):
    h = _as_html(ctx)
    if h is not None:
        for f in h.forms:
            for x in f['inputs']:
                if x['type'] == 'password' and x['value']:
                    ctx.add('pw.leak', 'Medium', 'Password in response',
                            f'field "{x["name"]}"', 'password field comes back '
                            'prefilled (stored in the page / history)')
                    break
    urls = [ctx.rs('Location')] + ([a.get('href', '') for a in h.links]
                                   if h is not None else [])
    for u in urls:
        if u and _as_re.search(r'[?&](?:pass(?:word|wd)?|pwd)=[^&#]+', u, _as_re.I):
            ctx.add('pw.leak', 'Low', 'Sensitive data in URL',
                    'response URL', 'password in a URL the response sends the '
                    'browser to')
            break


@_surface_rule('ref.leak', ('CONF-12',), 200, 'Scanner catalog', burp=('Cross-domain Referer leakage',))
def _as_check_referer_leak(ctx):
    h = _as_html(ctx)
    if h is None or not ctx.purl.query:
        return
    pol = ctx.rs('Referrer-Policy').lower()
    meta = next((m.get('content', '').lower() for m in h.metas
                 if m.get('name', '').lower() == 'referrer'), '')
    if any(p in (pol + ' ' + meta) for p in ('no-referrer', 'same-origin',
                                             'strict-origin', 'origin')) and \
            'unsafe-url' not in pol + meta and 'no-referrer-when-downgrade' \
            not in pol + meta:
        return
    off = [u for _k, u in h.resources if '//' in u and not _as_same_site(ctx, u)]
    off += [a.get('href', '') for a in h.links if '//' in a.get('href', '')
            and not _as_same_site(ctx, a.get('href', ''))]
    if off:
        host = _as_urlparse(off[0]).hostname or off[0][:40]
        sens = any(_AS_SENSITIVE_NAME.match(_as_base_key(k)) for k, _v in
                   _as_parse_qsl(ctx.purl.query))
        ctx.add('ref.leak', 'Medium' if sens else 'Info', 'Referrer leakage',
                'page URL', f'query string sent in Referer to {host} '
                f'({len(off)} off-site resource / link)')


_AS_DISCLOSURE_B = (
    ('disc.connstr', 'Information disclosure', 'Medium', 'database connection string',
     _as_re.compile(r'(?:Server|Data Source|Host)\s*=[^;"\'<\n]{1,80};[^"\'<\n]{0,160}'
                    r'(?:Password|Pwd)\s*=|jdbc:(?:mysql|postgresql|oracle|sqlserver|'
                    r'db2|mariadb)[:/][^\s"\'<]{4,}|(?:mongodb(?:\+srv)?|postgres(?:ql)?|'
                    r'mysql|mariadb|redis|amqps?|mssql)://[^\s:"\'<@/]+:[^\s@"\'<]+@'
                    r'[^\s"\'<]+', _as_re.I)),
    ('disc.servercode', 'Source code disclosure', 'Low', 'server-side code in the '
     'response', _as_re.compile(r'<%@\s*(?:Page|page|Import|import|taglib|Control)\b|'
                                r'<jsp:\w+|<cf(?:query|set|include)\b|'
                                r'<%=\s*\w|#!/usr/bin/(?:env\s+)?(?:python|perl|ruby)')),
    ('disc.sqlresp', 'SQL injection', 'Low', 'SQL statement in the response',
     _as_re.compile(r'\bSELECT\s+[\w*.,\s`"\[\]]{1,120}?\s+FROM\s+[\w.`"\[\]]+\s+WHERE\s',
                    _as_re.I)),
)
_as_meta('disc.connstr', ('INFO-05',), 15, 'Scanner catalog', burp=('Database connection string '
                                                        'disclosed',))
_as_meta('disc.servercode', ('INFO-05',), 540, 'Scanner catalog, ZAP 10099',
         burp=('Source code disclosure',))
_as_meta('disc.sqlresp', ('INJT-04', 'INFO-05'), 89, 'J2EEScan (SQL query rule)')


@_surface_rule('disc.more', ('INFO-05',), 200, 'Scanner catalog',
               burp=('Social security numbers disclosed', 'Json Web Key Set disclosed',
                     'JWT private key disclosed'))
def _as_check_disclosure_more(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    body = ctx.rs_body[:500_000]
    scripts_free = body if not ctx.is_html else _as_re.sub(
        r'<script\b.*?</script>', ' ', body, flags=_as_re.S | _as_re.I)
    for rid, cat, sev, why, rx in _AS_DISCLOSURE_B:
        m = rx.search(scripts_free if rid == 'disc.sqlresp' else body)
        if m:
            snippet = m.group(0)
            if rid == 'disc.connstr':
                snippet = _as_re.sub(r'((?:Password|Pwd)\s*=|:)[^;@\s]{2,}(?=[;@])',
                                     r'\1…', snippet)
            ctx.add(rid, sev, cat, 'response body',
                    f'{why}: {" ".join(snippet.split())[:50]}', distinct=True)
    for m in _as_re.finditer(r'\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b',
                             body):
        if _as_re.search(r'(?i)ssn|social.?security',
                         body[max(0, m.start() - 80):m.end() + 20]):
            ctx.add('disc.more', 'Medium', 'PII disclosure', 'response body',
                    'social security number: ***-**-' + m.group(0)[-4:],
                    distinct=True)
            break
    data = _as_resp_json(ctx)
    keys = data.get('keys') if isinstance(data, dict) else None
    jwks = [k for k in (keys if isinstance(keys, list) else [])
            if isinstance(k, dict) and 'kty' in k]
    jwk_objs = jwks or ([data] if isinstance(data, dict) and 'kty' in data else [])
    if any(('d' in k or 'p' in k or 'k' in k and k.get('kty') == 'oct')
           for k in jwk_objs):
        ctx.add('disc.more', 'High', 'Exposed secret', 'response body',
                'JWK with private key material ("d" / "k")', distinct=True)
    elif jwks:
        ctx.add('disc.more', 'Info', 'JWT signing keys', 'response body',
                f'JSON Web Key Set ({len(jwks)} key(s)) — kid / alg for JWT attacks',
                distinct=True)


@_surface_rule('xdomain.policy', ('CONF-12', 'CLNT-07'), 942, 'Scanner catalog',
               burp=('Flash cross-domain policy', 'Silverlight cross-domain policy'))
def _as_check_xdomain_policy(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    p = ctx.path.lower()
    if p.endswith('crossdomain.xml') and _as_re.search(
            r'<allow-access-from[^>]+domain\s*=\s*["\']\*["\']', ctx.rs_body):
        ctx.add('xdomain.policy', 'High', 'Cross-domain policy', 'crossdomain.xml',
                'Flash policy allows any domain to read this site')
    elif p.endswith('clientaccesspolicy.xml') and _as_re.search(
            r'<domain\s+uri\s*=\s*["\']\*["\']', ctx.rs_body):
        ctx.add('xdomain.policy', 'High', 'Cross-domain policy',
                'clientaccesspolicy.xml',
                'Silverlight policy allows any domain to read this site')


# Hosts that serve JSONP endpoints or old AngularJS — allowlisting them in
# script-src lets an attacker run script despite the CSP.
_AS_CSP_GADGET_HOSTS = _as_re.compile(
    r'(?:^|\.)(?:cdnjs\.cloudflare\.com|ajax\.googleapis\.com|cdn\.jsdelivr\.net|'
    r'unpkg\.com|googleapis\.com|www\.google\.com|accounts\.google\.com|'
    r'gstatic\.com|youtube\.com|raw\.githubusercontent\.com|amazonaws\.com|'
    r'cloudfront\.net|azureedge\.net|appspot\.com|herokuapp\.com|'
    r'firebaseapp\.com|github\.io|yandex\.ru|vk\.com|facebook\.net|'
    r'twitter\.com|api\.twitter\.com|bing\.com|translate\.googleapis\.com|'
    r'code\.jquery\.com|maxcdn\.bootstrapcdn\.com|stackpath\.bootstrapcdn\.com)$',
    _as_re.I)
_AS_CSP_DIRECTIVES = {
    'default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'style-src',
    'style-src-elem', 'style-src-attr', 'img-src', 'connect-src', 'font-src',
    'object-src', 'media-src', 'frame-src', 'child-src', 'worker-src',
    'manifest-src', 'prefetch-src', 'base-uri', 'form-action', 'frame-ancestors',
    'navigate-to', 'sandbox', 'report-uri', 'report-to', 'plugin-types',
    'upgrade-insecure-requests', 'block-all-mixed-content',
    'require-trusted-types-for', 'trusted-types', 'require-sri-for',
    'fenced-frame-src', 'webrtc'}


@_surface_rule('csp.extra', ('CONF-10',), 693, 'Scanner catalog',
               burp=('Content security policy: allowlisted script resources',
                     'Content security policy: malformed syntax',
                     'Content security policy: allows clickjacking',
                     'Content security policy: allows form hijacking',
                     'Content security policy: allows untrusted script execution',
                     'Content security policy: allows untrusted style execution',
                     'Content security policy: not enforced'))
def _as_check_csp_extra(ctx):
    csp = ctx.rs('Content-Security-Policy')
    if not csp:
        return
    pol = _as_csp_parse(csp.replace('\n', ';'))
    script = pol.get('script-src', pol.get('default-src')) or []
    gadgets = []
    for src in script:
        host = _as_re.sub(r'^\w+://', '', src).split('/', 1)[0].lstrip('*.')
        if host and _AS_CSP_GADGET_HOSTS.search(host):
            gadgets.append(src)
    if gadgets and "'strict-dynamic'" not in script:
        ctx.add('csp.extra', 'Low', 'CSP weakness', 'Content-Security-Policy',
                'script-src allows hosts with JSONP / AngularJS gadgets: '
                + ', '.join(gadgets[:3]), distinct=True)
    unknown = [d for d in pol if d not in _AS_CSP_DIRECTIVES]
    if unknown:
        ctx.add('csp.extra', 'Info', 'CSP weakness', 'Content-Security-Policy',
                'malformed / unknown directive(s): ' + ', '.join(unknown[:4]),
                distinct=True)
    if ctx.is_html and 'frame-ancestors' not in pol and ctx.rs('X-Frame-Options'):
        pass                                    # framing handled by hdr.frame


@_surface_rule('cors.extra', ('CLNT-07',), 942, 'Scanner catalog',
               burp=('Cross-origin resource sharing',
                     'Cross-origin resource sharing: all subdomains trusted',
                     'Cross-origin resource sharing: arbitrary origin trusted',
                     'Cross-origin resource sharing: unencrypted origin trusted'))
def _as_check_cors_extra(ctx):
    acao = ctx.rs('Access-Control-Allow-Origin').strip()
    if not acao or not ctx.has_resp:
        return
    origin = ctx.rq('Origin').strip()
    oh = (_as_urlparse(origin).hostname or '').lower()
    if origin and acao == origin and oh and oh != ctx.host:
        a, b = oh.split('.')[-2:], ctx.host.split('.')[-2:]
        if a == b:
            ctx.add('cors.extra', 'Low', 'CORS misconfiguration',
                    'Access-Control-Allow-Origin', f'trusts the sibling origin {oh} '
                    '— an XSS on any subdomain reads this response', distinct=True)
    ctx.add('cors.extra', 'Info', 'Cross-origin resource sharing',
            'Access-Control-Allow-Origin', f'CORS enabled for {acao[:60]}')


@_surface_rule('reflect.extra', ('INJT-03', 'CLNT-06', 'INJT-01'), 233, 'Scanner catalog',
               burp=('Client-side HTTP parameter pollution (reflected)',
                     'Client-side HTTP parameter pollution (stored)',
                     'Form action hijacking (reflected)',
                     'Form action hijacking (stored)', 'Link manipulation (reflected)',
                     'Link manipulation (stored)', 'Cross-site scripting (reflected)',
                     'Cross-site scripting (stored)', 'CSS injection (reflected)',
                     'CSS injection (stored)', 'Input returned in response (reflected)',
                     'Input returned in response (stored)'))
def _as_check_reflect_extra(ctx):
    if not ctx.has_resp or not ctx.is_html or not ctx.rs_body:
        return
    body = ctx.rs_body
    for inp in ctx.inputs:
        val = inp['value']
        if (inp['kind'] == 'path' or len(val) < 4 or val.lower() in _AS_REFLECT_SKIP
                or _AS_NUM.match(val)):
            continue
        pos = body.find(val)
        if pos < 0:
            continue
        kind = _as_reflect_context(body, pos, len(val))
        if kind in ('url:action', 'url:formaction'):
            ctx.add('reflect.extra', 'Medium', 'Form action hijacking',
                    _as_where(inp), 'reflected into a form action — the form '
                    '(and its passwords) can be sent elsewhere')
        elif kind.startswith('url:'):
            tag = body[max(0, body.rfind('<', 0, pos)):pos]
            m = (_as_re.search(r'[\w:-]+\s*=\s*"([^"]*)$', tag) or
                 _as_re.search(r"[\w:-]+\s*=\s*'([^']*)$", tag) or
                 _as_re.search(r'[\w:-]+\s*=\s*([^\s"\'>]*)$', tag))
            attr_val = m.group(1) if m else ''
            if '?' in attr_val or '&' in attr_val:
                ctx.add('reflect.extra', 'Low', 'Client-side parameter pollution',
                        _as_where(inp), 'reflected inside a link\'s query string — '
                        'inject &param=… into it')


@_surface_rule('html.prssi', ('CLNT-05',), 16, 'Scanner catalog',
               burp=('Path-relative style sheet import',))
def _as_check_prssi(ctx):
    h = _as_html(ctx)
    if h is None:
        return
    if ctx.rs_body.lstrip()[:15].lower().startswith('<!doctype'):
        return                                  # standards mode: no PRSSI
    rel = [sc['css'] for sc in h.scripts if sc.get('css') and not
           _as_re.match(r'(?:/|[a-z][\w+.-]*:|//)', sc['css'], _as_re.I)]
    if rel:
        ctx.add('html.prssi', 'Info', 'Path-relative style sheet import', 'page',
                f'quirks-mode page imports "{rel[0][:40]}" by a relative path')


@_surface_rule('ctype.checks', ('CONF-12',), 436, 'Scanner catalog',
               burp=('Multiple content types specified', 'HTML does not specify charset',
                     'HTML uses unrecognized charset', 'Content type incorrectly stated',
                     'Content type is not specified'))
def _as_check_content_type(ctx):
    if not ctx.has_resp or not ctx.rs_body or ctx.status in (204, 304):
        return
    cts = ctx.rs_all('Content-Type')
    if len(cts) > 1 or (cts and len(_as_re.findall(r'\b[\w.+-]+/[\w.+-]+', cts[0])) > 1):
        ctx.add('ctype.checks', 'Info', 'Content-Type ambiguity', 'Content-Type',
                'more than one content type: ' + ' | '.join(cts)[:60])
    cs = _as_re.search(r'charset\s*=\s*"?([\w.:-]+)', ctx.rs_ctype)
    h = _as_html(ctx)
    meta_cs = None
    if h is not None:
        for m in h.metas:
            meta_cs = m.get('charset') or (_as_re.search(
                r'charset=([\w.:-]+)', m.get('content', ''), _as_re.I) or [None, None])[1]
            if meta_cs:
                break
    if ctx.is_html and not cs and not meta_cs:
        ctx.add('ctype.checks', 'Info', 'Charset not specified', 'Content-Type',
                'HTML without a charset — the browser guesses (UTF-7 / charset XSS)')
    for c in filter(None, (cs.group(1) if cs else None, meta_cs)):
        try:
            _as_codecs.lookup(c)
        except LookupError:
            ctx.add('ctype.checks', 'Info', 'Charset not recognised', 'Content-Type',
                    f'unknown charset "{c[:20]}"')
            break
    body = ctx.rs_body.lstrip()[:200]
    stated = ctx.rs_ctype.split(';')[0].strip()
    actual = None
    if body[:1] in '{[' and _as_resp_json(ctx) is not None:
        actual = 'JSON'
    elif _as_re.match(r'(?i)<!doctype html|<html', body):
        actual = 'HTML'
    if stated and actual and not (
            (actual == 'JSON' and ('json' in stated or 'javascript' in stated)) or
            (actual == 'HTML' and ('html' in stated or 'xml' in stated))):
        ctx.add('ctype.checks', 'Low', 'Content-Type mismatch', 'Content-Type',
                f'says {stated} but the body is {actual} (sniffing / XSS)')


@_surface_rule('transport.plain', ('CRYP-03',), 319, 'Scanner catalog',
               burp=('Unencrypted communications',))
def _as_check_plain_http(ctx):
    if ctx.url.lower().startswith('http://') and ctx.has_resp:
        ctx.add('transport.plain', 'Low', 'Unencrypted communications', 'URL',
                'served over plain HTTP (readable and changeable in transit)')


@_surface_rule('hdr.xxp', ('CONF-12',), 693, 'Scanner catalog, Additional Scanner Checks',
               burp=('Browser cross-site scripting filter disabled',))
def _as_check_xxp(ctx):
    v = ctx.rs('X-XSS-Protection').strip()
    if not v or not ctx.is_html:
        return
    if v.startswith('0'):
        ctx.add('hdr.xxp', 'Info', 'Browser hardening', 'X-XSS-Protection',
                'browser XSS filter switched off (legacy browsers)')
    elif not _as_re.fullmatch(r'1(?:\s*;\s*(?:mode\s*=\s*block|report\s*=\s*\S+))*', v,
                              _as_re.I):
        ctx.add('hdr.xxp', 'Info', 'Browser hardening', 'X-XSS-Protection',
                f'malformed value "{v[:30]}"')


@_surface_rule('hdr.hsts_age', ('CONF-06',), 523, 'Additional Scanner Checks',
               burp=('Strict transport security not enforced',))
def _as_check_hsts_age(ctx):
    v = ctx.rs('Strict-Transport-Security')
    m = _as_re.search(r'max-age\s*=\s*"?(\d+)', v, _as_re.I)
    if ctx.is_https and m and 0 < int(m.group(1)) < 15552000:
        ctx.add('hdr.hsts_age', 'Low', 'HSTS', 'Strict-Transport-Security',
                f'max-age {int(m.group(1)) // 86400} days (< 180 — not preloadable)',
                distinct=True)


@_surface_rule('cache.poison', ('CONF-14',), 436, 'Scanner catalog, web security research',
               burp=('Web cache poisoning',))
def _as_check_cache_poison(ctx):
    if not ctx.has_resp or not ctx.rs_body:
        return
    cc = ctx.rs('Cache-Control').lower()
    cacheable = ('public' in cc or 's-maxage' in cc or ctx.rs('Age') or
                 _as_re.search(r'\bhit\b', (ctx.rs('X-Cache') + ctx.rs('CF-Cache-Status')
                                            ).lower()))
    if not cacheable or 'no-store' in cc or 'private' in cc:
        return
    for name in ('X-Forwarded-Host', 'X-Host', 'X-Forwarded-Server',
                 'X-Forwarded-Scheme', 'X-Forwarded-Proto', 'X-Original-URL',
                 'X-Rewrite-URL', 'X-Forwarded-Port', 'X-HTTP-Host-Override',
                 'Forwarded'):
        v = ctx.rq(name).strip()
        if len(v) >= 4 and v in ctx.rs_body:
            ctx.add('cache.poison', 'High', 'Web cache poisoning', f'header "{name}"',
                    'unkeyed header reflected in a cacheable response')


# LinkFinder's endpoint pattern (github.com/GerbenJavado/LinkFinder, MIT —
# as packaged in a JS link-finder extension).
_AS_LINKFINDER = _as_re.compile(r"""
  (?:"|')
  (
    ((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,})
    |
    ((?:/|\.\./|\./)[^"'><,;|*()(%$^/\\\[\]][^"'><,;|()]{1,})
    |
    ([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|/][^"|']{0,}|))
    |
    ([a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:\?[^"|']{0,}|))
  )
  (?:"|')
""", _as_re.VERBOSE)


def surface_js_endpoints(js, limit=200):
    """Endpoints / URLs named in JavaScript (LinkFinder's pattern), de-duplicated."""
    out = []
    for m in _AS_LINKFINDER.finditer(js[:_AS_BODY_CAP]):
        link = m.group(1)
        if link not in out and not _as_re.search(
                r'\.(?:png|jpe?g|gif|svg|ico|woff2?|ttf|eot|css)(?:\?|$)', link, _as_re.I):
            out.append(link)
            if len(out) >= limit:
                break
    if out:
        dbg('JS endpoints mined', cat='surface', count=len(out),
            js_len=len(js or ''))
    return out


@_surface_rule('js.endpoints', ('APIT-01', 'INFO-06'), 200, 'LinkFinder (JS link-finder extension)')
def _as_check_js_endpoints(ctx):
    for where, js in _as_js_texts(ctx):
        eps = surface_js_endpoints(js)
        if eps:
            own = [e for e in eps if _as_same_site(ctx, e)]
            ctx.add('js.endpoints', 'Info', 'API endpoints in JavaScript', where,
                    f'{len(eps)} endpoint(s) / URL(s) ({len(own)} on this site), '
                    'e.g. ' + ', '.join(eps[:3]), distinct=True)



# ══ Scanner issue coverage ════════════════════════════════════════════════
# A web vulnerability scanner's issue list (183 issue types, names only).
# Every type one request/response pair can show is mapped to at least one rule
# (SURFACE_RULES[…]['burp']); the rest need an active probe or another layer
# and are never claimed.
SURFACE_BURP_ISSUES = (
    'OS command injection',
    'SQL injection',
    'SQL injection (second order)',
    'ASP.NET tracing enabled',
    'File path traversal',
    'XML external entity injection',
    'LDAP injection',
    'XPath injection',
    'XML injection',
    'ASP.NET debugging enabled',
    'Broken access control',
    'HTTP PUT method is enabled',
    'Out-of-band resource load (HTTP)',
    'File path manipulation',
    'PHP code injection',
    'Server-side JavaScript code injection',
    'Perl code injection',
    'Ruby code injection',
    'Python code injection',
    'Expression Language injection',
    'Unidentified code injection',
    'Server-side template injection',
    'SSI injection',
    'React Server Components remote code execution (React2Shell)',
    'Cross-site scripting (stored)',
    'HTTP request smuggling',
    'Client-side desync',
    'Web cache poisoning',
    'HTTP response header injection',
    'Cross-site scripting (reflected)',
    'Client-side template injection',
    'Cross-site scripting (DOM-based)',
    'Cross-site scripting (reflected DOM-based)',
    'Cross-site scripting (stored DOM-based)',
    'Client-side prototype pollution',
    'JavaScript injection (DOM-based)',
    'JavaScript injection (reflected DOM-based)',
    'JavaScript injection (stored DOM-based)',
    'Path-relative style sheet import',
    'Client-side SQL injection (DOM-based)',
    'Client-side SQL injection (reflected DOM-based)',
    'Client-side SQL injection (stored DOM-based)',
    'WebSocket URL poisoning (DOM-based)',
    'WebSocket URL poisoning (reflected DOM-based)',
    'WebSocket URL poisoning (stored DOM-based)',
    'Local file path manipulation (DOM-based)',
    'Local file path manipulation (reflected DOM-based)',
    'Local file path manipulation (stored DOM-based)',
    'Client-side XPath injection (DOM-based)',
    'Client-side XPath injection (reflected DOM-based)',
    'Client-side XPath injection (stored DOM-based)',
    'Client-side JSON injection (DOM-based)',
    'Client-side JSON injection (reflected DOM-based)',
    'Client-side JSON injection (stored DOM-based)',
    'Flash cross-domain policy',
    'Silverlight cross-domain policy',
    'Content security policy: allowlisted script resources',
    'Content security policy: allows untrusted script execution',
    'Content security policy: allows untrusted style execution',
    'Content security policy: malformed syntax',
    'Content security policy: allows clickjacking',
    'Content security policy: allows form hijacking',
    'Content security policy: not enforced',
    'GraphQL endpoint found',
    'GraphQL endpoint discovered',
    'GraphQL introspection enabled',
    'GraphQL suggestions enabled',
    'GraphQL content type not validated',
    'Cross-origin resource sharing',
    'Cross-origin resource sharing: arbitrary origin trusted',
    'Cross-origin resource sharing: unencrypted origin trusted',
    'Cross-origin resource sharing: all subdomains trusted',
    'Web cache deception',
    'Cross-site request forgery',
    'SMTP header injection',
    'JWT signature not verified',
    'JWT none algorithm supported',
    'JWT self-signed JWK header supported',
    'JWT weak HMAC secret',
    'JWT arbitrary jku header supported',
    'JWT arbitrary x5u header supported',
    'Cleartext submission of password',
    'External service interaction (DNS)',
    'External service interaction (HTTP)',
    'External service interaction (SMTP)',
    'Referer-dependent response',
    'Spoofable client IP address',
    'User agent-dependent response',
    'Password returned in later response',
    'Password submitted using GET method',
    'Password returned in URL query string',
    'SQL statement in request parameter',
    'Cross-domain POST',
    'ASP.NET ViewState without MAC enabled',
    'XML entity expansion',
    'Long redirection response',
    'Serialized object in HTTP message',
    'Duplicate cookies set',
    'Input returned in response (stored)',
    'Input returned in response (reflected)',
    'Suspicious input transformation (reflected)',
    'Suspicious input transformation (stored)',
    'Request URL override',
    'Vulnerable JavaScript dependency',
    'Open redirection (reflected)',
    'Open redirection (stored)',
    'Open redirection (DOM-based)',
    'Open redirection (reflected DOM-based)',
    'Open redirection (stored DOM-based)',
    'TLS cookie without secure flag set',
    'Cookie scoped to parent domain',
    'Cross-domain Referer leakage',
    'Cross-domain script include',
    'Cookie without HttpOnly flag set',
    'Session token in URL',
    'Password field with autocomplete enabled',
    'Password value set in cookie',
    'File upload functionality',
    'Frameable response (potential Clickjacking)',
    'Browser cross-site scripting filter disabled',
    'HTTP TRACE method is enabled',
    'Cookie manipulation (DOM-based)',
    'Cookie manipulation (reflected DOM-based)',
    'Cookie manipulation (stored DOM-based)',
    'Ajax request header manipulation (DOM-based)',
    'Ajax request header manipulation (reflected DOM-based)',
    'Ajax request header manipulation (stored DOM-based)',
    'Denial of service (DOM-based)',
    'Denial of service (reflected DOM-based)',
    'Denial of service (stored DOM-based)',
    'HTML5 web message manipulation (DOM-based)',
    'HTML5 web message manipulation (reflected DOM-based)',
    'HTML5 web message manipulation (stored DOM-based)',
    'HTML5 storage manipulation (DOM-based)',
    'HTML5 storage manipulation (reflected DOM-based)',
    'HTML5 storage manipulation (stored DOM-based)',
    'Link manipulation (DOM-based)',
    'Link manipulation (reflected DOM-based)',
    'Link manipulation (stored DOM-based)',
    'Link manipulation (reflected)',
    'Link manipulation (stored)',
    'Document domain manipulation (DOM-based)',
    'Document domain manipulation (reflected DOM-based)',
    'Document domain manipulation (stored DOM-based)',
    'DOM data manipulation (DOM-based)',
    'DOM data manipulation (reflected DOM-based)',
    'DOM data manipulation (stored DOM-based)',
    'CSS injection (reflected)',
    'CSS injection (stored)',
    'Client-side HTTP parameter pollution (reflected)',
    'Client-side HTTP parameter pollution (stored)',
    'Form action hijacking (reflected)',
    'Form action hijacking (stored)',
    'Database connection string disclosed',
    'Source code disclosure',
    'Backup file',
    'Directory listing',
    'Email addresses disclosed',
    'Private IP addresses disclosed',
    'Social security numbers disclosed',
    'Credit card numbers disclosed',
    'Private key disclosed',
    'Robots.txt file',
    'Json Web Key Set disclosed',
    'JWT private key disclosed',
    'OpenAPI definition found (active scan check)',
    'OpenAPI definition found (passive scan check)',
    'Cacheable HTTPS response',
    'Base64-encoded data in parameter',
    'Multiple content types specified',
    'HTML does not specify charset',
    'HTML uses unrecognized charset',
    'Content type incorrectly stated',
    'Content type is not specified',
    'TLS certificate',
    'Unencrypted communications',
    'Strict transport security not enforced',
    'Mixed content',
    'Hidden HTTP 2',
    'Extension generated issue',
    'Manually generated issue',
    'BCheck generated issue',
    'Bambda generated issue',
)
SURFACE_BURP_NOT_OBSERVABLE = frozenset((
    'SQL injection (second order)', 'ASP.NET debugging enabled',
    'Client-side desync', 'Referer-dependent response',
    'User agent-dependent response', 'Suspicious input transformation (reflected)',
    'Suspicious input transformation (stored)', 'TLS certificate', 'Hidden HTTP 2',
    'Extension generated issue', 'Manually generated issue',
    'BCheck generated issue', 'Bambda generated issue',
))

for _rid, _names in (
    ('name.cmdi', ('OS command injection',)),
    ('name.sqli', ('SQL injection',)),
    ('body.sqlerr', ('SQL injection',)),
    ('name.lfi', ('File path traversal', 'File path manipulation')),
    ('value.path', ('File path traversal', 'File path manipulation')),
    ('input.xml', ('XML external entity injection', 'XML injection',
                   'XML entity expansion')),
    ('name.ldap', ('LDAP injection',)), ('disc.ldap', ('LDAP injection',)),
    ('name.xpath', ('XPath injection',)), ('disc.xpath', ('XPath injection',)),
    ('value.id', ('Broken access control',)),
    ('resp.status', ('Broken access control',)),
    ('hdr.methods', ('HTTP PUT method is enabled', 'HTTP TRACE method is enabled')),
    ('value.url', ('Out-of-band resource load (HTTP)',
                   'External service interaction (DNS)',
                   'External service interaction (HTTP)',
                   'Open redirection (reflected)', 'Open redirection (stored)')),
    ('name.mail', ('SMTP header injection', 'External service interaction (SMTP)')),
    ('name.code', ('PHP code injection', 'Server-side JavaScript code injection',
                   'Perl code injection', 'Ruby code injection',
                   'Python code injection', 'Unidentified code injection',
                   'Expression Language injection')),
    ('disc.code', ('Unidentified code injection',)),
    ('name.ssti', ('Server-side template injection',)),
    ('disc.ssti', ('Server-side template injection',)),
    ('reflect.body', ('Server-side template injection',)),
    ('disc.ssi', ('SSI injection',)),
    ('req.stored', ('Cross-site scripting (stored)', 'Input returned in response (stored)')),
    ('req.smuggling', ('HTTP request smuggling',)),
    ('reflect.header', ('HTTP response header injection', 'Open redirection (reflected)')),
    ('html.angular', ('Client-side template injection',)),
    ('js.domxss', ('Cross-site scripting (DOM-based)',
                   'Cross-site scripting (reflected DOM-based)',
                   'Cross-site scripting (stored DOM-based)')),
    ('js.features', ('Client-side prototype pollution',)),
    ('input.proto', ('Client-side prototype pollution',)),
    ('js.redirect', ('Open redirection (DOM-based)',
                     'Open redirection (reflected DOM-based)',
                     'Open redirection (stored DOM-based)')),
    ('input.graphql', ('GraphQL endpoint found', 'GraphQL endpoint discovered')),
    ('api.graphql', ('GraphQL introspection enabled', 'GraphQL suggestions enabled',
                     'GraphQL content type not validated')),
    ('hdr.cors', ('Cross-origin resource sharing: arbitrary origin trusted',
                  'Cross-origin resource sharing: unencrypted origin trusted')),
    ('hdr.deception', ('Web cache deception',)),
    ('req.csrf', ('Cross-site request forgery',)),
    ('html.forms', ('Cross-site request forgery', 'Cleartext submission of password',
                    'Password submitted using GET method', 'Cross-domain POST',
                    'Password field with autocomplete enabled',
                    'File upload functionality')),
    ('auth.jwt', ('JWT signature not verified', 'JWT none algorithm supported',
                  'JWT self-signed JWK header supported', 'JWT weak HMAC secret',
                  'JWT arbitrary jku header supported',
                  'JWT arbitrary x5u header supported')),
    ('value.jwt', ('JWT weak HMAC secret',)),
    ('req.cleartext', ('Cleartext submission of password',)),
    ('req.proxyhdr', ('Spoofable client IP address', 'Request URL override')),
    ('value.serialized', ('Serialized object in HTTP message',)),
    ('lib.vulnerable', ('Vulnerable JavaScript dependency',)),
    ('hdr.redirect', ('Open redirection (reflected)',)),
    ('hdr.cookies', ('TLS cookie without secure flag set', 'Cookie scoped to parent domain',
                     'Cookie without HttpOnly flag set')),
    ('html.scripts', ('Cross-domain script include',)),
    ('req.sensitive_url', ('Session token in URL',)),
    ('input.upload', ('File upload functionality',)),
    ('hdr.frame', ('Frameable response (potential Clickjacking)',)),
    ('hdr.csp', ('Content security policy: allows untrusted script execution',
                 'Content security policy: allows untrusted style execution',
                 'Content security policy: not enforced',
                 'Content security policy: allows form hijacking',
                 'Content security policy: allows clickjacking')),
    ('req.path', ('Backup file',)), ('html.links', ('Backup file',)),
    ('body.listing', ('Directory listing',)),
    ('body.pii', ('Email addresses disclosed', 'Credit card numbers disclosed')),
    ('body.privip', ('Private IP addresses disclosed',)),
    ('body.secrets', ('Private key disclosed',)),
    ('body.metafiles', ('Robots.txt file',)),
    ('api.spec', ('OpenAPI definition found (active scan check)',
                  'OpenAPI definition found (passive scan check)')),
    ('hdr.cache', ('Cacheable HTTPS response',)),
    ('hdr.browser', ('Content type is not specified',)),
    ('hdr.hsts', ('Strict transport security not enforced',)),
    ('html.mixed', ('Mixed content',)),
):
    _as_burp(_rid, *_names)
for _k in _AS_CTX_FINDING:
    _as_burp('reflect.ctx.' + _k, 'Cross-site scripting (reflected)',
             'Input returned in response (reflected)')
_as_burp('reflect.ctx.style', 'CSS injection (reflected)')
del _rid, _names, _k


def surface_burp_coverage():
    """Scanner issue types mapped to at least one rule."""
    return frozenset(b for meta in SURFACE_RULES.values() for b in meta.get('burp', ()))


# ══ entry points ══════════════════════════════════════════════════════════
def surface_inputs(node):
    """Every user-controlled input of the node's request as dicts with kind
    ('query' / 'body' / 'json' / 'multipart' / 'cookie' / 'path'), name, key
    (the bare name rules match on) and value."""
    return _AsCtx(node).inputs


def attack_surface(node):
    """Possible attack surface of `node`'s captured request/response: a list of
    findings {'sev', 'cat', 'where', 'why', 'rule', 'wstg', 'cwe', 'src'},
    most likely first. Passive only — nothing is sent."""
    ctx = _AsCtx(node)
    dbg('attack-surface analysis', cat='surface', method=ctx.method,
        checks=len(_AS_CHECKS), input_count=len(ctx.inputs), status=ctx.status)
    for _rid, check in _AS_CHECKS:
        check(ctx)
    findings = sorted(ctx.found.values(),
                      key=lambda f: (SURFACE_SEVERITIES.index(f['sev']), f['cat'],
                                     f['where']))
    dbg_ok('attack-surface analysis done', cat='surface', findings=len(findings))
    return findings


def surface_row(f):
    """One list row for a finding: '[High] SSRF / Open Redirect — param "next":
    value is a URL (WSTG-INJT-18)' — the first WSTG test it maps to."""
    ref = f' (WSTG-{f["wstg"][0]})' if f.get('wstg') else ''
    return f'[{f["sev"]}] {f["cat"]} — {f["where"]}: {f["why"]}{ref}'


# Row colour per severity: the active style's palette key for that job.
SURFACE_SEV_COLOR = {'High': 'err', 'Medium': 'ask', 'Low': 'warn',
                     'Info': 'disabled_fg'}


def _as_rgb(color):
    c = (color or '').lstrip('#')
    if len(c) == 3:
        c = ''.join(ch * 2 for ch in c)
    try:
        return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))
    except ValueError:
        dbg('surface row colour not a hex value', cat='surface')
        return None


def _as_luminance(rgb):
    def ch(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def surface_contrast(fg, bg):
    """WCAG contrast ratio of two '#rrggbb' colours (1 … 21)."""
    a, b = _as_rgb(fg), _as_rgb(bg)
    if a is None or b is None:
        return 21.0
    la, lb = sorted((_as_luminance(a), _as_luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def surface_color(sev, palette, bg=None, min_ratio=4.5):
    """The row colour for severity `sev` from `palette` (the style dict `C`),
    darkened (light background) or lightened (dark background) just enough to
    read on `bg` — so Classic's yellow 'warn' stays legible on white."""
    color = palette.get(SURFACE_SEV_COLOR.get(sev, 'black')) or \
        palette.get('black', '#000000')
    bg = bg or palette.get('window', '#ffffff')
    rgb, bgrgb = _as_rgb(color), _as_rgb(bg)
    if rgb is None or bgrgb is None:
        return color
    target = (0, 0, 0) if _as_luminance(bgrgb) > 0.4 else (255, 255, 255)
    for step in range(21):
        t = step / 20
        mixed = tuple(round(c + (tc - c) * t) for c, tc in zip(rgb, target))
        out = '#%02x%02x%02x' % mixed
        if surface_contrast(out, bg) >= min_ratio:
            return out
    return '#%02x%02x%02x' % target


def surface_detail(f):
    """The hover text for a finding: what it is, every WSTG test it maps to,
    its CWE and the catalog the rule comes from."""
    lines = [f'{f["cat"]} — {f["where"]}', f['why']]
    refs = []
    if f.get('wstg'):
        refs.append('WSTG ' + ', '.join(f['wstg']))
    if f.get('cwe'):
        refs.append(f'CWE-{f["cwe"]}')
    if refs:
        lines.append(' · '.join(refs))
    if f.get('burp'):
        lines.append('Scanner issues: ' + ', '.join(f['burp']))
    if f.get('src'):
        lines.append('Source: ' + f['src'])
    lines.append('A lead to test, not a confirmed vulnerability.')
    return '\n'.join(lines)


def surface_signature(node):
    """What the analysis of `node` depends on — a cached result is reused while
    this is unchanged (a rename keeps it; a new response replaces it)."""
    def ln(v):
        return len(v) if v is not None else -1
    return (getattr(node, 'req_method', ''), getattr(node, 'req_url', ''),
            getattr(node, 'url', ''), getattr(node, 'resp_status', None),
            ln(getattr(node, 'req_body', None)), ln(getattr(node, 'resp_body', None)),
            ln(getattr(node, 'resp_bytes', None)),
            tuple(sorted((str(k), str(v)) for k, v in
                         (getattr(node, 'req_headers', None) or {}).items())),
            tuple(sorted((str(k), str(v)) for k, v in
                         (getattr(node, 'resp_headers', None) or {}).items())))


def surface_coverage():
    """WSTG test ids covered by at least one rule."""
    return frozenset(w for meta in SURFACE_RULES.values() for w in meta['wstg'])
