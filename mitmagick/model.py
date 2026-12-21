# ── mitmagick/model.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Data model
# ─────────────────────────────────────────────
class SiteNode:
    """A single discovered URL and everything captured about it; one vertex of a
    site-structure graph.

    Attributes:
        url: The node's absolute URL — its identity in the graph.
        node_type: Category driving icon/colour and filtering: 'page', 'dir',
            'file', 'script', 'endpoint', 'redirect', 'param' or 'shell'.
        shell_name: For a 'shell' node, the uploaded web-shell path/filename
            (e.g. 'shell.jpg'), resolved against the node URL to build the
            shell's request URL.
        shell_param: For a 'shell' node, the query parameter the shell reads the
            command from (e.g. 'cmd').
        shell_method: HTTP method the shell expects the command on ('GET' or
            'POST'); the Web Shell terminal sends the command accordingly.
        parent_url: URL this node was discovered from (defines the graph edge).
        title: The page's <title>, when it is an HTML page.
        status_code: HTTP status of the response that produced the node.
        content_type: Response Content-Type, used to refine node_type.
        raw_html: Full rendered HTML of the page, when applicable.
        text_content: Visible text extracted from the page.
        get_params: Query-string parameter map.
        post_params: Body parameter map.
        links: In-scope URLs linked from this node.
        forms: Forms on the page, each as {action, method, inputs}.
        headers: Response headers of the node.
        ai_insight: Cached AI analysis text for the node.
        ai_running: True while an AI analysis is in flight (kept across views).
        scanned: True once the node has been fully processed.
        req_method, req_url, req_headers, req_body: The request that produced
            this node — its "data in".
        resp_status, resp_reason, resp_headers, resp_body: The response that
            produced this node.
        out_requests: Requests this node was seen to make in live traffic — its
            "data out"; each is {method, url, params, via}, with no response.
        edited: True for nodes the user created via the Repeater/Fuzzer; drawn
            with a small pencil overlay on the icon.
        probe_state: How the node's status was determined, so the map can tell
            apart facts that a bare status_code conflates:
              'ok'     — an HTTP response was received (status_code is real),
              'error'  — the request never completed (DNS/connect/timeout);
                         status_code is None and error_reason holds why,
              'unsent' — an unsafe method (POST/PUT/…) observed in traffic that
                         we deliberately did not replay; status_code is None.
        error_reason: Transport-error detail when probe_state == 'error'.
        locale_variants: Other locale codes the same endpoint was seen under
            (e.g. ['pt', 'ar', 'ar-MA']); set when locale-variant siblings are
            collapsed into this one representative node during a scan.
        dup_of: For a repeat request to a node already in the graph, the key of
            the group's FIRST node (its key is `<dup_of>#dup-<dup_index>`, see
            dup_key); None on the first node itself and on a node never repeated.
            A duplicate is a sibling of the first node (same parent_url) and
            never a parent: children always nest under the first node.
        dup_index: 1-based position in the duplicate group (the first node
            becomes 1 when its first duplicate arrives); None while ungrouped.
    """

    def __init__(self, url, node_type='page', parent_url=None):
        """Create a node for `url` with all capture fields empty; see the class
        docstring for what each attribute holds."""
        self.url = url
        self.node_type = node_type
        self.parent_url = parent_url
        # Two candidate parents a proxy-browsed node can nest under, so the Site
        # Structure can switch between layouts without re-browsing (see the panel's
        # structure toggle). `parent_url` above is always the ACTIVE one.
        #   nav_parent  — the page the request was made FROM (Referer/navigation).
        #   link_parent — the first loaded page whose HTML links here (real site
        #                 structure). None when nothing known links to it.
        # Both None on crawler/manual nodes, which the toggle leaves untouched.
        self.nav_parent = None
        self.link_parent = None
        self.title = ''
        self.status_code = None
        self.content_type = ''
        self.raw_html = ''
        self.text_content = ''
        self.get_params: dict = {}
        self.post_params: dict = {}
        self.links: list = []
        self.forms: list = []
        self.headers: dict = {}
        self.ai_insight = ''
        self.ai_running = False
        self.scanned = False
        self.req_method  = ''
        self.req_url     = ''
        self.req_headers: dict = {}
        self.req_body    = ''
        self.resp_status = None
        self.resp_reason = ''
        self.resp_headers: dict = {}
        self.resp_body   = ''
        self.resp_bytes  = None      # raw response bytes for media responses (image/GIF/audio/video)
        self.time_ms     = None      # upstream response latency in ms (None = untimed, e.g. scan/loaded/manual)
        # Exact wire bytes of a proxied request/response body, kept only when
        # req_body/resp_body (text) can't reproduce them (compressed / non-UTF-8);
        # decode with req_headers/resp_headers (decode_body). None otherwise.
        self.req_raw     = None
        self.resp_raw    = None
        self.out_requests: list = []
        self.edited = False
        self.probe_state = 'ok'
        self.error_reason = ''
        self.locale_variants: list = []
        self.shell_name = ''
        self.shell_param = ''
        self.shell_method = 'GET'
        self.dup_of = None
        self.dup_index = None
        # A name the user gave the node (Edit ▸ Rename): shown in the Site
        # Structure and the inspector's Name field instead of the URL-derived
        # label. Never changes the URL. '' = the default name.
        self.custom_name = ''
        # Stable identity independent of URL and name — what the Wizard's Test
        # Scheduler keys a node's tests on, so a rename keeps them linked.
        # Persisted with the node (to_dict/from_dict).
        self.node_id = uuid.uuid4().hex[:12]
        # The scan type that found it ('browser' / 'fuzzing'; '' = proxy,
        # manual or loaded) — the Scan Results popup's per-scan summary.
        self.scan_kind = ''

    @property
    def dup_root(self) -> str:
        """Key of this node's duplicate group's first node (its own url when it
        is the first node or ungrouped) — the key children/parents resolve to."""
        return self.dup_of or self.url

    @property
    def wire_url(self) -> str:
        """The node's REAL request URL — the one to send, replay or resolve a
        path against. `url` is the graph identity and for a non-GET proxied
        transaction carries a ' [METHOD]' suffix (so GET/POST on one path are
        distinct nodes); that suffix must never reach the wire or a resolver.
        `req_url` holds the clean URL whenever a request was captured; fall back
        to `url` for a node that only ever had its identity set."""
        return self.req_url or self.url

    def label(self):
        """A short, graph-friendly label for the node: the last segment of the
        URL path (or of an SPA hash route), with a trimmed query suffix, capped
        to 32 characters."""
        p = urlparse(self.dup_root)
        if p.fragment.startswith(('/', '!')):
            name = p.fragment.lstrip('!').rstrip('/').rsplit('/', 1)[-1]
        else:
            name = (p.path or '/').rstrip('/').rsplit('/', 1)[-1]
        if not name:
            name = p.netloc or '/'
        if p.query:
            name += '?' + p.query[:20]
        return name if len(name) <= 32 else '…' + name[-29:]

    def to_dict(self) -> dict:
        """Serialise the node to a plain dict for JSON export; mirrors
        from_dict()."""
        return {
            'url':          self.url,
            'node_type':    self.node_type,
            'parent_url':   self.parent_url,
            'nav_parent':   self.nav_parent,
            'link_parent':  self.link_parent,
            'title':        self.title,
            'status_code':  self.status_code,
            'content_type': self.content_type,
            'get_params':   self.get_params,
            'post_params':  self.post_params,
            'links':        self.links,
            'forms':        self.forms,
            'headers':      self.headers,
            'ai_insight':   self.ai_insight,
            'text_content': self.text_content,
            'request': {
                'method':  self.req_method,
                'url':     self.req_url,
                'headers': self.req_headers,
                'body':    self.req_body,
            },
            'out_requests': self.out_requests,
            'response': {
                'status':  self.resp_status,
                'reason':  self.resp_reason,
                'headers': self.resp_headers,
                'body':    self.resp_body,
            },
            'raw_html':     self.raw_html,
            'scanned':      self.scanned,
            'edited':       self.edited,
            'custom_name':  self.custom_name,
            'node_id':      self.node_id,
            'scan_kind':    self.scan_kind,
            'probe_state':  self.probe_state,
            'error_reason': self.error_reason,
            'locale_variants': self.locale_variants,
            'shell_name':   self.shell_name,
            'shell_param':  self.shell_param,
            'shell_method': self.shell_method,
            'dup_of':       self.dup_of,
            'dup_index':    self.dup_index,
            'time_ms':      self.time_ms,
            'resp_bytes_b64': (base64.b64encode(self.resp_bytes).decode('ascii')
                               if self.resp_bytes else ''),
            'req_raw_b64':  (base64.b64encode(self.req_raw).decode('ascii')
                             if self.req_raw else ''),
            'resp_raw_b64': (base64.b64encode(self.resp_raw).decode('ascii')
                             if self.resp_raw else ''),
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'SiteNode':
        """Reconstruct a SiteNode from a to_dict() payload (used to load a saved
        scan JSON back into the graph). Tolerant of missing keys so older exports
        still load."""
        # 'api' was the former name of the 'endpoint' node type — normalise it so
        # older saved scans keep their colour/icon/filter after the rename.
        nt = d.get('node_type', 'page') or 'page'
        if nt == 'api':
            nt = 'endpoint'
        node = cls(d.get('url', '') or '', nt, d.get('parent_url'))
        node.nav_parent   = d.get('nav_parent')
        node.link_parent  = d.get('link_parent')
        node.title        = d.get('title', '') or ''
        node.status_code  = d.get('status_code')
        node.content_type = d.get('content_type', '') or ''
        node.get_params   = d.get('get_params') or {}
        node.post_params  = d.get('post_params') or {}
        node.links        = d.get('links') or []
        node.forms        = d.get('forms') or []
        node.headers      = d.get('headers') or {}
        node.ai_insight   = d.get('ai_insight', '') or ''
        node.text_content = d.get('text_content', '') or ''
        node.raw_html     = d.get('raw_html', node.text_content) or ''
        req = d.get('request') or {}
        node.req_method   = req.get('method', '') or ''
        node.req_url      = req.get('url', '') or ''
        node.req_headers  = req.get('headers') or {}
        node.req_body     = req.get('body', '') or ''
        node.out_requests = d.get('out_requests') or []
        resp = d.get('response') or {}
        node.resp_status  = resp.get('status')
        node.resp_reason  = resp.get('reason', '') or ''
        node.resp_headers = resp.get('headers') or {}
        node.resp_body    = resp.get('body', '') or ''
        node.scanned      = bool(d.get('scanned', True))
        node.edited       = bool(d.get('edited', False))
        node.custom_name  = str(d.get('custom_name') or '')
        if d.get('node_id'):              # older exports: keep the fresh id
            node.node_id  = str(d['node_id'])
        node.scan_kind    = str(d.get('scan_kind') or '')
        # Older exports predate probe_state: infer it so loaded graphs still
        # distinguish failures — a missing status means the probe never landed.
        node.probe_state  = d.get('probe_state') or (
            'ok' if node.status_code is not None else 'error')
        node.error_reason = d.get('error_reason', '') or ''
        node.locale_variants = d.get('locale_variants') or []
        node.shell_name  = d.get('shell_name', '') or ''
        node.shell_param = d.get('shell_param', '') or ''
        node.shell_method = (d.get('shell_method') or 'GET').upper()
        node.dup_of = d.get('dup_of') or None
        try:
            node.time_ms = (float(d['time_ms'])
                            if d.get('time_ms') is not None else None)
        except (TypeError, ValueError) as e:
            dbg_warn('node time_ms not numeric', cat='model', err=e)
            node.time_ms = None
        try:
            node.dup_index = (int(d['dup_index'])
                              if d.get('dup_index') is not None else None)
        except (TypeError, ValueError) as e:
            dbg_warn('node dup_index not numeric', cat='model', err=e)
            node.dup_index = None
        for attr in ('resp_bytes', 'req_raw', 'resp_raw'):
            if d.get(attr + '_b64'):
                try:
                    setattr(node, attr, base64.b64decode(d[attr + '_b64']))
                except Exception:
                    dbg_exc('node raw b64 decode failed', cat='model', field=attr)
                    setattr(node, attr, None)
        return node


# ─────────────────────────────────────────────
# Duplicate groups — repeat requests to one node (GET /p → 200, then → 304)
# are kept as numbered siblings instead of overwriting the first capture.
# `nodes` is a host's {key: SiteNode} map (GraphPanel.graphs[host]['nodes']).
# ─────────────────────────────────────────────
DUP_SEP = '#dup-'


def dup_key(root_key: str, index: int) -> str:
    """Graph key of duplicate number `index` of the group whose first node is
    `root_key`. Identity only — never a URL to send or show (use wire_url)."""
    return f'{root_key}{DUP_SEP}{index}'


def dup_group(nodes: dict, key: str) -> list:
    """All nodes of the duplicate group `key` belongs to (`key` may be the first
    node or any duplicate), ordered by dup_index — the first node first. A node
    with no duplicates is a group of one; an unknown key gives []."""
    n = nodes.get(key)
    if n is None:
        return []
    root = n.dup_root
    group = [m for m in nodes.values() if m.url == root or m.dup_of == root]
    return sorted(group, key=lambda m: (m.dup_index or 1, m.url))


def add_dup(nodes: dict, root_key: str, node: 'SiteNode') -> 'SiteNode':
    """Turn `node` into the next duplicate of the group whose first node is
    `root_key` (re-resolved to the group's first node if a duplicate key is
    passed): keys it `<root>#dup-N`, places it beside the first node (same
    parent_url) and numbers the first node 1 if it wasn't yet. Does not insert
    `node` into `nodes`; the caller adds it (GraphPanel.add_node). Returns it."""
    root = nodes[root_key]
    if root.dup_of:
        root = nodes[root.dup_of]
    if root.dup_index is None:
        root.dup_index = 1
    idx = max(m.dup_index or 1 for m in dup_group(nodes, root.url)) + 1
    while dup_key(root.url, idx) in nodes:
        idx += 1
    node.url = dup_key(root.url, idx)
    node.parent_url = root.parent_url
    node.dup_of = root.url
    node.dup_index = idx
    return node


# ─────────────────────────────────────────────
# ZAP-parity data model — Contexts, Users, auth credentials, session
# management, Replacer rules, conditional breakpoints, history annotations.
#
# These are the shared shapes every layer (proxy, scan, the dialogs built by
# the frontend) agrees on. Each class is a thin, JSON-round-trippable record
# with to_dict()/from_dict() mirroring SiteNode's style; the SQLite session
# store (settings.py ▸ SessionStore) and the JSON export both persist them via
# those two methods, so there is exactly one serialisation per shape.
# ─────────────────────────────────────────────

# Authentication types a credential can carry. The discriminator key is 'type'
# (NOT 'scheme') — this preserves the existing credential dict that AuthDialog
# produces and scan._auth_mutations() consumes, so the 6 original types keep
# working unchanged. 'ntlm' and 'mtls' are the new ZAP-parity additions.
#   none   — no authentication
#   bearer — Authorization: Bearer <token>
#   basic  — Authorization: Basic base64(username:password)
#   form   — browser form login (username/password); done in the browser, not by
#            header injection (scan._auth_mutations yields nothing for it)
#   apikey — a named header (default X-API-Key) carrying `key`
#   header — an arbitrary `name: value` header
#   cookie — a raw Cookie string appended to the request
#   ntlm   — Windows NTLM/Negotiate: domain\username + password (NEW)
#   mtls   — TLS client certificate: PEM cert + key, optional key passphrase and
#            a CA bundle to verify the server (NEW); the cert can accompany any
#            header-based type, so its keys are always present in the dict.
CREDENTIAL_TYPES = ('none', 'bearer', 'basic', 'form', 'apikey', 'header',
                    'cookie', 'ntlm', 'mtls')

# Field keys each type consumes — the single source of truth the frontend Auth
# dialog renders from and QA asserts against. The first 6 mirror AuthDialog._TYPES
# exactly; frontend adds the ntlm/mtls rows below to that dialog.
CREDENTIAL_FIELDS = {
    'none':   (),
    'bearer': ('token',),
    'basic':  ('username', 'password'),
    'form':   ('username', 'password'),
    'apikey': ('key', 'header'),          # header name, default X-API-Key
    'header': ('name', 'value'),
    'cookie': ('cookie',),
    'ntlm':   ('domain', 'username', 'password'),
    'mtls':   ('cert_path', 'key_path', 'key_password', 'ca_path'),
}

# Every key any credential type may hold, so blank_credential() can present a
# complete dict and callers never KeyError regardless of the active type.
_CREDENTIAL_KEYS = ('token', 'username', 'password', 'key', 'header', 'name',
                    'value', 'cookie', 'domain', 'cert_path', 'key_path',
                    'key_password', 'ca_path')


def blank_credential(cred_type: str = 'none') -> dict:
    """A fresh credential dict ('type' + every known field, empty). Backward-
    compatible with the existing AuthDialog/`_auth_mutations` shape — the discriminator
    is 'type'. See CREDENTIAL_FIELDS for which keys each type uses."""
    cred = {'type': cred_type if cred_type in CREDENTIAL_TYPES else 'none'}
    for k in _CREDENTIAL_KEYS:
        cred[k] = ''
    return cred


def normalize_credential(d: dict | None) -> dict:
    """Merge a (possibly partial / legacy) credential dict over blank_credential()
    so 'type' is valid and every field key is present. Tolerates a legacy dict
    that used 'scheme' instead of 'type'. Used on load/import."""
    d = d or {}
    cred = blank_credential(d.get('type') or d.get('scheme') or 'none')
    for k, v in d.items():
        if k in cred:
            cred[k] = v
    return cred


def blank_session_config() -> dict:
    """A fresh session-management config for a Context. Drives how replay/fuzz
    carry the session and how anti-CSRF tokens are tracked.

      method        — 'cookie' (reuse response Set-Cookie jar), 'header' (a fixed
                      auth header per request) or 'http-auth' (challenge/response).
      session_tokens — cookie/param names that carry the session (kept fresh).
      csrf_fields    — anti-CSRF token names to detect in responses and auto-
                      refresh on replay/fuzz (feature #7). Case-insensitive.
      csrf_in        — where the token is submitted back: 'body', 'header' or
                      'both'.
    """
    return {
        'method':         'cookie',
        'session_tokens': [],
        'csrf_fields':    ['csrf_token', 'csrfmiddlewaretoken', '_token',
                           'authenticity_token', '__RequestVerificationToken'],
        'csrf_in':        'body',
    }


class User:
    """A named identity inside a Context — its own login credentials, used to
    drive authenticated replay/fuzz as that user (ZAP's "force user" mode).

    Attributes:
        id: Stable string id (uuid4 hex) — frontend's selector sends this back.
        name: Display name.
        enabled: Whether the user may be selected as the forced user.
        credentials: A credential dict (blank_credential() shape).
    """

    def __init__(self, name='', credentials=None, enabled=True, id=None):
        self.id = id or uuid.uuid4().hex
        self.name = name
        self.enabled = bool(enabled)
        self.credentials = normalize_credential(credentials)

    def to_dict(self) -> dict:
        return {'id': self.id, 'name': self.name, 'enabled': self.enabled,
                'credentials': self.credentials}

    @classmethod
    def from_dict(cls, d: dict) -> 'User':
        d = d or {}
        return cls(name=d.get('name', '') or '',
                   credentials=d.get('credentials'),
                   enabled=bool(d.get('enabled', True)),
                   id=d.get('id'))


class Context:
    """A named testing scope and everything configured for it: which URLs are in
    scope, the authentication credential to use, the session-management config,
    and the users defined within it. The proxy/scan consult the active Context to
    decide scope and how to authenticate; the frontend management dialog edits it.

    Attributes:
        id: Stable string id (uuid4 hex).
        name: Display name (unique within the session; the selector shows this).
        include_regex: URL regexes that are IN scope (OR-ed; empty = everything).
        exclude_regex: URL regexes explicitly OUT of scope (win over includes).
        auth: A credential dict (blank_credential() shape) for the context.
        session: A session-management config (blank_session_config() shape).
        users: list[User] defined in this context.
    """

    def __init__(self, name='', include_regex=None, exclude_regex=None,
                 auth=None, session=None, users=None, id=None):
        self.id = id or uuid.uuid4().hex
        self.name = name
        self.include_regex = list(include_regex or [])
        self.exclude_regex = list(exclude_regex or [])
        self.auth = normalize_credential(auth)
        self.session = {**blank_session_config(), **(session or {})}
        self.users: list = list(users or [])

    def in_scope(self, url: str) -> bool:
        """Whether `url` is in this context's scope. Empty include list = every
        URL in scope; an exclude match always wins."""
        for rx in self.exclude_regex:
            try:
                if re.search(rx, url):
                    return False
            except re.error as e:
                dbg_warn('context exclude regex invalid', cat='model', err=e)
        if not self.include_regex:
            return True
        for rx in self.include_regex:
            try:
                if re.search(rx, url):
                    return True
            except re.error as e:
                dbg_warn('context include regex invalid', cat='model', err=e)
        return False

    def user(self, user_id: str):
        """The User with `user_id`, or None."""
        return next((u for u in self.users if u.id == user_id), None)

    def to_dict(self) -> dict:
        return {
            'id': self.id, 'name': self.name,
            'include_regex': self.include_regex,
            'exclude_regex': self.exclude_regex,
            'auth': self.auth,
            'session': self.session,
            'users': [u.to_dict() for u in self.users],
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'Context':
        d = d or {}
        ctx = cls(name=d.get('name', '') or '',
                  include_regex=d.get('include_regex'),
                  exclude_regex=d.get('exclude_regex'),
                  auth=d.get('auth'),
                  session=d.get('session'),
                  id=d.get('id'))
        ctx.users = [User.from_dict(u) for u in (d.get('users') or [])]
        return ctx


# Where a Replacer rule or a breakpoint rule matches / rewrites. 'req'/'resp'
# pick the direction; '_header' targets a single header by name, '_body' targets
# a substring/regex of the body, '_firstline' targets the request line / status
# line (method, path, status code).
REPLACER_TARGETS = ('req_header', 'resp_header', 'req_body', 'resp_body',
                    'req_firstline', 'resp_firstline')


class ReplacerRule:
    """A global auto-rewrite rule (feature #3): on every message the proxy relays,
    find `match` in the chosen `target` and replace it with `replacement`. Header
    targets match on header NAME (`match`) and set its value to `replacement`
    (empty replacement removes the header; a value with no existing header adds
    it). Body/first-line targets do a literal or regex substitution.

    Attributes:
        id: Stable string id.
        enabled: Rule is applied only when True.
        description: Human label shown in the Replacer dialog.
        target: One of REPLACER_TARGETS.
        match: Header name, or the substring/regex to find.
        replacement: New header value or substitution text (regex backrefs ok).
        is_regex: Treat `match` as a regex (body/first-line targets only).
        url_regex: Only apply when the request URL matches this regex (''=always).
    """

    def __init__(self, target='req_header', match='', replacement='',
                 is_regex=False, url_regex='', description='', enabled=True,
                 id=None):
        self.id = id or uuid.uuid4().hex
        self.enabled = bool(enabled)
        self.description = description
        self.target = target if target in REPLACER_TARGETS else 'req_header'
        self.match = match
        self.replacement = replacement
        self.is_regex = bool(is_regex)
        self.url_regex = url_regex

    def to_dict(self) -> dict:
        return {'id': self.id, 'enabled': self.enabled,
                'description': self.description, 'target': self.target,
                'match': self.match, 'replacement': self.replacement,
                'is_regex': self.is_regex, 'url_regex': self.url_regex}

    @classmethod
    def from_dict(cls, d: dict) -> 'ReplacerRule':
        d = d or {}
        return cls(target=d.get('target', 'req_header'),
                   match=d.get('match', '') or '',
                   replacement=d.get('replacement', '') or '',
                   is_regex=bool(d.get('is_regex', False)),
                   url_regex=d.get('url_regex', '') or '',
                   description=d.get('description', '') or '',
                   enabled=bool(d.get('enabled', True)),
                   id=d.get('id'))


class BreakpointRule:
    """A conditional interception rule (feature #2): the proxy pauses a flow only
    when an ENABLED rule matches it, replacing the old all-or-nothing toggle. An
    empty field is a wildcard; all non-empty fields must match (AND).

    Attributes:
        id: Stable string id.
        enabled: Rule is considered only when True.
        on: Which phase to break on — 'request', 'response' or 'both'.
        url_regex: Regex over the absolute URL ('' = any).
        method: Exact HTTP method, case-insensitive ('' = any).
        header_regex: Regex searched over the raw header block ('' = any).
        body_regex: Regex searched over the body text ('' = any).
    """

    def __init__(self, on='request', url_regex='', method='', header_regex='',
                 body_regex='', enabled=True, id=None):
        self.id = id or uuid.uuid4().hex
        self.enabled = bool(enabled)
        self.on = on if on in ('request', 'response', 'both') else 'request'
        self.url_regex = url_regex
        self.method = method
        self.header_regex = header_regex
        self.body_regex = body_regex

    def matches(self, phase: str, url: str, method: str, raw_headers: str,
                body: str) -> bool:
        """Whether this rule fires for a flow in `phase` ('request'/'response')."""
        if not self.enabled:
            return False
        if self.on != 'both' and self.on != phase:
            return False
        if self.method and self.method.upper() != (method or '').upper():
            return False
        for rx, hay in ((self.url_regex, url or ''),
                        (self.header_regex, raw_headers or ''),
                        (self.body_regex, body or '')):
            if rx:
                try:
                    if not re.search(rx, hay):
                        return False
                except re.error as e:
                    dbg_warn('breakpoint rule regex invalid', cat='model', err=e)
                    return False
        return True

    def to_dict(self) -> dict:
        return {'id': self.id, 'enabled': self.enabled, 'on': self.on,
                'url_regex': self.url_regex, 'method': self.method,
                'header_regex': self.header_regex, 'body_regex': self.body_regex}

    @classmethod
    def from_dict(cls, d: dict) -> 'BreakpointRule':
        d = d or {}
        return cls(on=d.get('on', 'request'),
                   url_regex=d.get('url_regex', '') or '',
                   method=d.get('method', '') or '',
                   header_regex=d.get('header_regex', '') or '',
                   body_regex=d.get('body_regex', '') or '',
                   enabled=bool(d.get('enabled', True)),
                   id=d.get('id'))


# History annotation — the per-record metadata the History popup edits
# (feature #5). It is NOT a class: it lives as three extra keys merged onto each
# history record dict (see proxy.py record_flow), so existing code that treats a
# record as a flat dict keeps working. The session store persists these keyed by
# the record's 'id'. Flags are a small fixed vocabulary so the UI can colour them.
HISTORY_FLAGS = ('', 'red', 'orange', 'yellow', 'green', 'blue', 'purple')


def blank_annotation() -> dict:
    """The annotation fields merged onto every history record: a tag list, a free
    note, and a single flag colour from HISTORY_FLAGS ('' = unflagged)."""
    return {'tags': [], 'note': '', 'flag': ''}


def annotation_of(rec: dict) -> dict:
    """Return the annotation subset of a history record, filling defaults so the
    History popup always has the three keys present."""
    return {'tags': list(rec.get('tags') or []),
            'note': rec.get('note', '') or '',
            'flag': rec.get('flag', '') or ''}


