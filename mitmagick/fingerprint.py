# ── mitmagick/fingerprint.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Technology fingerprint
# ─────────────────────────────────────────────
_FP_UA = ('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
          '(KHTML, like Gecko) Chrome/120.0 Safari/537.36')


def fp_ua():
    """The User-Agent probes (and the external CLI tools) should present: the
    anonymised identity's UA when anonymisation is ON (auto or manual), else the
    static default `_FP_UA`. Single value — fine for a one-shot tool invocation."""
    return anon_ua(_FP_UA) or _FP_UA


# ── User-supplied extra headers ("Add Headers" popup) injected into EVERY request
# MitMagick makes: the browser crawl (via CDP), the requests-based scan replays and
# fingerprint/API probes, the Repeater/Fuzzer raw sends, and the proxy relay.
# Persisted as settings['custom_headers'] (the raw multi-line text). ──
_CUSTOM_HEADERS = {}


def set_custom_headers(text):
    """Parse 'Name: value' lines (one per line; blank/'#' lines ignored) into the
    global header map used by every request path."""
    global _CUSTOM_HEADERS
    out = {}
    for ln in (text or '').splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#') or ':' not in ln:
            continue
        k, v = ln.split(':', 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    _CUSTOM_HEADERS = out


def custom_headers():
    """A fresh copy of the user's extra headers (name -> value)."""
    return dict(_CUSTOM_HEADERS)


def inject_custom_headers(headers):
    """Merge the user's custom headers into `headers` (case-insensitive override),
    in place, and return it. No-op when none are set."""
    if not _CUSTOM_HEADERS:
        return headers
    lower = {k.lower() for k in _CUSTOM_HEADERS}
    for k in [k for k in headers if k.lower() in lower]:
        del headers[k]
    headers.update(_CUSTOM_HEADERS)
    return headers


# ── User "Replace Headers" (sibling of Add Headers; applied right after it on
# every request path, so Replace is authoritative when both target one header).
# Persisted as settings['replace_headers'] (raw text) + settings['replace_headers_add'].
# add_if_absent ON  = add or overwrite; OFF = only replace a header already present. ──
_REPLACE_HEADERS = {}
_REPLACE_ADD = False


def set_replace_headers(text, add_if_absent):
    """Parse 'Name: value' lines (one per line; blank/'#'/no-colon lines ignored)
    into the replace-header map; store bool(add_if_absent) as the ON/OFF flag."""
    global _REPLACE_HEADERS, _REPLACE_ADD
    out = {}
    for ln in (text or '').splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#') or ':' not in ln:
            continue
        k, v = ln.split(':', 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    _REPLACE_HEADERS = out
    _REPLACE_ADD = bool(add_if_absent)


def replace_headers():
    """The user's replace rules and the add-if-absent flag: (dict, bool)."""
    return dict(_REPLACE_HEADERS), _REPLACE_ADD


def inject_replace_headers(headers):
    """Apply the user's replace rules to `headers` in place (case-insensitive),
    and return it. For each rule name -> value: overwrite the matching header if
    present; otherwise add it only when add_if_absent is ON. No-op when empty."""
    if not _REPLACE_HEADERS:
        return headers
    for name, value in _REPLACE_HEADERS.items():
        matches = [k for k in headers if k.lower() == name.lower()]
        if matches:
            for k in matches:
                headers[k] = value
        elif _REPLACE_ADD:
            headers[name] = value
    return headers


# ── Tech Scan payloads (Scan Settings ▸ Manage tech-scan) ──
# The ONLY two things the Tech Scan actively sends that are worth editing: the list
# of paths it requests when brute-forcing (Aggressive), and the single benign
# string its active WAF probe triggers with. Both default to the built-ins; the app
# overrides them through set_tech_probes() from the saved settings.
# The built-in WAF trigger — a benign string signature WAFs commonly block. One GET
# carries it; nothing is exploited and the database is never identified from it.
DEFAULT_WAF_PROBE = "1' OR '1'='1 <x>"
_TECH_PATHS = None          # override list, or None → _FP_COMMON_PATHS
_TECH_PORTS = None          # override port list, or None → _FP_COMMON_PORTS
_TECH_WAF_PROBE = None      # override string, or None → DEFAULT_WAF_PROBE
_TECH_DELAY = 0.0           # seconds the active probes wait before each request

# Which fingerprint probes read what the server already returns (passive) and which
# actively send paths / port connects / OPTIONS / the WAF trigger (active). Manage
# tech-scan's Passive / Active checkboxes gate fingerprint_target() by these.
PASSIVE_PROBES = frozenset((
    'wapp', 'techcli', 'sec_headers', 'tls', 'dns', 'http_versions', 'cname',
    'whois', 'favicon', 'site_meta'))
ACTIVE_PROBES = frozenset((
    'cms_version', 'wafw00f', 'ports', 'whatweb', 'nmap', 'common_paths',
    'options', 'waf'))


def tech_paths_from_text(text):
    """Parse a tech-scan path list (one per line; blank / '#'-comment lines skipped;
    a leading '/' is kept as typed) into a de-duplicated list."""
    out = []
    for ln in (text or '').splitlines():
        ln = ln.strip()
        if ln and not ln.startswith('#'):
            out.append(ln)
    return list(dict.fromkeys(out))


def tech_ports_from_text(text):
    """Parse a tech-scan port list: the leading integer of each non-comment line
    ('3306  mysql' → 3306), de-duplicated, order kept."""
    out = []
    for ln in (text or '').splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        tok = ln.split()[0]
        try:
            p = int(tok)
        except ValueError:
            continue
        if 0 < p < 65536 and p not in out:
            out.append(p)
    return out


def default_tech_ports_text():
    """The built-in ports as 'port  service' lines (what the editor shows unset)."""
    return '\n'.join('%-6d %s' % (p, _FP_PORT_SERVICE.get(p, ''))
                     for p in _FP_COMMON_PORTS).rstrip()


def default_tech_paths_text():
    """The built-in probe paths as newline text (what the editor shows unset)."""
    return '\n'.join(_FP_COMMON_PATHS)


def set_tech_probes(paths_text='', waf_probe='', ports_text='', delay=0.0):
    """Install the Manage tech-scan overrides. Empty text keeps the built-in list;
    an empty WAF string keeps the built-in trigger (it is never blank, so the probe
    always carries something recognisable)."""
    global _TECH_PATHS, _TECH_PORTS, _TECH_WAF_PROBE, _TECH_DELAY
    _TECH_PATHS = tech_paths_from_text(paths_text) or None
    _TECH_PORTS = tech_ports_from_text(ports_text) or None
    _TECH_WAF_PROBE = (waf_probe or '').strip() or None
    try:
        _TECH_DELAY = max(0.0, min(600.0, float(delay)))
    except (TypeError, ValueError):
        _TECH_DELAY = 0.0


def _tech_probe_paths():
    """The paths the Tech Scan requests: the user's list, else the built-in."""
    return _TECH_PATHS if _TECH_PATHS else _FP_COMMON_PATHS


def _tech_probe_ports():
    """The ports the Tech Scan connects to: the user's list, else the built-in."""
    return _TECH_PORTS if _TECH_PORTS else _FP_COMMON_PORTS


def _tech_delay():
    """Seconds the active Tech Scan probes wait before each request (0 = none)."""
    return _TECH_DELAY


def _tech_waf_probe():
    """The Tech Scan's active WAF-trigger string: the user's, else the built-in."""
    return _TECH_WAF_PROBE or DEFAULT_WAF_PROBE


def _fp_headers(extra=None):
    """The default probe headers (User-Agent + any custom headers), plus `extra`."""
    h = {'User-Agent': _FP_UA}
    apply_anon(h)                           # anonymise UA/client hints when ON
    inject_custom_headers(h)
    inject_replace_headers(h)
    apply_force_fresh(h)
    if extra:
        h.update(extra)
    return h

# ── Fingerprint corpus ────────────────────────────────────────────────
# The detection signatures (ports, probe paths, and the framework / CMS /
# language / server / cookie / header tables) are *data*, not logic. They live
# here as the built-in default and are materialised to an editable JSON file
# (mitmagick_fingerprints.json, next to the script — override with the
# MITMAGICK_FP_DB env var) on first run. A user file is merged OVER these
# defaults, so the corpus can be extended for not-yet-seen technologies without
# touching the code, while a missing/corrupt file always falls back safely.
#
# Table formats:
#   ports        : {"<port>": "service"}
#   paths        : ["/probe/path", ...]
#   server       : [["needle", "Category", "Label"], ...]   (matched in Server header)
#   cookie       : [["needle", "Category", "Label"], ...]   (matched in Set-Cookie)
#   header       : [["header-name", "Category", "Label"|""], ...]  ("" => use the header's value)
#   content_type : [["needle", "Category", "Label"], ...]   (matched in Content-Type)
#   ext          : [["url-path regex", "Category", "Label"], ...]
#   body         : [{"any"|"all": ["needle", ...], "add": [["Category", "Label"], ...]}, ...]
_DEFAULT_FP_DB = {
    "ports": {
        "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns",
        "80": "http", "110": "pop3", "111": "rpcbind", "135": "msrpc",
        "139": "netbios-ssn", "143": "imap", "389": "ldap", "443": "https",
        "445": "smb", "465": "smtps", "587": "submission", "636": "ldaps",
        "873": "rsync", "993": "imaps", "995": "pop3s", "1080": "socks",
        "1433": "mssql", "1521": "oracle", "1723": "pptp", "2049": "nfs",
        "3000": "http-dev", "3306": "mysql", "3389": "rdp", "3690": "svn",
        "4443": "https-alt", "4444": "metasploit", "5000": "http-dev",
        "5432": "postgres", "5601": "kibana", "5672": "amqp", "5900": "vnc",
        "5984": "couchdb", "6379": "redis", "6443": "kubernetes-api",
        "7000": "cassandra", "7001": "cassandra", "8000": "http-alt",
        "8008": "http-alt", "8080": "http-proxy", "8081": "http-alt",
        "8086": "influxdb", "8443": "https-alt", "8888": "http-alt",
        "9000": "http-alt", "9090": "prometheus", "9092": "kafka",
        "9200": "elasticsearch", "9300": "es-internode", "11211": "memcache",
        "27017": "mongodb",
    },
    "paths": [
        "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
        "/.well-known/openid-configuration", "/humans.txt", "/crossdomain.xml",
        "/.git/HEAD", "/.gitignore", "/.env", "/.DS_Store", "/.svn/entries",
        "/server-status", "/server-info", "/phpinfo.php", "/info.php",
        "/wp-login.php", "/wp-json/", "/administrator/", "/admin/", "/admin.php",
        "/manager/html", "/api/", "/api/v1/", "/api/v2/", "/graphql",
        "/swagger.json", "/swagger-ui/", "/openapi.json", "/v2/api-docs",
        "/actuator", "/actuator/health", "/metrics", "/health",
    ],
    "server": [
        ["apache-coyote", "Server-Software", "Apache Tomcat (Coyote)"],
        ["apache", "Server-Software", "Apache httpd"],
        ["openresty", "Server-Software", "OpenResty (nginx + Lua)"],
        ["tengine", "Server-Software", "Tengine (Alibaba nginx fork)"],
        ["nginx", "Server-Software", "nginx"],
        ["microsoft-iis", "Server-Software", "Microsoft IIS"],
        ["lighttpd", "Server-Software", "Lighttpd"],
        ["caddy", "Server-Software", "Caddy (Go)"],
        ["jetty", "Server-Software", "Eclipse Jetty (Java)"],
        ["cowboy", "Server-Software", "Cowboy (Erlang/Elixir)"],
        ["gunicorn", "Language", "Python (Gunicorn WSGI)"],
        ["uvicorn", "Language", "Python (Uvicorn ASGI)"],
        ["hypercorn", "Language", "Python (Hypercorn ASGI)"],
        ["werkzeug", "Framework", "Flask / Werkzeug (Python)"],
        ["phusion passenger", "Framework", "Ruby (Phusion Passenger)"],
        ["puma", "Framework", "Ruby (Puma)"],
        ["unicorn", "Framework", "Ruby (Unicorn)"],
        ["kestrel", "Server-Software", "Kestrel (.NET)"],
        ["express", "Framework", "Express (Node.js)"],
        ["haproxy", "Proxy / LB", "HAProxy"],
        ["varnish", "Proxy / LB", "Varnish Cache"],
        ["traefik", "Proxy / LB", "Traefik"],
        ["envoy", "Proxy / LB", "Envoy"],
        ["istio", "Proxy / LB", "Istio / Envoy sidecar"],
        ["amazons3", "Hosting", "AWS S3"],
        ["googlefe", "Hosting", "Google Frontend"],
        ["wallarm", "WAF", "Wallarm"],
    ],
    "cookie": [
        ["phpsessid", "Language", "PHP"],
        ["jsessionid", "Language", "Java (servlet)"],
        ["asp.net_sessionid", "Framework", "ASP.NET (WebForms / MVC)"],
        [".aspnet.applicationcookie", "Framework", "ASP.NET Identity"],
        ["__requestverificationtoken", "Framework", "ASP.NET MVC (anti-forgery)"],
        ["arraffinity", "Hosting", "Azure App Service"],
        ["laravel_session", "Framework", "Laravel (PHP)"],
        ["xsrf-token", "Framework", "Laravel / Angular (XSRF)"],
        ["csrftoken", "Framework", "Django (Python)"],
        ["django_language", "Framework", "Django (Python)"],
        ["_rails_session", "Framework", "Ruby on Rails"],
        ["_session_id", "Framework", "Ruby on Rails / Sinatra"],
        ["symfony", "Framework", "Symfony (PHP)"],
        ["ci_session", "Framework", "CodeIgniter (PHP)"],
        ["cakephp", "Framework", "CakePHP (PHP)"],
        ["fuelid", "Framework", "FuelPHP (PHP)"],
        ["yiisession", "Framework", "Yii (PHP)"],
        ["connect.sid", "Framework", "Express / Connect (Node.js)"],
        ["express.sid", "Framework", "Express (Node.js)"],
        ["koa.sid", "Framework", "Koa.js (Node.js)"],
        ["koa:sess", "Framework", "Koa.js (Node.js)"],
        ["sails.sid", "Framework", "Sails.js (Node.js)"],
        ["hapi-session", "Framework", "Hapi.js (Node.js)"],
        ["_phoenix_session", "Framework", "Phoenix (Elixir)"],
        ["_phoenix_", "Framework", "Phoenix (Elixir)"],
        ["plack_session", "Framework", "Perl (Plack)"],
        ["roundcube_sessid", "Application", "Roundcube webmail"],
        ["gx_session", "Application", "Genexus"],
        ["_pk_id", "Analytics", "Matomo"],
    ],
    "header": [
        ["cf-ray", "CDN", "Cloudflare"],
        ["cf-cache-status", "CDN", "Cloudflare"],
        ["x-amz-cf-id", "CDN", "AWS CloudFront"],
        ["x-amz-cf-pop", "CDN", "AWS CloudFront"],
        ["x-azure-ref", "CDN", "Azure Front Door"],
        ["x-azure-fdid", "CDN", "Azure Front Door"],
        ["x-served-by", "CDN", "Fastly (likely)"],
        ["x-fastly-request-id", "CDN", "Fastly"],
        ["x-akamai-transformed", "CDN", "Akamai"],
        ["x-akamai-request-id", "CDN", "Akamai"],
        ["x-cdn", "CDN", ""],
        ["x-vercel-id", "Hosting", "Vercel"],
        ["x-nf-request-id", "Hosting", "Netlify"],
        ["x-github-request-id", "Hosting", "GitHub Pages"],
        ["x-render-origin-server", "Hosting", "Render"],
        ["fly-request-id", "Hosting", "Fly.io"],
        ["x-railway-edge", "Hosting", "Railway"],
        ["x-cloud-trace-context", "Hosting", "Google Cloud"],
        ["x-goog-generation", "Hosting", "Google Cloud Storage"],
        ["do-app-origin", "Hosting", "DigitalOcean App Platform"],
        ["x-do-app-origin", "Hosting", "DigitalOcean App Platform"],
    ],
    "content_type": [
        ["application/json", "Content-Type", "JSON"],
        ["application/grpc-web", "API", "gRPC-Web"],
        ["application/vnd.api+json", "API", "JSON:API"],
        ["application/hal+json", "API", "HAL"],
        ["application/json-rpc", "API", "JSON-RPC"],
        ["application/soap+xml", "API", "SOAP"],
    ],
    "ext": [
        [r"\.(php|php\d|phtml)(?:/|$)", "Language", "PHP"],
        [r"\.(aspx?|asmx|ashx|cshtml)(?:/|$)", "Language", ".NET (ASP)"],
        [r"\.(jsp|jspx|do|action)(?:/|$)", "Language", "Java (servlet)"],
        [r"\.(cgi|pl)(?:/|$)", "Language", "Perl / CGI"],
        [r"\.rb(?:/|$)", "Language", "Ruby"],
        [r"\.py(?:/|$)", "Language", "Python"],
        [r"\.(go)(?:/|$)", "Language", "Go"],
    ],
    "body": [
        {"any": ["wp-content", "/wp-includes/", "wp-json"], "add": [["CMS", "WordPress"]]},
        {"any": ["woocommerce"], "add": [["CMS", "WooCommerce (WordPress)"]]},
        {"any": ["drupal.settings", "/sites/default/files"], "add": [["CMS", "Drupal"]]},
        {"any": ["joomla!", "/media/jui/"], "add": [["CMS", "Joomla"]]},
        {"any": ["/ghost/"], "add": [["CMS", "Ghost"]]},
        {"any": ["craftcms", "/cpresources/"], "add": [["CMS", "Craft CMS"]]},
        {"any": ["cdn.shopify.com", "shopify-payment-button"], "add": [["Platform", "Shopify"]]},
        {"any": ["static.wixstatic.com"], "add": [["Platform", "Wix"]]},
        {"any": ["static1.squarespace.com"], "add": [["Platform", "Squarespace"]]},
        {"any": ["__next_data__", "/_next/static"], "add": [["Framework", "Next.js"], ["Library", "React"]]},
        {"any": ["__nuxt__", "/_nuxt/"], "add": [["Framework", "Nuxt.js"], ["Library", "Vue.js"]]},
        {"any": ["window.___gatsby", "/page-data/"], "add": [["Framework", "Gatsby"], ["Library", "React"]]},
        {"any": ["/_astro/", "astro-island"], "add": [["Framework", "Astro"]]},
        {"any": ["sveltekit", "data-sveltekit"], "add": [["Framework", "SvelteKit"], ["Library", "Svelte"]]},
        {"any": ["__remix", "remix-context"], "add": [["Framework", "Remix"]]},
        {"any": ["hx-get", "hx-post", "htmx.org"], "add": [["Library", "htmx"]]},
        {"any": ["_blazor", "blazor.server.js", "blazor.webassembly.js"], "add": [["Framework", "Blazor (.NET)"]]},
        {"any": ["flutter_service_worker", "flutter.js", "main.dart.js"], "add": [["Framework", "Flutter Web"]]},
        {"any": ["data-turbo", "turbo-frame"], "add": [["Library", "Hotwire Turbo"]]},
        {"any": ["stimulus", "data-controller="], "add": [["Library", "Stimulus"]]},
        {"any": ["jquery"], "add": [["Library", "jQuery"]]},
        {"any": ["bootstrap.min.css", "bootstrap.css"], "add": [["Library", "Bootstrap"]]},
        {"any": ["tailwind"], "add": [["Library", "Tailwind CSS"]]},
        {"any": ["lodash"], "add": [["Library", "Lodash"]]},
        {"any": ["moment.js", "moment.min.js"], "add": [["Library", "Moment.js"]]},
        {"any": ["d3.js", "/d3.v"], "add": [["Library", "D3.js"]]},
        {"any": ["three.js", "/three.min.js"], "add": [["Library", "Three.js"]]},
        {"any": ["magento", "/skin/frontend/", "mage/cookies"], "add": [["CMS", "Magento"]]},
        {"any": ["prestashop"], "add": [["CMS", "PrestaShop"]]},
        {"any": ["/typo3/", "typo3-cms"], "add": [["CMS", "TYPO3"]]},
        {"any": ["sitecore", "/sitecore/"], "add": [["CMS", "Sitecore (.NET)"]]},
        {"any": ["umbraco"], "add": [["CMS", "Umbraco (.NET)"]]},
        {"any": ["bitrix", "/bitrix/"], "add": [["CMS", "Bitrix"]]},
        {"any": ["contentful", "images.ctfassets.net"], "add": [["CMS", "Contentful (headless)"]]},
        {"any": ["sanity.io", "cdn.sanity.io"], "add": [["CMS", "Sanity (headless)"]]},
        {"any": ["bigcommerce"], "add": [["Platform", "BigCommerce"]]},
        {"any": ["webflow", "assets.website-files.com"], "add": [["Platform", "Webflow"]]},
        {"any": ["salesforce-", "force.com"], "add": [["Platform", "Salesforce Commerce / Force.com"]]},
        {"any": ["streamlit"], "add": [["Framework", "Streamlit (Python)"]]},
        {"any": ["gradio"], "add": [["Framework", "Gradio (Python)"]]},
        {"any": ["javax.faces", "jsf.js", "/javax.faces.resource/"], "add": [["Framework", "JSF (Java)"]]},
        {"any": ["vaadin"], "add": [["Framework", "Vaadin (Java)"]]},
        {"any": ["webpackchunk", "/webpack-"], "add": [["Build Tool", "Webpack"]]},
        {"any": ["/@vite/", "data-vite-", "vite/client"], "add": [["Build Tool", "Vite"]]},
        {"any": ["/parcel-", "parcelrequire"], "add": [["Build Tool", "Parcel"]]},
        {"any": ["/socket.io/"], "add": [["Real-time", "Socket.IO"]]},
        {"any": ["pusher.com/", "pusher-js"], "add": [["Real-time", "Pusher"]]},
        {"any": ["ably.io"], "add": [["Real-time", "Ably"]]},
        {"any": ["pubnub"], "add": [["Real-time", "PubNub"]]},
        {"any": ["/graphql", "__apollo_state__"], "add": [["API", "GraphQL"]]},
        {"any": ["swagger-ui", "/swagger"], "add": [["API", "Swagger / OpenAPI"]]},
        {"any": ["\"openapi\":"], "add": [["API", "OpenAPI"]]},
        {"any": ["googletagmanager", "google-analytics"], "add": [["Analytics", "Google Analytics / GTM"]]},
        {"any": ["connect.facebook.net", "fbevents.js"], "add": [["Analytics", "Meta Pixel"]]},
        {"any": ["static.hotjar.com"], "add": [["Analytics", "Hotjar"]]},
        {"any": ["plausible.io/js/"], "add": [["Analytics", "Plausible"]]},
        {"any": ["matomo.js"], "add": [["Analytics", "Matomo"]]},
        {"any": ["cdn.mxpnl.com", "mixpanel"], "add": [["Analytics", "Mixpanel"]]},
        {"any": ["cdn.segment.com"], "add": [["Analytics", "Segment"]]},
        {"any": ["cdn.heapanalytics.com"], "add": [["Analytics", "Heap"]]},
        {"any": ["omtrdc.net", "demdex.net"], "add": [["Analytics", "Adobe Analytics"]]},
        {"any": ["fullstory.com"], "add": [["Analytics", "FullStory"]]},
        {"any": ["cdn.amplitude.com"], "add": [["Analytics", "Amplitude"]]},
        {"any": ["cdn.cookielaw.org", "onetrust"], "add": [["Privacy", "OneTrust"]]},
    ],
}


def _fp_db_path():
    """Where the editable fingerprint corpus lives. Override with MITMAGICK_FP_DB;
    otherwise it sits next to this script."""
    env = os.environ.get('MITMAGICK_FP_DB')
    if env:
        return env
    return resource_path('mitmagick_fingerprints.json')


def _merge_fp_db(base, override):
    """Merge a user corpus over the defaults: dict tables update key-wise, list
    tables are extended (de-duplicated), unknown keys are added as-is."""
    out = {k: (dict(v) if isinstance(v, dict) else list(v))
           for k, v in base.items()}
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            for item in v:
                if item not in out[k]:
                    out[k].append(item)
        else:
            out[k] = v
    return out


def _load_fp_db():
    """Load the fingerprint corpus: a user file (merged over the defaults) if one
    exists, otherwise the built-in defaults held in memory. The defaults are NO
    LONGER materialised to disk — nothing is written here, so the app never
    auto-creates mitmagick_fingerprints.json. (A user can still drop their own file
    at _fp_db_path() / MITMAGICK_FP_DB to extend the corpus.) Always degrades to
    the built-in defaults on any error."""
    defaults = {k: (dict(v) if isinstance(v, dict) else list(v))
                for k, v in _DEFAULT_FP_DB.items()}
    path = _fp_db_path()
    try:
        if os.path.isfile(path):
            with open(path, 'r', encoding='utf-8') as f:
                merged = _merge_fp_db(defaults, json.load(f))
            dbg_ok('fingerprint corpus loaded (user file merged)',
                   cat='fingerprint', path=path,
                   body_sigs=len(merged.get('body', [])),
                   ports=len(merged.get('ports', {})))
            return merged
    except Exception:
        dbg_exc('loading user fingerprint corpus', cat='fingerprint', path=path)
    dbg('fingerprint corpus using built-in defaults', cat='fingerprint',
        body_sigs=len(defaults.get('body', [])))
    return defaults


FP_DB = _load_fp_db()
# Derived views kept for the port/path probes (built from whatever corpus loaded).
def bundled_wordlist(name, fallback):
    """The lines of mitmagick/wordlists/<name> (blank and '#' lines skipped,
    de-duplicated, order kept) as a tuple; `fallback` when the file is missing,
    unreadable or empty. See mitmagick/wordlists/README.md for each list's source."""
    try:
        with open(resource_path('mitmagick', 'wordlists', name),
                  encoding='utf-8', errors='ignore') as f:
            words = [ln.strip() for ln in f]
    except OSError:
        dbg('bundled wordlist missing, using fallback', cat='fingerprint',
            name=name, fallback_n=len(fallback))
        return tuple(fallback)
    words = tuple(dict.fromkeys(w for w in words if w and not w.startswith('#')))
    return words or tuple(fallback)


# The Tech Scan's defaults (see mitmagick/wordlists/README.md): the corpus's own
# tell-tale paths first, then SecLists quickhits.txt; nmap's default 1000 TCP
# ports plus any the corpus adds. Service names: the corpus's, else nmap's.
def _bundled_ports():
    """{port: service} from mitmagick/wordlists/tech-ports.txt ('port  service'
    lines); {} when the file is missing."""
    out = {}
    try:
        with open(resource_path('mitmagick', 'wordlists', 'tech-ports.txt'),
                  encoding='utf-8', errors='ignore') as f:
            for ln in f:
                parts = ln.split()
                if parts and parts[0].isdigit():
                    out[int(parts[0])] = parts[1] if len(parts) > 1 else ''
    except OSError:
        dbg('bundled tech-ports.txt missing', cat='fingerprint')
    return out


_FP_PORT_SERVICE = {**_bundled_ports(),
                    **{int(p): s for p, s in FP_DB.get('ports', {}).items()}}
_FP_COMMON_PORTS = sorted(_FP_PORT_SERVICE)
_FP_COMMON_PATHS = list(dict.fromkeys(
    list(FP_DB.get('paths', [])) + [
        '/' + p.lstrip('/') for p in bundled_wordlist('tech-paths.txt', ())]))
_FP_WORKERS = 50            # concurrent path requests / port connects (no delay)


def _fp_probe_http(url: str):
    """First-pass HTTP probe: returns (section_text, response_or_None)."""
    if not REQUESTS_AVAILABLE:
        dbg_warn('http probe skipped: requests not installed', cat='fingerprint')
        return '── HTTP ──\n  [requests not installed]', None
    dbg('http fingerprint probe', cat='fingerprint', url=urlparse(url).netloc)
    try:
        r = requests.get(url, timeout=10, allow_redirects=True, verify=False,
                         headers=_fp_headers())
    except Exception as e:
        dbg_warn('http fingerprint probe failed', cat='fingerprint',
                 host=urlparse(url).netloc, err=e)
        return f'── HTTP ──\n  Error probing {url}: {e}', None

    findings: dict[str, list[str]] = {}

    def add(cat, item):
        """Record a detected technology `item` under category `cat`, de-duped."""
        bucket = findings.setdefault(cat, [])
        if item and item not in bucket:
            bucket.append(item)

    headers = r.headers
    hdr_low = {k.lower(): v for k, v in headers.items()}
    body = r.text[:400000]
    body_low = body.lower()

    if 'server' in hdr_low:        add('Server', hdr_low['server'])
    if 'x-powered-by' in hdr_low:  add('Powered By', hdr_low['x-powered-by'])
    if 'x-aspnet-version' in hdr_low:
        add('Framework', f"ASP.NET {hdr_low['x-aspnet-version']}")
    if 'x-aspnetmvc-version' in hdr_low:
        add('Framework', f"ASP.NET MVC {hdr_low['x-aspnetmvc-version']}")
    if 'x-generator' in hdr_low:   add('Generator', hdr_low['x-generator'])
    if 'x-drupal-cache' in hdr_low: add('CMS', 'Drupal')

    # Refine Server header into specific software / language buckets (corpus-driven).
    srv = hdr_low.get('server', '').lower()
    for needle, cat, label in FP_DB.get('server', []):
        if needle in srv:
            add(cat, label)

    cookies_low = ' ; '.join(headers.values()).lower()
    for needle, cat, label in FP_DB.get('cookie', []):
        if needle in cookies_low:
            add(cat, label)

    # Header-name signatures (CDN / hosting). An empty label means "report the
    # header's own value" (e.g. the X-CDN header names the CDN).
    for needle, cat, label in FP_DB.get('header', []):
        if needle in hdr_low:
            add(cat, label or hdr_low.get(needle, 'unknown'))
    # Heroku marker is the value of the Via header, not its name.
    if 'vegur' in hdr_low.get('via', '').lower():
        add('Hosting', 'Heroku')

    m = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']',
                  body, re.I)
    if m:
        add('Generator', m.group(1))

    # Corpus-driven body signatures: substring matchers for CMS / framework /
    # library / build-tool / real-time / analytics / platform technologies.
    # Each entry matches if 'any' (or 'all') of its needles appear in the body,
    # then contributes one or more (Category, Label) findings.
    for entry in FP_DB.get('body', []):
        needles = entry.get('all') or entry.get('any') or []
        if not needles:
            continue
        combine = all if entry.get('all') else any
        if combine(s in body_low for s in needles):
            for cat, label in entry.get('add', []):
                add(cat, label)

    # ── Heuristics that need code, not a flat table ────────────────────
    # Front-end library, lowest-priority (only if a bundle didn't already name
    # one); needs a regex + the "already found?" guard, so it stays inline.
    if 'Library' not in findings:
        if 'data-reactroot' in body_low or 'data-react-helmet' in body_low:
            add('Library', 'React')
        elif re.search(r'ng-version=["\']', body, re.I) or 'ng-controller' in body_low:
            add('Library', 'Angular')
        elif 'data-v-' in body or '__vue__' in body_low or 'vue.js' in body_low:
            add('Library', 'Vue.js')
    # Strapi only counts when corroborated by a header (avoids false positives
    # from the word appearing in copy), so it can't be a plain body needle.
    if 'strapi' in body_low and ('strapi' in hdr_low.get('x-powered-by', '').lower()
                                  or '/strapi/' in body_low):
        add('CMS', 'Strapi (headless)')
    if 'upgrade' in hdr_low and 'websocket' in hdr_low.get('upgrade', '').lower():
        add('Real-time', 'WebSocket upgrade hinted')
    if re.search(r'<link\s+rel=["\']manifest["\']', body, re.I):
        add('Platform', 'PWA (Web App Manifest)')
    if re.search(r'<meta\s+name=["\']apple-mobile-web-app', body, re.I):
        add('Platform', 'Apple Mobile Web App')

    # File-extension language hints from the URL path (corpus-driven regexes).
    url_path_low = urlparse(r.url).path.lower()
    for pat, cat, label in FP_DB.get('ext', []):
        try:
            if re.search(pat, url_path_low):
                add(cat, label)
        except re.error:
            dbg_warn('bad ext regex in corpus', cat='fingerprint', pattern=pat)
            continue

    # Content-Type signatures (corpus-driven).
    ct_low = hdr_low.get('content-type', '').lower()
    for needle, cat, label in FP_DB.get('content_type', []):
        if needle in ct_low:
            add(cat, label)
    # API styles that need a body OR path test in addition to Content-Type.
    if 'application/json-rpc' in ct_low or '"jsonrpc"' in body_low:
        add('API', 'JSON-RPC')
    if 'odata' in ct_low or 'odata.context' in body_low:
        add('API', 'OData')
    if '<soap:' in body_low or '<methodcall>' in body_low or '?wsdl' in body_low:
        add('API', 'SOAP / XML-RPC')
    if re.search(r'/v\d+/[a-z]', url_path_low) or '/api/' in url_path_low or '/rest/' in url_path_low:
        add('API', 'REST-style endpoint path')

    # Tech-only output: just the technologies detected, grouped by category.
    out = ['── Server & Application Signatures ──']
    order = ['Server-Software', 'Server', 'Powered By', 'Language', 'Framework',
             'Library', 'Build Tool', 'Real-time', 'CMS', 'Platform',
             'Application', 'Generator', 'API', 'Content-Type', 'CDN',
             'Hosting', 'Proxy / LB', 'WAF', 'Analytics']
    found_any = False
    for cat in order:
        if cat in findings:
            found_any = True
            out.append(f'  {cat}:')
            for item in findings[cat]:
                out.append(f'    • {item}')
    if not found_any:
        out.append('  (no technology signatures matched)')
    dbg_ok('http fingerprint probe done', cat='fingerprint',
           status=getattr(r, 'status_code', None),
           categories=len(findings),
           matches=sum(len(v) for v in findings.values()))
    return '\n'.join(out), r


def _fp_probe_wappalyzer(url, response):
    """Run python-Wappalyzer against the landing response and return a formatted
    technology list (name + versions + categories). Wappalyzer's bundled
    apps.json emits malformed-regex UserWarnings at compile time, so they are
    suppressed. Returns an error/empty note on failure or no match."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            wapp = Wappalyzer.latest()
            wp = WebPage.new_from_response(response)
            tech = wapp.analyze_with_versions_and_categories(wp)
        if not tech:
            dbg('wappalyzer: no signatures matched', cat='fingerprint')
            return '── Detected Technologies ──\n  (no signatures matched)'
        out = ['── Detected Technologies ──']
        for name, info in sorted(tech.items()):
            versions = info.get('versions') or []
            cats = info.get('categories') or []
            v = (' ' + ' / '.join(versions)) if versions else ''
            c = (f"  [{', '.join(cats)}]") if cats else ''
            out.append(f'  • {name}{v}{c}')
        dbg_ok('wappalyzer probe done', cat='fingerprint', techs=len(tech))
        return '\n'.join(out)
    except Exception as e:
        dbg_exc('wappalyzer probe failed', cat='fingerprint')
        return f'── Detected Technologies ──\n  (error: {e})'


# Security-relevant response headers, reported as present (with value) or
# missing. Reuses the landing response — no extra request — so it is free and
# safe to run in every mode. Reveals posture (HSTS/CSP/etc.) and often the
# stack / proxy too.
_SEC_HEADERS = [
    ('Strict-Transport-Security',     'HSTS'),
    ('Content-Security-Policy',       'CSP'),
    ('X-Frame-Options',               'X-Frame-Options'),
    ('X-Content-Type-Options',        'X-Content-Type-Options'),
    ('Referrer-Policy',               'Referrer-Policy'),
    ('Permissions-Policy',            'Permissions-Policy'),
    ('Cross-Origin-Opener-Policy',    'COOP'),
    ('Cross-Origin-Embedder-Policy',  'COEP'),
    ('Cross-Origin-Resource-Policy',  'CORP'),
    ('X-XSS-Protection',              'X-XSS-Protection'),
]


def _fp_probe_sec_headers(response):
    """Report security-relevant response headers (HSTS/CSP/etc.) as present (with
    value) or missing, plus session-cookie flags, reusing the landing response so
    it costs no extra request."""
    if response is None:
        return ''
    h = {k.lower(): v for k, v in response.headers.items()}
    present, missing = [], []
    for header, label in _SEC_HEADERS:
        v = h.get(header.lower())
        if v:
            present.append(f'  • {label}: {v if len(v) <= 90 else v[:87] + "…"}')
        else:
            missing.append(label)
    cookie = (response.headers.get('Set-Cookie') or '').lower()
    if cookie:
        flags = ', '.join(f'{f}={"yes" if f in cookie else "no"}'
                          for f in ('httponly', 'secure', 'samesite'))
        present.append(f'  • Session-cookie flags: {flags}')
    out = ['── Security Headers ──']
    out += present if present else ['  (no hardening headers present)']
    if missing:
        out.append('  Missing: ' + ', '.join(missing))
    return '\n'.join(out)


def _fp_probe_tls(host, port):
    """Open a TLS connection and report the negotiated protocol, cipher, ALPN,
    and certificate subject/issuer/validity/SANs. Advertises both h2 and
    http/1.1 so the server's preference shows. Certificate validation is
    disabled (recon, not trust). Returns an error note on failure."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_alpn_protocols(['h2', 'http/1.1'])
        except Exception:
            pass
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                cipher = ss.cipher()
                version = ss.version()
                try:
                    alpn = ss.selected_alpn_protocol()
                except Exception:
                    alpn = None
        out = ['── TLS ──',
               f'  Protocol: {version}',
               f'  Cipher:   {cipher[0]} ({cipher[2]} bits)' if cipher else '  Cipher:   ?']
        if alpn:
            out.append(f'  ALPN:     {alpn}')
        if cert:
            subj = dict(x[0] for x in cert.get('subject', []))
            iss  = dict(x[0] for x in cert.get('issuer', []))
            out.append(f'  Subject:  CN={subj.get("commonName", "?")}')
            out.append(f'  Issuer:   CN={iss.get("commonName", "?")}, '
                       f'O={iss.get("organizationName", "?")}')
            out.append(f'  Valid:    {cert.get("notBefore")} → {cert.get("notAfter")}')
            sans = cert.get('subjectAltName', [])
            if sans:
                out.append('  SANs:')
                for _typ, name in sans[:40]:
                    out.append(f'    • {name}')
        dbg_ok('tls probe done', cat='fingerprint', host=host, port=port)
        return '\n'.join(out)
    except Exception as e:
        dbg_warn('tls probe failed', cat='fingerprint', host=host, port=port,
                 err=e)
        return f'── TLS ──\n  (error: {e})'


def _fp_probe_dns(host):
    """Resolve common DNS record types (A/AAAA/CNAME/MX/NS/TXT/SOA/CAA) for the
    host via dnspython, falling back to a basic gethostbyname lookup when it
    isn't installed. Returns '' when nothing resolves."""
    out = ['── DNS ──']
    found = False
    if DNS_AVAILABLE:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5
        for rtype in ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA'):
            try:
                ans = resolver.resolve(host, rtype)
                found = True
                out.append(f'  {rtype}:')
                for r in ans:
                    out.append(f'    • {r.to_text()}')
            except Exception:
                # Expected miss (record type absent); not logged per-type to
                # avoid flooding the 8-record loop.
                pass
    else:
        try:
            name, aliases, ips = socket.gethostbyname_ex(host)
            found = True
            out.append(f'  Canonical: {name}')
            if aliases:
                out.append(f'  Aliases:   {", ".join(aliases)}')
            out.append(f'  A:         {", ".join(ips)}')
        except Exception as e:
            dbg_warn('dns gethostbyname_ex failed', cat='fingerprint',
                     host=host, err=e)
            out.append(f'  (lookup failed: {e})')
    dbg('dns probe done', cat='fingerprint', host=host, resolved=found)
    return '\n'.join(out) if found else ''


def _fp_probe_whois(host):
    """Look up WHOIS registration details (registrar, dates, name servers, org,
    country, contact emails) for the host's registrable domain. Returns '' when
    nothing useful comes back, or an error note on failure."""
    try:
        labels = host.split('.')
        domain = '.'.join(labels[-2:]) if len(labels) > 2 else host
        w = whois_lib.whois(domain)
        out = ['── WHOIS ──', f'  Domain: {domain}']
        for k in ('registrar', 'creation_date', 'expiration_date',
                  'updated_date', 'name_servers', 'org', 'country',
                  'emails'):
            v = w.get(k) if isinstance(w, dict) else getattr(w, k, None)
            if v:
                if isinstance(v, (list, tuple, set)):
                    v = ', '.join(sorted({str(x) for x in v}))
                out.append(f'  {k}: {v}')
        dbg('whois probe done', cat='fingerprint', fields=len(out) - 2)
        return '\n'.join(out) if len(out) > 2 else ''
    except Exception as e:
        dbg_warn('whois probe failed', cat='fingerprint', err=e)
        return f'── WHOIS ──\n  (error: {e})'


def _fp_probe_common_paths(base_url):
    """Probe a list of well-known/interesting paths and report which exist.
    First calibrates against two guaranteed-nonexistent paths so a catch-all
    (SPA/framework fallback) that 200s for everything can be detected by its
    content length and filtered out."""
    if not REQUESTS_AVAILABLE:
        dbg_warn('common-paths probe skipped: requests not installed',
                 cat='fingerprint')
        return ''
    session = requests.Session()
    session.verify = False
    session.headers['User-Agent'] = _FP_UA
    anon_apply_session(session)             # random/manual identity when anon ON
    session.headers.update(custom_headers())

    fallback_lengths: set[int] = set()
    for sentinel in ('/__mitmagick_404_probe_1__',
                     f'/__mitmagick_404_probe_{os.urandom(4).hex()}__'):
        try:
            r = session.get(urljoin(base_url, sentinel), timeout=6,
                            allow_redirects=False)
            if r.status_code < 400:
                fallback_lengths.add(len(r.content))
        except Exception:
            dbg('common-paths sentinel request failed', cat='fingerprint')

    found = []
    lock = threading.Lock()

    def check(path):
        """Request one path and record it (with status and length) if it exists
        (2xx/3xx) or is access-controlled (401/403). Thread-safe."""
        # Hot path (runs for every probe path, concurrently) — deliberately not
        # logged per-request to avoid flooding; the caller logs count + found.
        try:
            r = session.get(urljoin(base_url, path), timeout=6,
                            allow_redirects=False)
        except Exception:
            return
        if r.status_code < 400 or r.status_code in (401, 403):
            with lock:
                found.append((path, r.status_code, len(r.content)))

    paths = _tech_probe_paths()
    dbg('common-paths probe', cat='fingerprint', count=len(paths),
        paced=_tech_delay() > 0)
    if _tech_delay() > 0:                  # paced: one request at a time
        for p in paths:
            check(p); time.sleep(_tech_delay())
    else:
        _fp_pool(check, paths)

    def _is_fallback_len(length):
        """True if `length` matches a calibrated catch-all fallback size, within
        tolerance — SPA shells vary by a few bytes per request (nonce/timestamp/
        per-route title), so an exact compare would miss them."""
        return any(abs(length - fl) <= max(64, int(fl * 0.02))
                   for fl in fallback_lengths)
    real = [(p, s, l) for (p, s, l) in found
            if not (s < 400 and _is_fallback_len(l))]
    dbg_ok('common-paths probe done', cat='fingerprint', found=len(found),
           real=len(real), fallback_sizes=len(fallback_lengths))

    out = ['── Common Paths ──']
    if fallback_lengths:
        out.append(f'  (catch-all fallback detected — {len(found) - len(real)}'
                   f' path(s) hidden, fallback size(s): '
                   f'{", ".join(str(x) + " B" for x in sorted(fallback_lengths))})')
    if not real and not fallback_lengths:
        return ''
    if not real:
        return '\n'.join(out)
    real.sort(key=lambda x: (x[1], x[0]))
    for path, status, length in real:
        out.append(f'  • {status}  {length:>7} B  {path}')
    return '\n'.join(out)


def _fp_probe_options(url):
    """OPTIONS / probe — surfaces Allow / CORS methods. Picks up WebDAV
    (PROPFIND/MKCOL/…) and the still-common-misconfig TRACE method."""
    if not REQUESTS_AVAILABLE:
        return ''
    try:
        r = requests.options(url, timeout=6, verify=False,
                             allow_redirects=False,
                             headers=_fp_headers())
    except Exception:
        dbg_warn('options probe failed', cat='fingerprint',
                 host=urlparse(url).netloc)
        return ''
    lines = []
    allow = r.headers.get('Allow') or r.headers.get('allow')
    if allow:
        lines.append(f'  Allow: {allow}')
    cors = (r.headers.get('Access-Control-Allow-Methods')
            or r.headers.get('access-control-allow-methods'))
    if cors:
        lines.append(f'  Access-Control-Allow-Methods: {cors}')
    dav = r.headers.get('DAV') or r.headers.get('dav')
    if dav:
        lines.append(f'  DAV: {dav}  (WebDAV enabled)')
    combined = (allow or '') + ' ' + (cors or '')
    if 'TRACE' in combined.upper():
        lines.append('  ⚠ TRACE method advertised')
    for verb in ('PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE',
                 'LOCK', 'UNLOCK', 'REPORT', 'CHECKOUT'):
        if verb in combined.upper():
            lines.append(f'  ⚠ WebDAV verb advertised: {verb}')
    if not lines:
        return ''
    return '── HTTP OPTIONS ──\n' + '\n'.join(lines)


def _fp_probe_robots(base_url):
    """If /robots.txt is real text, surface a snippet — it routinely leaks
    framework hints, admin paths and sitemap locations."""
    if not REQUESTS_AVAILABLE:
        return ''
    try:
        r = requests.get(urljoin(base_url, '/robots.txt'), timeout=5,
                         verify=False, allow_redirects=False,
                         headers=_fp_headers())
    except Exception:
        dbg('robots.txt probe failed', cat='fingerprint')
        return ''
    if r.status_code >= 400:
        return ''
    if 'text' not in r.headers.get('Content-Type', 'text/plain').lower():
        return ''
    body = r.text.strip()
    if not body or '<html' in body[:200].lower():
        return ''
    # Cap so we don't spam the report with a 50 KB robots.
    if len(body) > 3500:
        body = body[:3500] + '\n... [truncated]'
    return '── robots.txt ──\n' + '\n'.join('  ' + line for line in body.splitlines())


# Signatures for WAFs, bot-defenses and CDN security shields. Each tuple is
# (display_name, predicate(headers_lower, cookies_lower, body_lower, status)).
_FP_WAF_RULES = [
    ('Cloudflare',          lambda h, c, b, s: 'cf-ray' in h or 'cf-cache-status' in h
                                                or '__cf_bm' in c or 'cf_clearance' in c),
    ('Sucuri CloudProxy',   lambda h, c, b, s: 'x-sucuri-id' in h or 'x-sucuri-cache' in h),
    ('Akamai',              lambda h, c, b, s: any(k.startswith('x-akamai') for k in h)
                                                or 'akamaighost' in h.get('server', '')),
    ('Imperva / Incapsula', lambda h, c, b, s: 'x-iinfo' in h or 'incap_ses' in c
                                                or 'visid_incap' in c),
    ('AWS WAF',             lambda h, c, b, s: 'awswaf' in c
                                                or ('x-amzn-requestid' in h and s in (403, 405))),
    ('AWS CloudFront',      lambda h, c, b, s: 'x-amz-cf-id' in h or 'x-amz-cf-pop' in h),
    ('F5 BIG-IP / ASM',     lambda h, c, b, s: 'bigipserver' in c or 'tsessionid' in c
                                                or 'asmlastrules' in b),
    ('Barracuda',           lambda h, c, b, s: 'barra_counter_session' in c),
    ('Citrix NetScaler',    lambda h, c, b, s: 'ns_af' in c or 'pwcount' in c
                                                or 'citrix_ns_id' in c),
    ('FortiWeb',            lambda h, c, b, s: 'fortiwafsid' in c),
    ('ModSecurity / CRS',   lambda h, c, b, s: 'mod_security' in b or 'modsecurity' in b),
    ('NAXSI (nginx WAF)',   lambda h, c, b, s: 'naxsi' in b),
    ('Wallarm',             lambda h, c, b, s: 'wallarm' in h.get('server', '')),
    ('Wordfence',           lambda h, c, b, s: 'wordfence' in b or 'wordfence' in c),
    ('StackPath',           lambda h, c, b, s: 'stackpath' in h.get('server', '')),
    ('Reblaze',             lambda h, c, b, s: 'rbzid' in c),
    ('Distil / Imperva Bot',lambda h, c, b, s: 'x-distil-cs' in h),
    ('Aliyun (Yundun) WAF', lambda h, c, b, s: 'aliyungf_tc' in c),
    ('Tencent Cloud WAF',   lambda h, c, b, s: 'wzws-ray' in h or 't-sec-' in str(h)),
    ('NSFOCUS',             lambda h, c, b, s: 'nsfocus' in str(h.values())),
    ('PerimeterX',          lambda h, c, b, s: '_px' in c or 'perimeterx' in b),
    ('Datadome',            lambda h, c, b, s: 'datadome' in c or 'datadome' in b),
    ('Kona Site Defender',  lambda h, c, b, s: 'akamai-bot-manager' in str(h.values()).lower()),
    ('Yunaq',               lambda h, c, b, s: 'yunsuo_session' in c),
    ('360 Web App Firewall',lambda h, c, b, s: '360wzb' in str(h).lower()),
    ('Fastly',              lambda h, c, b, s: 'x-fastly-request-id' in h
                                                or ('x-served-by' in h and 'fastly' in b)),
    ('Azure Front Door',    lambda h, c, b, s: 'x-azure-ref' in h or 'x-azure-fdid' in h),
    ('Google Cloud Armor',  lambda h, c, b, s: h.get('via', '').endswith('google')
                                                or 'cloud armor' in b),
]


def _fp_probe_waf(url, landing_response):
    """Detect WAFs / bot-defenses / CDN shields. Passive scan of the landing
    response is augmented with one active probe carrying a benign payload
    that signature-based WAFs commonly block; we never go beyond a single
    triggering GET so this stays within the 'fingerprint, not exploit' bound."""

    detected: list[tuple[str, str]] = []
    seen: set[str] = set()

    def inspect(resp, source):
        """Run every WAF signature against a response's headers/cookies/body/
        status and record first-time matches, tagged with `source`."""
        if resp is None:
            return
        h = {k.lower(): v.lower() for k, v in resp.headers.items()}
        c = (resp.headers.get('Set-Cookie') or '').lower()
        b = (resp.text[:50_000] if hasattr(resp, 'text') else '').lower()
        s = getattr(resp, 'status_code', 0)
        for name, pred in _FP_WAF_RULES:
            try:
                if pred(h, c, b, s) and name not in seen:
                    seen.add(name)
                    detected.append((name, source))
            except Exception:
                pass

    inspect(landing_response, 'passive')

    if REQUESTS_AVAILABLE:
        try:
            r = requests.get(
                url, timeout=10, verify=False, allow_redirects=False,
                params={'mitmagick_probe': _tech_waf_probe()},
                headers=_fp_headers())
            inspect(r, f'triggered → HTTP {r.status_code}')
        except Exception:
            dbg_warn('waf active probe failed', cat='fingerprint',
                     host=urlparse(url).netloc)

    dbg_ok('waf probe done', cat='fingerprint', detected=len(detected))
    if not detected:
        return ''
    return '── WAF / CDN-shield ──\n' + '\n'.join(
        f'  • {name}  [{source}]' for name, source in detected)


def _fp_probe_ports(host):
    """Concurrent TCP-connect scan over a curated list of common service
    ports. Best-effort banner grab on whatever the service sends first."""
    open_ports: list[tuple[int, str]] = []
    lock = threading.Lock()

    def check(p):
        """TCP-connect to port `p`; if open, grab whatever banner the service
        sends first and record (port, banner). Thread-safe."""
        try:
            with socket.create_connection((host, p), timeout=1.5) as s:
                try:
                    s.settimeout(1.0)
                    banner = s.recv(120).decode('utf-8', 'ignore').strip()
                except Exception:
                    banner = ''
                with lock:
                    open_ports.append((p, banner))
        except Exception:
            pass

    ports = _tech_probe_ports()
    dbg('port scan', cat='fingerprint', host=host, count=len(ports),
        paced=_tech_delay() > 0)
    if _tech_delay() > 0:                 # paced: one connect at a time
        for p in ports:
            check(p); time.sleep(_tech_delay())
        dbg_ok('port scan done', cat='fingerprint', host=host,
               open=len(open_ports))
        return _fmt_ports(open_ports)
    _fp_pool(check, ports)
    dbg_ok('port scan done', cat='fingerprint', host=host,
           open=len(open_ports))
    return _fmt_ports(open_ports)


def _fp_pool(fn, items):
    """Run fn(item) for every item, _FP_WORKERS at a time (the default lists hold
    thousands of entries, too many for a thread each)."""
    with ThreadPoolExecutor(max_workers=_FP_WORKERS) as ex:
        list(ex.map(fn, items))


def _fmt_ports(open_ports):
    """Render the open-port findings as the report section (empty when none)."""
    if not open_ports:
        return ''
    open_ports = sorted(open_ports)
    out = ['── Open Ports (TCP connect) ──']
    for port, banner in open_ports:
        svc = _FP_PORT_SERVICE.get(port, '?')
        line = f'  • {port:>5}/tcp  {svc:<16}'
        if banner:
            line += f' [{banner[:60]}]'
        out.append(line)
    return '\n'.join(out)


def _fp_probe_whatweb(url):
    """Shell out to the `whatweb` CLI (aggression 3) and return its findings,
    or an error/empty note. Requires `whatweb` on PATH."""
    dbg_info('subprocess launch', cat='fingerprint', tool='whatweb',
             host=urlparse(url).netloc)
    try:
        argv = ['whatweb', '--no-errors', '-a', '3', '--colour=never']
        if anon_enabled():                  # present the anonymised UA
            argv.append('--user-agent=%s' % fp_ua())
        argv.append(url)
        out = subprocess.check_output(
            argv, stderr=subprocess.STDOUT, timeout=90).decode('utf-8', 'ignore')
        text = out.strip()
        if not text:
            dbg('whatweb: empty output', cat='fingerprint')
            return ''
        dbg_ok('whatweb done', cat='fingerprint', lines=len(text.splitlines()))
        return ('── Web Application Fingerprint ──\n'
                + '\n'.join('  ' + l for l in text.splitlines()))
    except subprocess.TimeoutExpired:
        dbg_warn('whatweb timed out', cat='fingerprint')
        return '── Web Application Fingerprint ──\n  (timeout)'
    except Exception as e:
        dbg_warn('whatweb failed/missing', cat='fingerprint', err=e)
        return f'── Web Application Fingerprint ──\n  (error: {e})'


def _fp_probe_nmap(host):
    """Run an `nmap` service/version scan of the top 50 ports and return the
    port/service table, stripping the scanner's own banner/footer lines.
    Requires `nmap` on PATH; returns an error/empty note otherwise."""
    dbg_info('subprocess launch', cat='fingerprint', tool='nmap', host=host)
    try:
        argv = ['nmap', '-sV', '-Pn', '-T4', '--top-ports', '50',
                '--version-light']
        if anon_enabled():                  # http scripts present the anon UA
            argv += ['--script-args', 'http.useragent=%s' % fp_ua()]
        argv.append(host)
        out = subprocess.check_output(
            argv, stderr=subprocess.STDOUT, timeout=240).decode('utf-8', 'ignore')
        kept, keep = [], False
        for line in out.splitlines():
            low = line.lower()
            if ('nmap' in low or 'service detection performed' in low
                    or 'report any incorrect' in low):
                keep = False
                continue
            if 'PORT' in line and 'STATE' in line:
                keep = True
            if keep or line.startswith('Service Info:'):
                kept.append('  ' + line)
        if not kept:
            dbg('nmap: no ports reported', cat='fingerprint')
            return ''
        dbg_ok('nmap done', cat='fingerprint', lines=len(kept))
        return '── Network Services ──\n' + '\n'.join(kept)
    except subprocess.TimeoutExpired:
        dbg_warn('nmap timed out', cat='fingerprint')
        return '── Network Services ──\n  (timeout)'
    except Exception as e:
        dbg_warn('nmap failed/missing', cat='fingerprint', err=e)
        return f'── Network Services ──\n  (error: {e})'


def _fp_probe_httpx(url):
    """Maintained, Wappalyzer-style tech detection via ProjectDiscovery httpx
    (`-td`). Returns a list of technology strings, or None if httpx isn't
    available / found nothing. The URL is passed as the value of the `-u` flag
    in an argv list (no shell), so a hostile target can't inject a command or a
    stray flag."""
    # Prefer 'httpx-toolkit' (ProjectDiscovery's binary name on Kali/Debian,
    # which renamed it to avoid clashing with the Python 'httpx' CLI). Falls
    # back to 'httpx' where PD's tool keeps that name. If we pick the wrong
    # 'httpx', its unknown flags just error → no JSON → None (no false data).
    exe = shutil.which('httpx-toolkit') or shutil.which('httpx')
    if not exe or not url or url.startswith('-'):
        dbg_warn('httpx not available', cat='fingerprint', tool='httpx',
                 found=bool(exe))
        return None
    dbg_info('subprocess launch', cat='fingerprint', tool='httpx',
             host=urlparse(url).netloc)
    try:
        argv = [exe, '-u', url, '-td', '-json', '-silent',
                '-disable-update-check', '-timeout', '15']
        if anon_enabled():                  # send the anonymised UA
            argv += ['-H', 'User-Agent: %s' % fp_ua()]
        out = subprocess.check_output(
            argv, stderr=subprocess.DEVNULL, timeout=60).decode('utf-8', 'ignore')
    except Exception as e:
        dbg_warn('httpx failed', cat='fingerprint', err=e)
        return None
    techs = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        for t in (obj.get('tech') or obj.get('technologies') or []):
            if t and t not in techs:
                techs.append(t)
    dbg_ok('httpx done', cat='fingerprint', techs=len(techs))
    return techs or None


def _fp_probe_webanalyze(url):
    """Fallback maintained Wappalyzer-style detection via webanalyze. Same safe
    argv-list invocation (URL as the value of `-host`)."""
    exe = shutil.which('webanalyze')
    if not exe or not url or url.startswith('-'):
        dbg_warn('webanalyze not available', cat='fingerprint',
                 tool='webanalyze', found=bool(exe))
        return None
    dbg_info('subprocess launch', cat='fingerprint', tool='webanalyze',
             host=urlparse(url).netloc)
    try:
        out = subprocess.check_output(
            [exe, '-host', url, '-output', 'json'],
            stderr=subprocess.DEVNULL, timeout=60).decode('utf-8', 'ignore')
    except Exception as e:
        dbg_warn('webanalyze failed', cat='fingerprint', err=e)
        return None
    techs = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        for m in (obj.get('matches') or []):
            name = m.get('app_name') or m.get('app') or ''
            ver = m.get('version') or ''
            label = (f'{name} {ver}').strip()
            if name and label not in techs:
                techs.append(label)
    dbg_ok('webanalyze done', cat='fingerprint', techs=len(techs))
    return techs or None


def _fp_probe_tech_cli(url):
    """Run a maintained tech-detection engine: httpx `-td` first, webanalyze as
    fallback. Folds the result into the Technologies report."""
    techs = _fp_probe_httpx(url)
    if not techs:
        techs = _fp_probe_webanalyze(url)
    if not techs:
        return ''
    return '── Technology Stack ──\n' + '\n'.join(f'  • {t}' for t in techs)


def _fp_probe_wafw00f(url):
    """WAF detection via wafw00f. Invoked as an argv list (no shell); the URL is
    passed as a single argument and a leading dash is refused, so a hostile
    target can't inject a command or a stray flag."""
    exe = shutil.which('wafw00f')
    if not exe or not url or url.startswith('-'):
        dbg_warn('wafw00f not available', cat='fingerprint', tool='wafw00f',
                 found=bool(exe))
        return ''
    dbg_info('subprocess launch', cat='fingerprint', tool='wafw00f',
             host=urlparse(url).netloc)
    try:
        out = subprocess.check_output(
            [exe, url], stderr=subprocess.DEVNULL,
            timeout=90).decode('utf-8', 'ignore')
    except Exception as e:
        dbg_warn('wafw00f failed', cat='fingerprint', err=e)
        return ''
    out = re.sub(r'\x1b\[[0-9;]*m', '', out)
    wafs = []
    for m in re.findall(r'is behind\s+(.+?)\s+WAF', out):
        w = ' '.join(m.split())
        if w and w not in wafs:
            wafs.append(w)
    if wafs:
        return '── WAF / Bot Defense ──\n' + '\n'.join(f'  • {w}' for w in wafs)
    if re.search(r'No WAF detected', out, re.I):
        return '── WAF / Bot Defense ──\n  • none detected'
    return ''


def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 (signed), matching mmh3.hash() — used for the Shodan
    favicon hash. Pure-Python so there's no dependency."""
    c1, c2 = 0xcc9e2d51, 0x1b873593
    length = len(data)
    h1 = seed & 0xffffffff
    rounded = length & ~3

    def rotl(x, r):
        """Rotate the 32-bit value `x` left by `r` bits."""
        return ((x << r) | (x >> (32 - r))) & 0xffffffff

    for i in range(0, rounded, 4):
        k1 = (data[i] | (data[i + 1] << 8)
              | (data[i + 2] << 16) | (data[i + 3] << 24)) & 0xffffffff
        k1 = (k1 * c1) & 0xffffffff
        k1 = rotl(k1, 15)
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
        h1 = rotl(h1, 13)
        h1 = (h1 * 5 + 0xe6546b64) & 0xffffffff
    k1 = 0
    tail = length & 3
    if tail >= 3:
        k1 ^= data[rounded + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded]
        k1 = (k1 * c1) & 0xffffffff
        k1 = rotl(k1, 15)
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def _fp_probe_favicon(base_url):
    """Favicon fingerprint: the Shodan-style mmh3 hash (and md5) of /favicon.ico.
    No product database — the hash itself lets you pivot to other hosts running
    the same app via `http.favicon.hash:<n>` on Shodan/Censys."""
    if not REQUESTS_AVAILABLE:
        return ''
    import base64
    try:
        r = requests.get(urljoin(base_url, '/favicon.ico'), timeout=6,
                         verify=False, headers=_fp_headers())
    except Exception:
        dbg('favicon probe failed', cat='fingerprint')
        return ''
    if r.status_code != 200 or not r.content:
        return ''
    ct = (r.headers.get('Content-Type') or '').lower()
    is_icon = ('image' in ct or 'icon' in ct
               or r.content[:4] == b'\x00\x00\x01\x00'
               or r.content[:8] == b'\x89PNG\r\n\x1a\n')
    if not is_icon:
        return ''
    mh = _murmur3_32(base64.encodebytes(r.content))
    md5 = hashlib.md5(r.content).hexdigest()
    return ('── Favicon ──\n'
            f'  • mmh3 hash: {mh}   (pivot: http.favicon.hash:{mh})\n'
            f'  • md5: {md5}   ({len(r.content)} bytes)')


def _fp_probe_http_versions(host, port, response):
    """Negotiated HTTP versions: HTTP/2 from the TLS ALPN result, and whether
    HTTP/3 is advertised via the Alt-Svc response header."""
    lines = []
    h2 = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        with socket.create_connection((host, port), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                h2 = ss.selected_alpn_protocol()
    except Exception:
        dbg('http-versions ALPN probe failed', cat='fingerprint', host=host)
        h2 = None
    if h2:
        lines.append(f'  • ALPN: {h2}'
                     + ('   (HTTP/2 supported)' if h2 == 'h2' else ''))
    alt = ''
    if response is not None:
        alt = (response.headers.get('Alt-Svc')
               or response.headers.get('alt-svc') or '')
    if alt:
        tag = '   (HTTP/3 advertised)' if 'h3' in alt.lower() else ''
        lines.append(f'  • Alt-Svc: {alt[:90]}{tag}')
    if not lines:
        return ''
    return '── HTTP Protocols ──\n' + '\n'.join(lines)


# CNAME / reverse-DNS substrings → hosting / CDN / SaaS platform (categorical).
_FP_CLOUD_SIGNS = [
    ('cloudfront.net', 'AWS CloudFront (CDN)'),
    ('s3.amazonaws.com', 'AWS S3'),
    ('elb.amazonaws.com', 'AWS Elastic Load Balancing'),
    ('compute.amazonaws.com', 'AWS EC2'),
    ('amazonaws.com', 'AWS'),
    ('azureedge.net', 'Azure CDN'),
    ('azurewebsites.net', 'Azure App Service'),
    ('trafficmanager.net', 'Azure Traffic Manager'),
    ('cloudapp.azure.com', 'Azure'),
    ('cloudflare.net', 'Cloudflare'),
    ('cloudflare.com', 'Cloudflare'),
    ('pages.dev', 'Cloudflare Pages'),
    ('workers.dev', 'Cloudflare Workers'),
    ('fastly.net', 'Fastly (CDN)'),
    ('fastlylb.net', 'Fastly (CDN)'),
    ('akamaiedge.net', 'Akamai (CDN)'),
    ('akamai.net', 'Akamai (CDN)'),
    ('edgekey.net', 'Akamai (CDN)'),
    ('edgesuite.net', 'Akamai (CDN)'),
    ('netlify.app', 'Netlify'),
    ('netlify.com', 'Netlify'),
    ('vercel.app', 'Vercel'),
    ('vercel-dns.com', 'Vercel'),
    ('herokudns.com', 'Heroku'),
    ('herokuapp.com', 'Heroku'),
    ('herokussl.com', 'Heroku'),
    ('github.io', 'GitHub Pages'),
    ('githubusercontent.com', 'GitHub'),
    ('appspot.com', 'Google App Engine'),
    ('googleusercontent.com', 'Google Cloud'),
    ('ghs.googlehosted.com', 'Google (custom domain hosting)'),
    ('wpengine.com', 'WP Engine'),
    ('wordpress.com', 'WordPress.com'),
    ('myshopify.com', 'Shopify'),
    ('squarespace.com', 'Squarespace'),
    ('wixdns.net', 'Wix'),
    ('digitaloceanspaces.com', 'DigitalOcean Spaces'),
    ('readthedocs.io', 'Read the Docs'),
    ('zendesk.com', 'Zendesk'),
    ('statuspage.io', 'Atlassian Statuspage'),
    ('ghost.io', 'Ghost (Pro)'),
]


def _fp_probe_cname(host):
    """Hosting / CDN / SaaS platform inferred from the CNAME chain and the
    reverse-DNS of the target's IP(s) — points at the platform behind the name."""
    names = []
    try:
        if DNS_AVAILABLE:
            res = dns.resolver.Resolver()
            res.lifetime = 5
            cur = host
            for _ in range(6):
                try:
                    ans = res.resolve(cur, 'CNAME')
                    tgt = str(ans[0].target).rstrip('.')
                    if not tgt or tgt in names:
                        break
                    names.append(tgt)
                    cur = tgt
                except Exception:
                    break
    except Exception:
        dbg_exc('cname resolver setup failed', cat='fingerprint', host=host)
    try:
        _, aliases, ips = socket.gethostbyname_ex(host)
        names.extend(aliases)
        for ip in ips:
            try:
                names.append(socket.gethostbyaddr(ip)[0])
            except Exception:
                pass
    except Exception:
        dbg('cname reverse lookup failed', cat='fingerprint', host=host)
    names = list(dict.fromkeys(n for n in names if n and n != host))
    hay = ' '.join(n.lower() for n in names)
    hits = []
    for sign, label in _FP_CLOUD_SIGNS:
        if sign in hay and label not in hits:
            hits.append(label)
    # Drop the bare 'AWS' when a specific AWS service already matched.
    if 'AWS' in hits and any(h.startswith('AWS ') for h in hits):
        hits.remove('AWS')
    dbg('cname probe done', cat='fingerprint', host=host, names=len(names),
        hits=len(hits))
    if not hits and not names:
        return ''
    out = ['── Hosting / CDN / SaaS ──']
    out += [f'  • {h}' for h in hits]
    if names:
        chain = ' → '.join(names)
        out.append('  Resolves via: ' + (chain[:200] + '…' if len(chain) > 200 else chain))
    return '\n'.join(out)


def _fp_probe_site_meta(base_url):
    """Discover well-known metadata files (sitemap, security.txt, humans/ads.txt).
    Each is validated by content so a soft-404 (200-for-everything SPA) doesn't
    register a false positive."""
    if not REQUESTS_AVAILABLE:
        return ''
    sess = requests.Session()
    sess.headers['User-Agent'] = _FP_UA
    anon_apply_session(sess)                # random/manual identity when anon ON
    sess.headers.update(custom_headers())
    checks = [
        ('/sitemap.xml', 'sitemap'),
        ('/sitemap_index.xml', 'sitemap index'),
        ('/.well-known/security.txt', 'security.txt'),
        ('/security.txt', 'security.txt'),
        ('/humans.txt', 'humans.txt'),
        ('/ads.txt', 'ads.txt'),
    ]
    found, seen = [], set()
    for path, label in checks:
        if label in seen:
            continue
        try:
            r = sess.get(urljoin(base_url, path), timeout=6, verify=False,
                         allow_redirects=True)
        except Exception:
            continue          # per-path miss; summarised after the loop
        if r.status_code != 200 or not r.content:
            continue
        body = r.text[:2000]
        low = body.lower()
        ok = False
        extra = ''
        if 'sitemap' in label:
            ok = ('<urlset' in low or '<sitemapindex' in low
                  or low.lstrip().startswith('<?xml'))
        elif 'security.txt' in label:
            ok = 'contact:' in low or 'policy:' in low or 'begin pgp' in low
            extra = '\n'.join('      ' + l.strip() for l in body.splitlines()
                              if l.lower().startswith(('contact:', 'policy:',
                                                       'expires:')))[:300]
        elif label == 'ads.txt':
            ok = ',' in body and 'html' not in low[:40]
        else:
            ok = '<html' not in low[:60]
        if not ok:
            continue
        seen.add(label)
        line = f'  • {label}: {path}  [{len(r.content)} bytes]'
        if extra.strip():
            line += '\n' + extra
        found.append(line)
    dbg('site-meta probe done', cat='fingerprint', found=len(found))
    if not found:
        return ''
    return '── Site Metadata ──\n' + '\n'.join(found)


# (path, label, version-regex or None) for exposed CMS/app version endpoints.
_FP_CMS_VERSION_PATHS = [
    ('/wp-json', 'WordPress REST API', None),
    ('/readme.html', 'WordPress', r'[Vv]ersion\s+([0-9][0-9.]+)'),
    ('/feed/', 'WordPress', r'generator="[^"]*?([0-9][0-9.]+)"'),
    ('/CHANGELOG.txt', 'Drupal', r'Drupal\s+([0-9][0-9.]+)'),
    ('/core/CHANGELOG.txt', 'Drupal', r'Drupal\s+([0-9][0-9.]+)'),
    ('/administrator/manifests/files/joomla.xml', 'Joomla',
     r'<version>\s*([0-9][0-9.]+)\s*</version>'),
    ('/package.json', 'Node package.json', r'"version"\s*:\s*"([^"]+)"'),
    ('/composer.json', 'PHP composer.json', r'"version"\s*:\s*"([^"]+)"'),
]


def _fp_probe_cms_version(base_url):
    """Probe endpoints that leak a CMS/app version (WordPress, Drupal, Joomla,
    Node, Composer). Only reports a hit when it extracts a version or sees an
    unmistakable signal — so SPA soft-404s don't create noise. Active (sends a
    handful of GETs), hence Aggressive-only."""
    if not REQUESTS_AVAILABLE:
        return ''
    sess = requests.Session()
    sess.headers['User-Agent'] = _FP_UA
    anon_apply_session(sess)                # random/manual identity when anon ON
    sess.headers.update(custom_headers())
    found, seen = [], set()
    for path, label, rx in _FP_CMS_VERSION_PATHS:
        try:
            r = sess.get(urljoin(base_url, path), timeout=6, verify=False,
                         allow_redirects=False)
        except Exception:
            continue          # per-path miss; summarised after the loop
        if r.status_code not in (200, 401, 403):
            continue
        body = r.text[:20000]
        ver = ''
        if rx:
            m = re.search(rx, body)
            if not m:
                continue
            ver = m.group(1)
        elif path.startswith('/wp-json'):
            low = body[:400].lower()
            if not (r.status_code == 200 and ('"namespaces"' in low
                    or '"routes"' in low or '"name"' in low)):
                continue
            label = 'WordPress (REST API exposed)'
        key = (label, ver)
        if key in seen:
            continue
        seen.add(key)
        msg = f'  • {label}: {path}  [{r.status_code}]'
        if ver:
            msg += f'  → version {ver}'
        found.append(msg)
    dbg('cms-version probe done', cat='fingerprint', found=len(found))
    if not found:
        return ''
    return '── CMS / App Versions ──\n' + '\n'.join(found)




