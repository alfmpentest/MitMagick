# ── mitmagick/anon.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (random, dbg, …) are already
# defined when this runs; this file is NOT meant to import standalone.
"""Request anonymisation — the Global ▸ *Anonymize requests* toggle.

Some tools stamp their own fingerprint into the ``User-Agent`` (sqlmap's default
UA literally says ``sqlmap``), which makes their probes trivial to spot and
block. When the toggle is ON, MitMagick rewrites the identifying part of EVERY
request it sends — the proxy relay, the crawl, the fingerprint/API probes, the
Repeater / Fuzzer / Race / WebSocket sends, the raw sends, and the external CLI
tools where they accept an override — to a **random, realistic browser
identity** chosen at runtime:

* ``User-Agent`` — a real current-browser string,
* ``Accept-Language``, and
* for Chromium identities, consistent **client-hint** headers
  (``Sec-CH-UA`` / ``Sec-CH-UA-Mobile`` / ``Sec-CH-UA-Platform``) that match the
  UA — and for non-Chromium identities (Firefox / Safari) those hints are
  *stripped*, since a real Firefox never sends them.

Rotation (set from Global):

* **per session** (default) — one identity is picked per run and reused for
  every request, like sqlmap's ``--random-agent``: the least suspicious choice,
  a single client that keeps one coherent identity. ``New identity`` re-rolls it.
* **per request** — a fresh identity for every request (``request_profile``);
  the crawl browser still keeps the one session identity, since a browser has a
  single UA for its lifetime.

State is held in module globals (set once, at startup and on Apply, by
``set_anon``) so the hot per-request path never touches the settings file. The
readable toggle lives in ``settings['anonymize_requests']`` /
``settings['anonymize_per_request']``.
"""

# ── The identity pool ────────────────────────────────────────────────
# Each profile is a realistic, current desktop/mobile browser. `chromium`
# profiles carry the data needed to emit matching client hints; `brand` is the
# vendor token used in Sec-CH-UA. Kept deliberately modern and plausible; add
# to it freely. `lang` is a believable Accept-Language for that identity.

def _chromium(ua, brand, version, platform, mobile=False, lang='en-US,en;q=0.9'):
    return {'ua': ua, 'chromium': True, 'brand': brand, 'version': version,
            'platform': platform, 'mobile': mobile, 'lang': lang}


def _other(ua, platform, mobile=False, lang='en-US,en;q=0.9'):
    return {'ua': ua, 'chromium': False, 'brand': None, 'version': None,
            'platform': platform, 'mobile': mobile, 'lang': lang}


ANON_PROFILES = [
    # ── Chrome (desktop) ──
    _chromium('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
              'Google Chrome', '131', 'Windows'),
    _chromium('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
              'Google Chrome', '130', 'Windows', lang='en-GB,en;q=0.9'),
    _chromium('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
              'Google Chrome', '131', 'macOS'),
    _chromium('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
              'Google Chrome', '130', 'Linux'),
    # ── Edge (desktop, Chromium) ──
    _chromium('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
              'Microsoft Edge', '131', 'Windows'),
    _chromium('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0',
              'Microsoft Edge', '130', 'macOS'),
    # ── Chrome (Android, mobile) ──
    _chromium('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
              'Google Chrome', '131', 'Android', mobile=True),
    _chromium('Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36',
              'Google Chrome', '130', 'Android', mobile=True),
    # ── Firefox (desktop; no client hints) ──
    _other('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) '
           'Gecko/20100101 Firefox/133.0', 'Windows'),
    _other('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) '
           'Gecko/20100101 Firefox/132.0', 'Windows', lang='en-GB,en;q=0.9'),
    _other('Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) '
           'Gecko/20100101 Firefox/133.0', 'macOS'),
    _other('Mozilla/5.0 (X11; Linux x86_64; rv:132.0) '
           'Gecko/20100101 Firefox/132.0', 'Linux'),
    # ── Safari (macOS / iOS; no client hints) ──
    _other('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 '
           '(KHTML, like Gecko) Version/18.1 Safari/605.1.15', 'macOS'),
    _other('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) '
           'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 '
           'Mobile/15E148 Safari/604.1', 'iOS', mobile=True),
    _other('Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 '
           '(KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1', 'iOS',
           mobile=True),
]

# The header names this module OWNS (always removed before a fresh identity is
# applied, case-insensitively), so no stale UA / mismatched client hint leaks.
ANON_MANAGED_HEADERS = ('user-agent', 'accept-language',
                        'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform')

# The identifying headers the MANUAL mode lets you pin by hand (in order, for the
# Global tab's textlines). An empty textline for any of these means "leave the
# request's default — do not touch this header".
ANON_MANUAL_FIELDS = ('User-Agent', 'Accept-Language', 'Sec-CH-UA',
                      'Sec-CH-UA-Mobile', 'Sec-CH-UA-Platform')

# ── Runtime state (set by set_anon; never read from the settings file here) ──
# Two ways to anonymise, chosen by `mode`:
#   'auto'   — a random realistic identity (UA + client hints), rotated per
#              session (default) or per request.
#   'manual' — the user's own values from ANON_MANUAL_FIELDS; only the non-empty
#              ones are applied, each leaving the request default when blank.
_ANON_ON = False
_ANON_MODE = 'auto'
_ANON_PER_REQUEST = False
_ANON_MANUAL = {}                       # {canonical header name: value}
_ANON_SESSION_PROFILE = None            # the per-session identity (lazy)


def _clean_manual(manual):
    """Normalise a manual-headers map to {canonical field: non-empty value}."""
    out = {}
    if not manual:
        return out
    lower = {f.lower(): f for f in ANON_MANUAL_FIELDS}
    for k, v in manual.items():
        field = lower.get(str(k).strip().lower())
        val = ('' if v is None else str(v)).strip()
        if field and val:
            out[field] = val
    return out


def set_anon(enabled, per_request=False, mode='auto', manual=None):
    """Install the anonymisation state (called at startup and on Apply).

    `mode` is 'auto' (random identity) or 'manual' (the user's `manual` header
    values — a {name: value} map; blank values are ignored). Rolls a session
    identity the first time auto mode is switched on."""
    global _ANON_ON, _ANON_MODE, _ANON_PER_REQUEST, _ANON_MANUAL
    _ANON_ON = bool(enabled)
    _ANON_MODE = 'manual' if str(mode).lower() == 'manual' else 'auto'
    _ANON_PER_REQUEST = bool(per_request)
    _ANON_MANUAL = _clean_manual(manual)
    if _ANON_ON and _ANON_MODE == 'auto' and _ANON_SESSION_PROFILE is None:
        reroll_identity()
    try:
        dbg_info('anonymisation state set', cat='anon', enabled=_ANON_ON,
                 mode=_ANON_MODE, per_request=_ANON_PER_REQUEST,
                 manual_set=len(_ANON_MANUAL))
    except Exception:
        pass


def anon_enabled():
    """True when request anonymisation is ON (either mode)."""
    return _ANON_ON


def anon_mode():
    """'auto' or 'manual' — which way anonymisation is set up."""
    return _ANON_MODE


def anon_manual_headers():
    """A copy of the active non-empty manual overrides ({name: value})."""
    return dict(_ANON_MANUAL)


def anon_per_request():
    """True when a fresh identity is used for every request (vs per session)."""
    return _ANON_PER_REQUEST


def reroll_identity():
    """Pick a new per-session identity ('New identity'). Returns its profile."""
    global _ANON_SESSION_PROFILE
    _ANON_SESSION_PROFILE = random.choice(ANON_PROFILES)
    try:
        dbg_info('new anonymised identity', cat='anon',
                 ua=_ANON_SESSION_PROFILE['ua'][:60])
    except Exception:
        pass
    return _ANON_SESSION_PROFILE


def session_profile():
    """The current per-session identity (rolling one if none yet)."""
    if _ANON_SESSION_PROFILE is None:
        reroll_identity()
    return _ANON_SESSION_PROFILE


def request_profile():
    """The identity for ONE request: a fresh random one in per-request mode, else
    the session identity."""
    if _ANON_PER_REQUEST:
        return random.choice(ANON_PROFILES)
    return session_profile()


def anon_headers_for(profile):
    """The header map (name -> value) that expresses `profile`: UA +
    Accept-Language, plus Chromium client hints for a Chromium identity."""
    h = {'User-Agent': profile['ua'], 'Accept-Language': profile['lang']}
    if profile.get('chromium'):
        ver, brand = profile['version'], profile['brand']
        # A plausible GREASE-style brand list, consistent with the UA version.
        if brand == 'Microsoft Edge':
            ch = ('"Chromium";v="%s", "Not=A?Brand";v="24", '
                  '"Microsoft Edge";v="%s"' % (ver, ver))
        else:
            ch = ('"Chromium";v="%s", "Not=A?Brand";v="24", '
                  '"Google Chrome";v="%s"' % (ver, ver))
        h['Sec-CH-UA'] = ch
        h['Sec-CH-UA-Mobile'] = '?1' if profile.get('mobile') else '?0'
        h['Sec-CH-UA-Platform'] = '"%s"' % profile['platform']
    return h


def apply_anon(headers):
    """In place, rewrite `headers` to the current anonymised identity and return
    it. No-op when anonymisation is OFF.

    * auto mode   — remove any existing UA / client-hint headers (case-insensitive)
      and apply a fresh random identity.
    * manual mode — for each non-empty manual field only: remove existing variants
      and set the user's value; a blank field leaves that header's default alone.

    Applied BEFORE the user's Add/Replace headers, so an explicit user override
    there still wins."""
    if not _ANON_ON:
        return headers
    if _ANON_MODE == 'manual':
        # Only the non-empty manual fields are applied; everything else is left
        # at its default, so we strip ONLY the headers we are about to set.
        new = dict(_ANON_MANUAL)
        strip = {k.lower() for k in new}
    else:
        # A whole fresh identity replaces every managed header — including ones
        # this identity does NOT set (a Firefox identity must clear any stale
        # Sec-CH-UA so the request stays internally consistent).
        new = anon_headers_for(request_profile())
        strip = set(ANON_MANAGED_HEADERS)
    if not new:
        return headers
    for k in [k for k in headers if k.lower() in strip]:
        del headers[k]
    headers.update(new)
    return headers


def anon_apply_session(session):
    """Apply the current identity to a live ``requests.Session`` (its persistent
    ``.headers``). No-op when OFF. For non-Chromium identities any lingering
    client-hint header is removed."""
    if not _ANON_ON:
        return session
    try:
        apply_anon(session.headers)
    except Exception:
        try:
            dbg_exc('applying anon identity to session', cat='anon')
        except Exception:
            pass
    return session


def anon_ua(default=None):
    """The User-Agent for a single-UA context (the crawl browser): the manual
    User-Agent in manual mode (or `default` if that field is blank), else the
    session identity's UA. `default` when anonymisation is OFF."""
    if not _ANON_ON:
        return default
    if _ANON_MODE == 'manual':
        return _ANON_MANUAL.get('User-Agent', default)
    return session_profile()['ua']


def anon_accept_language(default=None):
    """The Accept-Language for a single-UA context: the manual value in manual
    mode (or `default` if blank), else the session identity's. `default` OFF."""
    if not _ANON_ON:
        return default
    if _ANON_MODE == 'manual':
        return _ANON_MANUAL.get('Accept-Language', default)
    return session_profile()['lang']


def anon_client_hints(default=None):
    """The client-hint headers for a single-UA context (the crawl browser via
    CDP), as {name: value}: the manual Sec-CH-UA* fields in manual mode, else the
    session identity's (for Chromium). ``default`` (or {}) when OFF / none."""
    if not _ANON_ON:
        return default if default is not None else {}
    if _ANON_MODE == 'manual':
        return {k: v for k, v in _ANON_MANUAL.items() if k.lower().startswith('sec-ch-ua')}
    prof = session_profile()
    if not prof.get('chromium'):
        return {}
    return {k: v for k, v in anon_headers_for(prof).items()
            if k.lower().startswith('sec-ch-ua')}


def anon_cdp_override():
    """Parameters for Chrome DevTools ``Network.setUserAgentOverride`` so the
    crawl browser presents the anonymised identity (UA, Accept-Language, and —
    auto mode, Chromium — ``userAgentMetadata`` so the Sec-CH-UA* client hints
    Chrome emits match the spoofed UA). None when OFF, or manual mode with no
    manual User-Agent. Manual mode's own client-hint fields, if any, are applied
    on the proxy relay like every other request."""
    if not _ANON_ON:
        return None
    if _ANON_MODE == 'manual':
        ua = _ANON_MANUAL.get('User-Agent')
        if not ua:
            return None
        params = {'userAgent': ua}
        lang = _ANON_MANUAL.get('Accept-Language')
        if lang:
            params['acceptLanguage'] = lang
        return params
    prof = session_profile()
    params = {'userAgent': prof['ua'],
              'acceptLanguage': prof['lang'].split(',')[0]}
    if prof.get('chromium'):
        ver, brand = prof['version'], prof['brand']
        brands = [{'brand': 'Chromium', 'version': ver},
                  {'brand': 'Not=A?Brand', 'version': '24'},
                  {'brand': brand, 'version': ver}]
        params['userAgentMetadata'] = {
            'brands': brands, 'fullVersionList': brands,
            'platform': prof['platform'], 'mobile': bool(prof.get('mobile'))}
    return params


def current_identity_summary():
    """A short one-line description of the active identity, for the Global tab
    (empty when OFF). In manual mode, the pinned UA (or a note if none set)."""
    if not _ANON_ON:
        return ''
    if _ANON_MODE == 'manual':
        return _ANON_MANUAL.get('User-Agent', '(no manual User-Agent set — default)')
    return session_profile()['ua']
