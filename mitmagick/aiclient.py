# ── mitmagick/aiclient.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# AI client
# ─────────────────────────────────────────────
# First words of the reference block the Wizard puts ahead of a question; the
# Claude backend finds the block by it, to send it on resumed turns too.
KB_HEAD = '(YOUR KNOWLEDGE'


class KnowledgeBase:
    """What the Wizard knows about web security, as modules > sections of plain
    text: the concept definitions (concepts.py) plus, from the bundled Tips data,
    the theory of every topic, the cheat sheets and the worked techniques. The
    text is cleaned of course / lab / vendor narration on load, so the AI learns
    the subject itself instead of quoting where it was taught.

    relevant() picks the sections that best match a question; index_text() lists
    the topics. Parsed lazily on first use. A pinned `path` may also hold a ready
    modules > sections (or phases > modules > categories) JSON."""

    # Bundled with the app (repo / install dir), so every install carries it.
    BUNDLED = ('mitmagick_tips.json',)
    CONCEPTS = 'Core concepts'
    TECHNIQUES = 'Worked techniques'
    # How much a section counts in relevant(), by module (default 1).
    MODULE_WEIGHT = {CONCEPTS: 1.5, TECHNIQUES: 0.6}
    # Categories that are labs / practical exercises rather than theory — dropped
    # on load (only ready-made JSON bases have it).
    EXCLUDE_CATEGORIES = {'practice'}

    def __init__(self, path=None):
        """`path` pins the base (default: the bundled Tips data)."""
        self.path = path or self._resolve_path()
        self._pinned = bool(path)
        self._data = None
        self._loaded = False
        self.error = ''
        self._index_cache = None
        self._search_cache = None

    @classmethod
    def _resolve_path(cls):
        return resource_path(*cls.BUNDLED)

    def _load(self):
        if self._loaded:
            return
        self._loaded = True
        try:
            with open(self.path, encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict) and 'categories' in data:
                data = self._from_tips(data)
            self._data = self._prune(data)
            self.error = '' if self.available() else 'empty knowledge base'
            dbg_ok('knowledge base loaded', cat='ai',
                   modules=len(self._module_dicts()), ok=self.available())
        except Exception as e:
            dbg_exc('loading knowledge base', cat='ai', path=self.path)
            # the built-in definitions still work without the data file
            self._data = None if self._pinned else {
                'modules': [self._concepts_module()]}
            self.error = str(e)

    # ── building the base from the Tips data ────────────────────────────
    # Vendor hosts and names inside payloads → neutral ones.
    _HOSTS = ((re.compile(r'(?i)(?:[\w-]+\.)*web-security-academy\.net'),
               'target.example'),
              (re.compile(r'(?i)(?:[\w-]+\.)*portswigger(?:-labs)?\.net'),
               'attacker.example'),
              (re.compile(r'(?i)the web security academy'), 'Example site'),
              (re.compile(r'(?i)(?<="iss": ")portswigger'), 'example'))
    _LAB_TAG = re.compile(r'\s+LABS?\b')
    # A sentence that talks about the course instead of the subject.
    _NARRATION = re.compile(
        r'(?i)portswigger|\bacademy\b|\blabs?\b|learning path|\btwitter\b'
        r"|in this (?:section|topic|module),? (?:we|you)|^\W*solution\W*$")
    _SENTENCE = re.compile(r'(?<=[.!?:])\s+(?=[A-Z*`"\'(])')

    @classmethod
    def _clean(cls, text, code=False):
        """`text` without vendor hosts and (prose only) course narration."""
        for rx, host in cls._HOSTS:
            text = rx.sub(host, text)
        if code:
            return text
        text = cls._LAB_TAG.sub('', text)
        if not cls._NARRATION.search(text):
            return text
        return ' '.join(s for s in cls._SENTENCE.split(text)
                        if not cls._NARRATION.search(s)).strip()

    @classmethod
    def _page_text(cls, item):
        """One Tips page as plain text (see tips.py for the block format)."""
        out = []
        for b in item.get('blocks') or []:
            kind = b.get('k')
            if kind == 'code':
                out.append(cls._clean(''.join(
                    seg[0] for seg in b.get('seg') or [] if seg), code=True))
            elif kind == 'row':
                cells = [cls._clean(str(c)) for c in b.get('cells') or []]
                out.append(' | '.join(c for c in cells if c))
            else:
                line = cls._clean(b.get('s') or '')
                out.append('- ' + line if line and kind == 'li' else line)
        return '\n'.join(ln for ln in out if ln.strip())

    @classmethod
    def _concepts_module(cls):
        return {'module': cls.CONCEPTS, 'sections': [
            {'title': title, 'aliases': aliases, 'content': text}
            for title, aliases, text in WEB_CONCEPTS]}

    @classmethod
    def _from_tips(cls, data):
        """The Tips data as modules > sections, the concept definitions first.
        A page repeated under several topics is kept once."""
        mods, seen = [cls._concepts_module()], set()
        for cat in data.get('categories') or []:
            name = cat.get('title', '')
            secs = []
            for sub in cat.get('subcategories') or []:
                for item in sub.get('items') or []:
                    if cls._NARRATION.search(item.get('title') or ''):
                        continue                # a page about the course
                    text = cls._page_text(item)
                    if len(text) < 40 or text in seen:
                        continue
                    seen.add(text)
                    title = re.sub(r'\s+- Continued$', '',
                                   item.get('title') or sub.get('title', ''))
                    if name == 'Cheat sheets':      # its topic is the sub's
                        title = '%s: %s' % (sub.get('title', ''), title)
                    secs.append({'title': title, 'content': text})
            if secs:
                mods.append({'module': cls.TECHNIQUES if name == 'Examples'
                             else name, 'sections': secs})
        return {'modules': mods}

    def _prune(self, data):
        """Strip lab/practical-exercise sections (those in EXCLUDE_CATEGORIES),
        then drop any module/phase left empty. Handles both shapes: flat
        (modules > sections) and nested (phases > modules > categories)."""
        if not isinstance(data, dict):
            return data

        def keep(m):
            secs = [c for c in self._sections_of(m)
                    if self._sec_key(c) not in self.EXCLUDE_CATEGORIES]
            if not secs:
                return None
            key = 'sections' if 'sections' in m else 'categories'
            return dict(m, **{key: secs})

        if isinstance(data.get('modules'), list):          # flat (summary)
            mods = [k for m in data['modules'] if (k := keep(m))]
            return dict(data, modules=mods)
        if isinstance(data.get('phases'), list):           # nested (full)
            phases = []
            for p in data['phases']:
                mods = [k for m in p.get('modules', []) if (k := keep(m))]
                if mods:
                    phases.append(dict(p, modules=mods))
            return dict(data, phases=phases)
        return data

    @property
    def data(self):
        self._load()
        return self._data

    def available(self):
        d = self.data
        return bool(isinstance(d, dict) and (d.get('modules') or d.get('phases')))

    # ── navigation (module → section, phase-agnostic) ───────────────────
    @staticmethod
    def _sections_of(m):
        """A module's leaf entries, under either the flat 'sections' key
        (summary) or the nested 'categories' key (full)."""
        return m.get('sections') or m.get('categories') or []

    @staticmethod
    def _sec_title(c):
        return c.get('title') or c.get('section') or c.get('category', '')

    @staticmethod
    def _sec_key(c):
        """Stable identifier for a section, unaffected by title renames — used
        to match a summary section to its full-content counterpart."""
        return c.get('section') or c.get('category') or c.get('title', '')

    def _module_dicts(self):
        """All module dicts, flattening the FULL base's phases so callers never
        deal with the phase layer."""
        d = self.data
        if not isinstance(d, dict):
            return []
        if isinstance(d.get('modules'), list):
            return d['modules']
        out = []
        for p in d.get('phases', []):
            out.extend(p.get('modules', []))
        return out

    def module_names(self):
        return [m.get('module', '') for m in self._module_dicts()]

    def _module(self, name):
        for m in self._module_dicts():
            if m.get('module') == name:
                return m
        return None

    def sections(self, module):
        """The section dicts of a module (each has title + key + content)."""
        m = self._module(module)
        return list(self._sections_of(m)) if m else []

    def content_for(self, module, section):
        """Content of a section, matched by stable key OR display title."""
        m = self._module(module)
        if m:
            for c in self._sections_of(m):
                if section in (self._sec_key(c), self._sec_title(c)):
                    return c.get('content', '') or ''
        return ''

    # ── AI grounding ────────────────────────────────────────────────────
    def index_text(self, cap=1500):
        """The topics the knowledge base covers, in one line. The content itself
        reaches the model through relevant()."""
        if not self.available():
            return ''
        if self._index_cache is None:
            self._index_cache = 'Topics you know: ' + '; '.join(
                n for n in self.module_names()
                if n not in (self.CONCEPTS, self.TECHNIQUES, 'Cheat sheets'))
        return self._index_cache[:cap]

    _STOP = frozenset((
        'the and for with that this from what how can you are not but was has '
        'have does into about which when where why who use using used its it\'s '
        'any all get got give show tell me my our your there their then than '
        'them they would could should will just like some more most also only '
        'please test tests testing node nodes hello hey thanks thank').split())

    @classmethod
    def _terms(cls, text):
        """Search terms of `text`: words of 3+ characters, plurals folded."""
        return [w[:-1] if len(w) > 4 and w.endswith('s')
                and not w.endswith(('ss', 'us', 'is')) else w
                for w in re.findall(r'[a-z0-9][a-z0-9_+-]{2,}',
                                    (text or '').lower())
                if w not in cls._STOP]

    # A question about what something IS, rather than how to do it.
    _DEFINITION = re.compile(
        r"(?i)^\W*(?:(?:hi|hello|hey|ok|so|and|please)\W+)*(?:(?:can|could) you )?"
        r"(?:what(?:'s| is| are| does)\b|whats\b|define\b|explain\b|describe\b"
        r"|meaning of\b|tell me (?:about|what)\b|difference between\b"
        r"|why (?:is|are|does|do)\b|how (?:does|do) (?!i\b|we\b|you\b))")

    def _search_index(self):
        """Per section: (module, title, content, title terms, content terms,
        phrase pattern of the names it goes by — concepts only, else None)."""
        if self._search_cache is None:
            idx = []
            for m in self._module_dicts():
                mod = m.get('module', '')
                for c in self._sections_of(m):
                    title = self._sec_title(c)
                    content = c.get('content', '') or ''
                    aliases = c.get('aliases') or ''
                    names = [title] + [a.strip() for a in aliases.split(',')
                                       if a.strip()]
                    rx = re.compile(r'(?i)(?<![\w-])(?:%s)(?:e?s)?(?![\w-])'
                                    % '|'.join(map(re.escape, names))) \
                        if aliases else None
                    head = title + ' ' + aliases if aliases \
                        else mod + ' ' + title
                    idx.append((mod, title, content, set(self._terms(head)),
                                set(self._terms(content)), rx))
            self._search_cache = idx
        return self._search_cache

    def relevant(self, query, k=4, budget=3200):
        """The sections that best match `query`, as one text block of about
        `budget` characters, each headed by its title. Keyword overlap: a title
        hit outweighs a content hit, rarer terms weigh more, and a concept the
        query names outright is boosted. A definition question never gets a
        worked technique. '' when nothing matches."""
        if not self.available():
            return ''
        query = (query or '')[:4000]
        terms = set(self._terms(query))
        idx = self._search_index()
        n = len(idx) or 1
        df = {t: sum(1 for e in idx if t in e[3] or t in e[4]) for t in terms}
        weight = {t: math.log(1 + n / (1 + df[t])) for t in terms if df[t]}
        define = bool(self._DEFINITION.search(query))
        scored = []
        for mod, title, content, tt, ct, rx in idx:
            if define and mod == self.TECHNIQUES:
                continue
            sc = sum(w * (3 if t in tt else 1) for t, w in weight.items()
                     if t in tt or t in ct)
            if rx is not None and rx.search(query):
                sc = 2 * sc + 5
            if sc > 0:
                scored.append((sc * self.MODULE_WEIGHT.get(mod, 1),
                               title, content))
        scored.sort(key=lambda r: -r[0])
        top = scored[:k]
        parts, left = [], budget
        for i, (_sc, title, content) in enumerate(top):
            share = max(300, left // (len(top) - i))    # unused room moves on
            body = content.strip()
            if len(body) > share:
                body = body[:share].rsplit(' ', 1)[0] + ' …'
            left -= len(body)
            parts.append('### %s\n%s' % (title, body))
        return '\n\n'.join(parts)[:budget + 200]


# ── the Wizard "model file": persona + MitMagick operating manual ──
# A plain-text file bundled with the app, applied as the leading `system`
# message to EVERY backend, so any model — a raw local GGUF or the Claude CLI —
# guides the operator through MitMagick's real UI. Retune it by editing the
# file; no rebuild needed.
WIZARD_MODEL_FILE = 'mitmagick_wizard.md'
_WIZARD_SYSTEM_CACHE = [None]


def wizard_system_prompt():
    """The Wizard model file (WIZARD_MODEL_FILE) as the system prompt: its
    leading maintainer note — everything up to and including the first '---'
    rule — is stripped, so only the persona reaches the model. '' when the file
    is missing. Read once and cached (reset _WIZARD_SYSTEM_CACHE[0] to reload)."""
    if _WIZARD_SYSTEM_CACHE[0] is not None:
        return _WIZARD_SYSTEM_CACHE[0]
    try:
        with open(resource_path(WIZARD_MODEL_FILE), encoding='utf-8') as f:
            text = f.read()
    except Exception:
        dbg_exc('loading wizard model file', cat='ai')
        _WIZARD_SYSTEM_CACHE[0] = ''
        return ''
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == '---':                 # drop the note before it
            text = '\n'.join(lines[i + 1:])
            break
    _WIZARD_SYSTEM_CACHE[0] = text.strip()
    return _WIZARD_SYSTEM_CACHE[0]


class TipsKnowledge:
    """MitMagick's own worked **Examples** (step-by-step attack walkthroughs in
    MitMagick's UI) and **Cheat sheets** (quick payload references), as flat
    pages, used to ground the Wizard in how each technique is actually carried
    out inside MitMagick. Loaded lazily from the bundled Tips data; relevant()
    returns the pages that best match a question, each headed by its category
    and title. The text is de-branded on load (KnowledgeBase._clean), so no
    third-party course/tool name reaches the model."""

    CATEGORIES = ('Examples', 'Cheat sheets')
    _BUNDLED = 'mitmagick_tips.json'
    _CONTINUED = re.compile(r'\s+- Continued$')

    def __init__(self, path=None):
        """`path` pins the Tips data file (default: the bundled one)."""
        self.path = path or resource_path(self._BUNDLED)
        self._pages = []            # (category, title, text)
        self._loaded = False
        self._index = None

    @classmethod
    def _page_text(cls, item):
        """One Tips page flattened to plain text (see KnowledgeBase for the
        block format: 'p'/'li' prose, 'code' segments, 'row' cells)."""
        return KnowledgeBase._page_text(item)

    def _load(self):
        if self._loaded:
            return
        self._loaded = True
        try:
            with open(self.path, encoding='utf-8') as f:
                data = json.load(f)
        except Exception:
            dbg_exc('loading tips knowledge', cat='ai', path=self.path)
            return
        cats = {c.get('title'): c for c in data.get('categories') or []}
        seen = set()
        for name in self.CATEGORIES:
            cat = cats.get(name)
            if not cat:
                continue
            for sub in cat.get('subcategories') or []:
                for item in sub.get('items') or []:
                    text = self._page_text(item)
                    if len(text) < 40 or text in seen:
                        continue
                    seen.add(text)
                    title = self._CONTINUED.sub(
                        '', item.get('title') or sub.get('title', ''))
                    if name == 'Cheat sheets':      # its topic is the sub's
                        title = '%s: %s' % (sub.get('title', ''), title)
                    self._pages.append((name, title, text))
        dbg_ok('tips knowledge loaded', cat='ai', pages=len(self._pages))

    def available(self):
        self._load()
        return bool(self._pages)

    def index_text(self, cap=600):
        """One short line naming what the Tips knowledge covers; '' when
        unavailable. The content itself reaches the model through relevant()."""
        if not self.available():
            return ''
        return ("MitMagick Examples (worked, step-by-step attack walkthroughs in "
                "MitMagick's own UI) and Cheat sheets (quick payload references) "
                "you can draw on, covering the OWASP web-security topics.")[:cap]

    def _search_index(self):
        if self._index is None:
            self._index = [
                (cat, title, text, set(KnowledgeBase._terms(title)),
                 set(KnowledgeBase._terms(text)))
                for cat, title, text in self._pages]
        return self._index

    def relevant(self, query, k=4, budget=3000):
        """The pages that best match `query`, as one text block of about
        `budget` characters, each headed by '### <category> — <title>'. Keyword
        overlap, a title hit outweighing a content hit, rarer terms weighing
        more. '' when the query is empty or nothing matches."""
        if not self.available():
            return ''
        terms = set(KnowledgeBase._terms((query or '')[:4000]))
        if not terms:
            return ''
        idx = self._search_index()
        n = len(idx) or 1
        df = {t: sum(1 for e in idx if t in e[3] or t in e[4]) for t in terms}
        weight = {t: math.log(1 + n / (1 + df[t])) for t in terms if df.get(t)}
        scored = []
        for cat, title, text, tt, ct in idx:
            sc = sum(w * (3 if t in tt else 1) for t, w in weight.items()
                     if t in tt or t in ct)
            if sc > 0:
                scored.append((sc, cat, title, text))
        if not scored:
            return ''
        scored.sort(key=lambda r: -r[0])
        top = scored[:k]
        parts, left = [], budget
        for i, (_sc, cat, title, text) in enumerate(top):
            share = max(300, left // (len(top) - i))
            body = text.strip()
            if len(body) > share:
                body = body[:share].rsplit(' ', 1)[0] + ' …'
            left -= len(body)
            parts.append('### %s — %s\n%s' % (cat, title, body))
        return '\n\n'.join(parts)[:budget + 200]


class ollama:
    """Ollama client: holds the model/host/temperature config and makes the
    chat requests, returning the model's text output. (Named per the project's
    class scheme; the underlying ollama library is imported as `ollama_lib`.)"""
    def __init__(self, model='', host='', temperature=0.7,
                 top_p=None, num_ctx=None):
        """Store the model name, Ollama host (empty = library default), and the
        Manage AI sampling settings (temperature, top_p, num_ctx — None = the
        model's own default). The model runs raw: no persona or instruction
        file, only those settings."""
        self.model = model
        self.host = host
        self.temperature = temperature
        self.top_p = top_p
        self.num_ctx = num_ctx
        # The web-security knowledge base behind the Wizard (chat + the Analyze
        # actions). Parsed lazily on first use (large file).
        self.kb = KnowledgeBase()
        # MitMagick's own Examples + Cheat sheets, to ground answers in the app's
        # real UI alongside the concept knowledge base.
        self.tips_kb = TipsKnowledge()

    def _client(self):
        """The Ollama client to use: a host-bound Client when a host is
        configured, otherwise the module-level default."""
        if self.host:
            return ollama_lib.Client(host=self.host)
        return ollama_lib

    def request(self, messages, model=None):
        """(model, messages, options) for one chat: the messages as given (the
        raw model, no added persona) and the Manage AI sampling settings."""
        options = {'temperature': self.temperature}
        if self.top_p is not None:
            options['top_p'] = self.top_p
        if self.num_ctx:
            options['num_ctx'] = int(self.num_ctx)
        return model or self.model, list(messages), options

    def chat_stream(self, messages, model=None, on_token=None,
                    is_cancelled=None):
        """Stream a multi-turn chat completion (used by the Wizard assistant).
        `messages` is the conversation so far. `on_token(chunk)` is called per streamed chunk on
        the CALLING thread; `is_cancelled()` (optional) lets the caller stop the
        stream early. Returns the full text, or a bracketed error string (also
        delivered through on_token) on failure / unavailability."""
        if not OLLAMA_AVAILABLE:
            dbg_warn('ollama chat skipped: library not installed', cat='ai')
            msg = '[Ollama not installed: pip install ollama]'
            if on_token:
                on_token(msg)
            return msg
        mdl, messages, options = self.request(messages, model)
        parts = []
        dbg_info('ollama chat', cat='ai', model=mdl,
                 host=self.host or 'default', msgs=len(messages))
        _t0 = time.monotonic()
        try:
            for ev in self._client().chat(
                    model=mdl, messages=messages, stream=True,
                    options=options):
                if is_cancelled and is_cancelled():
                    break
                chunk = (ev.get('message') or {}).get('content', '') \
                    if isinstance(ev, dict) else getattr(
                        getattr(ev, 'message', None), 'content', '')
                if chunk:
                    parts.append(chunk)
                    if on_token:
                        on_token(chunk)
            dbg_ok('ollama chat done', cat='ai', model=mdl,
                   resp_len=len(''.join(parts)),
                   ms=int((time.monotonic() - _t0) * 1000))
            return ''.join(parts)
        except Exception as e:
            dbg_exc('ollama chat failed', cat='ai', model=mdl,
                    ms=int((time.monotonic() - _t0) * 1000))
            # a load failure leads with what to do about it
            hint = ollama_load_hint(e, self.host)
            msg = '%s (%s)' % (hint, e) if hint else str(e)
            err = f'[AI error: {msg}]'
            log_event('✖ AI: %s' % msg)
            if on_token:
                on_token(err)
            return ''.join(parts) + err


class openai_local(ollama):
    """llama.cpp (llama-server) or Strata: a local engine speaking the
    OpenAI-style /v1/chat/completions API. Same config and chat_stream contract
    as `ollama`; only the wire format differs."""
    def __init__(self, model='', host='', temperature=0.7,
                 engine='llamacpp', top_p=None, num_ctx=None):
        super().__init__(model=model, host=host, temperature=temperature,
                         top_p=top_p, num_ctx=num_ctx)
        self.engine = engine

    def payload(self, messages, model=None):
        """The JSON body of one streamed chat request."""
        mdl, msgs, options = self.request(messages, model)
        body = {'messages': msgs, 'stream': True}
        body.update(openai_options(options))
        if mdl:                 # llama-server serves one model; the name is optional
            body['model'] = mdl
        return body

    @staticmethod
    def delta(line):
        """The text of one server-sent-events line ('' for none), or None at
        the end of the stream ('data: [DONE]')."""
        if isinstance(line, bytes):
            line = line.decode('utf-8', 'replace')
        line = (line or '').strip()
        if not line.startswith('data:'):
            return ''
        data = line[5:].strip()
        if data == '[DONE]':
            return None
        try:
            ev = json.loads(data)
        except ValueError:
            return ''
        choice = (ev.get('choices') or [{}])[0] or {}
        return (choice.get('delta') or {}).get('content') or ''

    def chat_stream(self, messages, model=None, on_token=None,
                    is_cancelled=None):
        """Same contract as ollama.chat_stream, over /v1/chat/completions."""
        name = engine_label(self.engine)
        if not REQUESTS_AVAILABLE:
            msg = '[%s needs the requests library: pip install requests]' % name
            if on_token:
                on_token(msg)
            return msg
        body = self.payload(messages, model)
        url = openai_base(self.host) + '/v1/chat/completions'
        parts = []
        dbg_info('%s chat' % self.engine, cat='ai', model=body.get('model', ''),
                 host=url, msgs=len(body['messages']))
        _t0 = time.monotonic()
        try:
            with requests.post(url, json=body, stream=True,
                               timeout=(6, 600)) as r:
                r.raise_for_status()
                for line in r.iter_lines():
                    if is_cancelled and is_cancelled():
                        break
                    chunk = self.delta(line)
                    if chunk is None:
                        break
                    if chunk:
                        parts.append(chunk)
                        if on_token:
                            on_token(chunk)
            dbg_ok('%s chat done' % self.engine, cat='ai',
                   resp_len=len(''.join(parts)),
                   ms=int((time.monotonic() - _t0) * 1000))
            return ''.join(parts)
        except Exception as e:
            dbg_exc('%s chat failed' % self.engine, cat='ai',
                    ms=int((time.monotonic() - _t0) * 1000))
            err = f'[AI error ({name}): {e}]'
            log_event('✖ AI (%s): %s' % (name, e))
            if on_token:
                on_token(err)
            return ''.join(parts) + err


# ─────────────────────────────────────────────
# Claude (CLI) backend — no API key
# ─────────────────────────────────────────────
# The Claude model choices offered in Manage AI, as (display label, family, CLI
# --model argument). 'Default' leaves --model off (whatever the installed Claude
# Code picks); the rest pin a model id the `claude` CLI accepts as a full name.
# EVERY released version of each family is listed (newest first), so the Manage AI
# dropdown groups them all under their family headers (Opus ▸ Opus 5.5 ▸ Opus 5 ▸
# Opus 4.8 …). The stored setting is the CLI argument. Model list current as of the
# Claude platform docs on 2026-11-03; add new releases to the right family here.
CLAUDE_MODEL_TABLE = (
    ('Default', None, 'default'),
    ('Opus 5.5', 'Opus', 'claude-opus-5-5'),
    ('Opus 5', 'Opus', 'claude-opus-5'),
    ('Opus 4.8', 'Opus', 'claude-opus-4-8'),
    ('Opus 4.7', 'Opus', 'claude-opus-4-7'),
    ('Opus 4.6', 'Opus', 'claude-opus-4-6'),
    ('Sonnet 5.5', 'Sonnet', 'claude-sonnet-5-5'),
    ('Sonnet 5', 'Sonnet', 'claude-sonnet-5'),
    ('Sonnet 4.6', 'Sonnet', 'claude-sonnet-4-6'),
    ('Haiku 5.5', 'Haiku', 'claude-haiku-5-5'),
    ('Haiku 4.5', 'Haiku', 'claude-haiku-4-5'),
    ('Fable 5.2', 'Fable', 'claude-fable-5-2'),
    ('Fable 5.1', 'Fable', 'claude-fable-5-1'),
    ('Fable 5', 'Fable', 'claude-fable-5'),
    ('Mythos 5.2', 'Mythos', 'claude-mythos-5-2'),
    ('Mythos 5.1', 'Mythos', 'claude-mythos-5-1'),
)
# The CLI arguments, 'default' first — the value stored in settings.claude_model.
CLAUDE_MODELS = tuple(arg for _lbl, _fam, arg in CLAUDE_MODEL_TABLE)


def claude_model_label(arg):
    """The display label for a stored Claude CLI model argument (→ 'Default')."""
    for label, _fam, a in CLAUDE_MODEL_TABLE:
        if a == arg:
            return label
    return 'Default'


def claude_model_arg(label):
    """The CLI --model argument for a Claude display label (→ 'default')."""
    for lbl, _fam, a in CLAUDE_MODEL_TABLE:
        if lbl == label:
            return a
    return 'default'


def claude_model_sections():
    """(options, dividers) for the sectioned Claude model dropdown: a 'Default'
    entry, then each model under its family header."""
    opts, divs = [], set()
    for label, fam, _arg in CLAUDE_MODEL_TABLE:
        if fam:
            d = divider(fam)
            if d not in divs:
                opts.append(d)
                divs.add(d)
        opts.append(label)
    return opts, divs


_QUANT_SUFFIX = re.compile(
    r'(?i)[-._](UD-)?(I?Q\d[\w]*|F16|BF16|F32|MXFP4\w*)$')
_SPLIT_SUFFIX = re.compile(r'(?i)-\d{5}-of-\d{5}$')
_NAME_INDEX = [None, None]       # (catalog file mtime, {key: install name})


def _install_name_index():
    """{lower-case model key: name as the Install list shows it} for every
    catalog model and its (O) variant — keyed by the repo name without -GGUF
    (so 'hf.co/<org>/<Repo>-GGUF', a GGUF file stem and the tag an Ollama split
    import creates all find it). Cached until the catalog file changes."""
    try:
        mtime = GGUF_CATALOG_FILE.stat().st_mtime
    except OSError:
        mtime = None
    if _NAME_INDEX[1] is not None and _NAME_INDEX[0] == mtime:
        return _NAME_INDEX[1]
    idx = {}
    for repo, _p in load_gguf_catalog():
        name = gguf_display(repo)
        idx.setdefault(name.lower(), name)
        idx.setdefault((name + '-abliterated').lower(), name + ABLITERATED_TAG)
    for name, repos in load_gguf_abliterated().items():
        for r in repos:
            idx.setdefault(gguf_display(r).lower(), name + ABLITERATED_TAG)
    _NAME_INDEX[:] = [mtime, idx]
    return idx


def model_display_name(name):
    """A served model's name as the Install list shows it:
    'hf.co/unsloth/Qwen3.5-9B-GGUF:UD-Q4_K_M' → 'Qwen3.5-9B',
    'hf.co/mradermacher/Huihui-Qwen3.5-9B-abliterated-GGUF:Q4_K_M' and
    'qwen3.5-9b-abliterated:q4_k_m' → 'Qwen3.5-9B (O)', a llama.cpp
    'Qwen3.5-9B-UD-Q4_K_M.gguf' → 'Qwen3.5-9B'. A model not in the catalog keeps
    its own name (Hugging Face prefix and -GGUF dropped; ':latest' dropped)."""
    name = (name or '').strip()
    if name.endswith(':latest'):
        name = name[:-len(':latest')]
    base, _sep, _tag = name.partition(':')
    if name.startswith('hf.co/') or '/' not in base:
        stem = base.rsplit('/', 1)[-1]
    else:                                # a file path served by llama.cpp
        stem = name.rsplit('/', 1)[-1]
    file_like = stem.lower().endswith('.gguf')
    if file_like:
        stem = _SPLIT_SUFFIX.sub('', stem[:-5])
        stem = _QUANT_SUFFIX.sub('', stem)
    key = gguf_display(stem).lower()
    idx = _install_name_index()
    if key in idx:
        return idx[key]
    if name.startswith('hf.co/') or file_like:
        return gguf_display(stem)
    return name


def model_quant(name):
    """The quant a served model name carries ('UD-Q4_K_M'), '' if none."""
    name = (name or '').strip()
    _b, sep, tag = name.partition(':')
    if sep and tag != 'latest':
        return tag
    stem = name.rsplit('/', 1)[-1]
    if stem.lower().endswith('.gguf'):
        m = _QUANT_SUFFIX.search(_SPLIT_SUFFIX.sub('', stem[:-5]))
        if m:
            return m.group(0)[1:]
    return ''


def model_display_names(models):
    """{served name: its display name} for a server's model list, unique: when
    two map to the same name (two quants of one model) each gets its quant
    added ('Qwen3.5-9B UD-Q4_K_M')."""
    shown = {m: model_display_name(m) for m in models}
    count = {}
    for v in shown.values():
        count[v] = count.get(v, 0) + 1
    for m, v in list(shown.items()):
        if count[v] > 1:
            q = model_quant(m)
            shown[m] = ('%s %s' % (v, q)) if q else m
    return shown


def ollama_model_sections(models):
    """(options, dividers) grouping Ollama model names one section per MODEL —
    the same sections as the GGUF install catalog (gguf_section of the name
    before its ':tag'): 'qwen3' ▸ 'qwen3:4b', 'Qwen4' ▸
    'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M', 'qwen4' ▸
    'qwen4-35b-a3b:ud-q4_k_m'. The entries keep the exact model name the server
    uses. `models` is the server's list."""
    groups, labels = {}, {}
    for m in models:
        # grouped by the name the Install list uses ((O) next to its model)
        base = model_display_name(m).split(':', 1)[0]
        if base.endswith(ABLITERATED_TAG):
            base = base[:-len(ABLITERATED_TAG)]
        # An Ollama name without a size ('qwen2.5-coder:7b') IS the model; one
        # with a size ('qwen4-35b-a3b:…', a Hugging Face repo) groups like the
        # catalog. Sections match case-insensitively (Qwen4 / qwen4).
        sized = any(_GGUF_SIZE_TOK.match(t) for t in base.split('-')[1:])
        sec = (gguf_section(base) if sized else base) or 'Models'
        labels.setdefault(sec.lower(), sec)
        groups.setdefault(sec.lower(), []).append(m)
    opts, divs = [], set()
    for key in sorted(groups, key=_natural_key):
        d = divider(labels[key])
        opts.append(d)
        divs.add(d)
        opts.extend(sorted(groups[key], key=_natural_key))
    return opts, divs


def short_model_name(name):
    """A server model name without its Hugging Face prefix/suffix, for a narrow
    button: 'hf.co/unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M' → 'Qwen4-35B-A3B:UD-Q4_K_M'."""
    base, sep, tag = (name or '').partition(':')
    return gguf_display(base) + sep + tag


def cut_text(text, n):
    """`text` cut to `n` characters with a trailing '…' (unchanged if it fits)."""
    return text if len(text) <= n else text[:max(1, n - 1)] + '…'

# The Wizard is a PURE-CHAT assistant: it reasons and advises, it never acts. So
# the headless session is denied every tool that could read, run or change
# anything — it can only talk back.
CLAUDE_DISALLOWED_TOOLS = ('Bash', 'Edit', 'Write', 'Read', 'Glob', 'Grep',
                           'MultiEdit', 'NotebookEdit', 'WebFetch', 'WebSearch',
                           'Task')


def claude_cli_available():
    """True when the Claude Code CLI (`claude`) is on PATH."""
    return bool(shutil.which('claude'))


def claude_logged_in():
    """True when `claude auth status` reports a signed-in session (its JSON has
    loggedIn=true), False if signed out or the check can't run."""
    if not claude_cli_available():
        return False
    try:
        r = subprocess.run(['claude', 'auth', 'status'],
                           capture_output=True, text=True, timeout=15)
        return bool(json.loads(r.stdout or '{}').get('loggedIn'))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        dbg_warn('claude auth status check failed', cat='ai', err=e)
        return False


def launch_claude_login():
    """Start `claude auth login` SILENTLY — no terminal window. The CLI opens the
    browser itself and completes the sign-in through its local callback, so the
    user just navigates the browser; stdio is detached and the process runs on in
    the background. Returns (ok, message)."""
    if not claude_cli_available():
        return False, 'Claude CLI not found — install it (see install.sh).'
    try:
        subprocess.Popen(
            ['claude', 'auth', 'login'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
        dbg_info('claude login launched', cat='ai')
        return True, 'Signing in — complete it in the browser, then Test Connection.'
    except OSError as e:
        dbg_exc('claude login launch failed', cat='ai')
        return False, str(e)


# The install list of Manage AI is the Hugging Face GGUF catalog (see
# fetch_gguf_catalog) for ALL three engines; these repos stand in until it has
# been fetched once. Unsloth's Qwen4-35B-A3B is a 35B Mixture-of-Experts with ~3B
# active parameters per token. Any other model can still be pulled from a
# terminal with `ollama pull <name>`.
GGUF_BUILTIN = ('unsloth/Qwen4-35B-A3B-GGUF',)
DEFAULT_INSTALL = 'Qwen4-35B-A3B'
# GGUF quantizations offered for those models: 4-bit or higher only, since 3-bit
# and lower lose too much quality. UD-IQ4_XS is the smallest (it fits a 24 GB
# GPU), UD-Q4_K_M is the standard 4-bit, and UD-Q4_K_XL needs about 32 GB.
GGUF_QUANTS = ('UD-IQ4_XS', 'UD-Q4_K_M', 'UD-Q4_K_XL')
DEFAULT_GGUF_QUANT = 'UD-Q4_K_M'
# Shown as the Quant when no repo of the picked model has any of them.
NO_GGUF_QUANT = 'None available'


def ollama_install_name(name, quant=None):
    """The name to `ollama pull` for an install entry: a Hugging Face GGUF entry
    becomes hf.co/<org>/<repo>:<quant> (an unknown quant → the default, never a
    3-bit one); any other name is returned as is."""
    repo = gguf_repo(name)
    if not repo:
        return (name or '').strip()
    if quant not in GGUF_QUANTS and quant not in [q[3:] for q in GGUF_QUANTS]:
        quant = DEFAULT_GGUF_QUANT
    return 'hf.co/%s:%s' % (repo, quant)


# The local inference engines behind the Ollama provider, as (display label,
# stored key). Ollama speaks its own API; llama.cpp's llama-server and Strata
# (Niko Veit's engine, which splits large MoE models across GPU, RAM and SSD)
# both serve the OpenAI-style /v1/chat/completions, which they share one client
# for. Each engine keeps its own Host (ENGINE_HOSTS = the defaults).
OLLAMA_ENGINES = (
    ('Ollama', 'ollama'),
    ('llama.cpp', 'llamacpp'),
    ('Strata', 'strata'),
)
# (Not 8080, a usual default of these servers: it is MitMagick's proxy port.)
ENGINE_HOSTS = {
    'ollama': 'http://localhost:11434',
    'llamacpp': 'http://localhost:8081',
    'strata': 'http://localhost:8082',
}


def engine_hosts(settings):
    """{engine key: its Host} from the settings: the saved ones over the
    defaults, the selected engine's being ollama_host. Settings from before
    engines had their own Host may pair llama.cpp / Strata with Ollama's default
    address: that one is not theirs, so they get their default."""
    saved = settings.get('engine_hosts') or {}
    hosts = {k: saved.get(k) or d for k, d in ENGINE_HOSTS.items()}
    engine = engine_key(engine_label(settings.get('ollama_engine')))
    host = (settings.get('ollama_host') or '').strip().rstrip('/')
    if host and (engine == 'ollama' or saved
                 or host != ENGINE_HOSTS['ollama']):
        hosts[engine] = host
    return hosts


def engine_label(key):
    """The display label for a stored engine key (→ 'Ollama')."""
    for label, k in OLLAMA_ENGINES:
        if k == key:
            return label
    return 'Ollama'


def engine_key(label):
    """The stored engine key for a display label (→ 'ollama')."""
    for lbl, k in OLLAMA_ENGINES:
        if lbl == label:
            return k
    return 'ollama'


def openai_base(host):
    """The server root of an OpenAI-compatible engine: no trailing slash and no
    trailing /v1 (the client adds /v1/...), localhost:11434 when empty."""
    base = (host or '').strip().rstrip('/') or 'http://localhost:11434'
    return base[:-3] if base.endswith('/v1') else base


# Where Install puts GGUF files for llama.cpp / Strata (they load a model file
# at launch instead of pulling through an API): one folder per Hugging Face repo.
GGUF_MODELS_DIR = Path.home() / '.mitmagick' / 'models'
HF_BASE = 'https://huggingface.co'


def hf_gguf_files(repo, quant, timeout=20):
    """[(path, size)] of `repo`'s (org/name) GGUF files for `quant` — a split
    model gives several parts; the vision projector (mmproj) is left out.
    Raises on a connection or HTTP error."""
    r = requests.get('%s/api/models/%s/tree/main' % (HF_BASE, repo),
                     params={'recursive': 'true'}, timeout=timeout)
    r.raise_for_status()
    q = (quant or '').lower()
    return sorted((f.get('path', ''), int(f.get('size') or 0))
                  for f in r.json()
                  if f.get('type') == 'file'
                  and f.get('path', '').lower().endswith('.gguf')
                  and 'mmproj' not in f.get('path', '').lower()
                  and q in f.get('path', '').lower())


# The Hugging Face GGUF catalog Install offers for llama.cpp / Strata: every
# chat model Unsloth publishes as GGUF, fetched live (and cached on disk for
# offline use), one dropdown section per model with each of its versions in it.
# Image / video / speech / embedding repos are left out by their pipeline tag.
HF_GGUF_AUTHOR = 'unsloth'
GGUF_CHAT_PIPELINES = {None, '', 'text-generation', 'image-text-to-text',
                       'any-to-any'}
GGUF_CATALOG_FILE = Path.home() / '.mitmagick' / 'gguf_catalog.json'
# A size token in a model name: 8B, 0.6B, 350M, 1T, E4B (case-insensitive).
_GGUF_SIZE_TOK = re.compile(r'^(\d+(\.\d+)?[bmt]|e\d+b)$', re.I)
# Image models published without a pipeline tag (e.g. flux-3-image-klein).
_GGUF_NOT_CHAT = re.compile(r'(?i)/(flux|[^/]*-image)')
# Display name → Hugging Face repo / parameter count, filled by
# gguf_catalog_sections.
_GGUF_NAMES = {}
_GGUF_PARAMS = {}
# Install-row name → every candidate repo, best first ((O) rows have several).
_GGUF_ALTS = {}


def gguf_display(repo):
    """A catalog repo's display name: 'unsloth/Qwen4-35B-A3B-GGUF' → 'Qwen4-35B-A3B'."""
    name = (repo or '').rsplit('/', 1)[-1]
    return name[:-5] if name.lower().endswith('-gguf') else name


def gguf_section(name):
    """The model a GGUF display name belongs to — its section in the dropdown —
    the words before the size: 'Qwen3-Coder-30B-A3B-Instruct' → 'Qwen3-Coder',
    'gemma-4-E4B-it' → 'gemma-4'. A name without a size goes under its leading
    words up to the first versioned one: 'DeepSeek-V3.1-Terminus' → 'DeepSeek-V3.1'."""
    toks = (name or '').split('-')
    for i, t in enumerate(toks):
        if i and _GGUF_SIZE_TOK.match(t):
            return '-'.join(toks[:i])
    for i, t in enumerate(toks):
        if any(ch.isdigit() for ch in t):
            return '-'.join(toks[:i + 1])
    return name


def _natural_key(s):
    return [int(p) if p.isdigit() else p.lower()
            for p in re.split(r'(\d+)', s or '')]


def fetch_gguf_catalog(timeout=30):
    """Every chat-model GGUF repo HF_GGUF_AUTHOR publishes, with its parameter
    count (for size estimates): sorted [(repo id, params or None)], from the
    Hugging Face API; also cached in GGUF_CATALOG_FILE. Raises on a network or
    HTTP error."""
    r = requests.get(HF_BASE + '/api/models', timeout=timeout,
                     params={'author': HF_GGUF_AUTHOR, 'search': 'GGUF',
                             'limit': 1000,
                             'expand[]': ['gguf', 'pipeline_tag']})
    r.raise_for_status()
    listed = r.json()
    archs = {gguf_display(m['id']): m['gguf']['architecture'] for m in listed
             if m.get('id') and (m.get('gguf') or {}).get('architecture')}
    repos = sorted((m['id'], (m.get('gguf') or {}).get('total') or None)
                   for m in listed
                   if m.get('id', '').endswith('-GGUF')
                   and m.get('pipeline_tag') in GGUF_CHAT_PIPELINES
                   and not _GGUF_NOT_CHAT.search(m['id']))
    try:
        abliterated = fetch_gguf_abliterated(
            [gguf_display(r) for r, _p in repos], timeout)
    except Exception as e:                # the base catalog still counts
        dbg_warn('abliterated GGUF list not fetched', cat='ai', err=e)
        abliterated = load_gguf_abliterated()
    try:
        GGUF_CATALOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        GGUF_CATALOG_FILE.write_text(json.dumps(
            {'repos': repos, 'abliterated': abliterated, 'archs': archs}),
            encoding='utf-8')
    except OSError:
        dbg_warn('gguf catalog cache not written', cat='ai')
    dbg_ok('gguf catalog fetched', cat='ai', repos=len(repos))
    return repos


# Abliterated ("(O)") variants: community GGUFs of a catalog model with its
# refusal direction removed (abliteration), e.g.
# mradermacher/Huihui-Qwen3.5-9B-abliterated-GGUF. A repo counts for a model only
# when its name has the model's exact name directly followed by -abliterated
# (so Qwen3-8B never picks up a Qwen3-8B-128K one). Up to GGUF_ABL_KEEP repos are
# kept per model, most downloaded first: Install tries them in order until one
# has the chosen quant.
GGUF_ABL_PAGES = 5               # x 1000 repos, most downloaded first
GGUF_ABL_KEEP = 5
# Repos in formats llama.cpp / Ollama don't load as plain GGUF.
_GGUF_ABL_SKIP = re.compile(r'(?i)GSQ|-Strata\b|-MLX|-AWQ|-GPTQ|-EXL')


def match_abliterated(names, repos):
    """{model name: [repo ids, best first]} — `repos` [(id, downloads)] matched
    onto catalog model `names` (see above)."""
    pats = [(n, re.compile(r'(?i)(^|[-_/])' + re.escape(n) + r'[-_]abliterated'))
            for n in sorted(set(names), key=len, reverse=True)]
    found = {}
    for rid, dl in sorted(repos, key=lambda r: -(r[1] or 0)):
        if not rid.lower().endswith('-gguf') or _GGUF_ABL_SKIP.search(rid):
            continue
        for n, pat in pats:              # the longest name that matches wins
            if pat.search(rid):
                lst = found.setdefault(n, [])
                if len(lst) < GGUF_ABL_KEEP:
                    lst.append(rid)
                break
    return found


def fetch_gguf_abliterated(names, timeout=30):
    """The abliterated GGUF repos on Hugging Face matched onto `names`
    (match_abliterated). Raises on a network or HTTP error."""
    url = HF_BASE + '/api/models'
    params = {'search': 'abliterated', 'filter': 'gguf', 'limit': 1000,
              'sort': 'downloads', 'expand[]': ['downloads', 'pipeline_tag']}
    repos = []
    for _page in range(GGUF_ABL_PAGES):
        r = requests.get(url, params=params, timeout=timeout)
        r.raise_for_status()
        repos += [(m['id'], m.get('downloads') or 0) for m in r.json()
                  if m.get('id') and m.get('pipeline_tag') in GGUF_CHAT_PIPELINES]
        nxt = r.links.get('next') if isinstance(getattr(r, 'links', None),
                                                dict) else None
        if not nxt or not nxt.get('url'):
            break
        url, params = nxt['url'], None   # the cursor URL carries the query
    found = match_abliterated(names, repos)
    dbg_ok('abliterated GGUFs matched', cat='ai', models=len(found))
    return found


def _read_catalog_file():
    try:
        return json.loads(GGUF_CATALOG_FILE.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def load_gguf_abliterated():
    """The cached {model name: [abliterated repo ids]} ({} when none)."""
    data = _read_catalog_file()
    abl = data.get('abliterated') if isinstance(data, dict) else None
    return {k: [r for r in v if isinstance(r, str)]
            for k, v in (abl or {}).items() if isinstance(v, list)}


def load_gguf_archs():
    """The cached {model name: GGUF architecture} ({} when none). An (O) variant
    has its model's."""
    data = _read_catalog_file()
    archs = data.get('archs') if isinstance(data, dict) else None
    return archs if isinstance(archs, dict) else {}


def _catalog_entry(e):
    """(repo, params or None) from a catalog entry: a [repo, params] pair or a
    bare repo id (the older cache format)."""
    if isinstance(e, str):
        return e, None
    if isinstance(e, (list, tuple)) and e and isinstance(e[0], str):
        p = e[1] if len(e) > 1 else None
        return e[0], (p if isinstance(p, (int, float)) and p > 0 else None)
    return None, None


def load_gguf_catalog():
    """The cached catalog [(repo, params or None)], or the built-in GGUF
    entries when there is no cache yet."""
    data = _read_catalog_file()
    if isinstance(data, dict):           # {'repos': [...], 'abliterated': {...}}
        data = data.get('repos')
    if isinstance(data, list):           # (older caches: a bare list)
        repos = [_catalog_entry(e) for e in data]
        repos = [e for e in repos if e[0]]
        if repos:
            return repos
    return [(r, None) for r in GGUF_BUILTIN]


# ── Hardware fit ──
# Whether a GGUF runs is about MEMORY, not speed: the file has to fit in VRAM
# (fast, all on the GPU) or VRAM + RAM (llama.cpp / Ollama offload the rest of
# the layers to the CPU: slower, but it runs; MoE models like *-A3B stay usable).
# Bits per weight of each quant, measured on Unsloth's files (file size over the
# repo's parameter count): the estimate is params x bpw / 8.
GGUF_QUANT_BPW = {'IQ4_XS': 4.55, 'Q4_K_M': 4.95, 'Q4_K_XL': 5.15}
# Kept free on top of the weights: the context (KV cache), the runtime, and —
# out of RAM — the OS and MitMagick itself.
GGUF_HEADROOM_GB = 1.5


def gguf_size_gb(params, quant):
    """Estimated GGUF file size in GB of a model with `params` parameters at
    `quant` (None when the parameter count is unknown)."""
    if not params:
        return None
    q = quant[3:] if (quant or '').startswith('UD-') else (quant or '')
    return params * GGUF_QUANT_BPW.get(q, GGUF_QUANT_BPW['Q4_K_M']) / 8 / 1e9


def gguf_fit(size_gb, hw):
    """'gpu' (fits in VRAM), 'offload' (fits in VRAM + RAM, part on the CPU),
    'no' (too big), or None (size or hardware unknown)."""
    if size_gb is None or not hw:
        return None
    vram, ram = hw.get('vram_gb') or 0, hw.get('ram_gb') or 0
    if vram and size_gb + GGUF_HEADROOM_GB <= vram:
        return 'gpu'
    if size_gb + 2 * GGUF_HEADROOM_GB <= vram + ram:
        return 'offload'
    return 'no'


# Row marks in the install list: fits the GPU / needs CPU offload / too big /
# (Strata only) too big to hold but runs with the experts streamed off the SSD.
GGUF_FIT_MARK = {'gpu': '✓', 'offload': '◐', 'no': '✗'}
GGUF_SSD_MARK = '◔'

# A Mixture-of-Experts GGUF names its active parameter count as an -A<N>B tag
# (Qwen4-35B-A3B → 3 B active, gpt-oss-20b-A3.6B → 3.6 B). Only those weights
# are touched per token, so Strata can keep the rest on the SSD.
_GGUF_ACTIVE_RE = re.compile(r'-A(\d+(?:\.\d+)?)B', re.I)


def gguf_active_params(name):
    """The active parameter count of an MoE model from its name's -A<N>B tag
    (e.g. 3e9 for 'Qwen4-35B-A3B'), or None for a dense model (no tag)."""
    m = _GGUF_ACTIVE_RE.search(name or '')
    return float(m.group(1)) * 1e9 if m else None


def gguf_runs_from_ssd(name, quant, hw):
    """True when `name` is an MoE model whose active weights fit in VRAM + RAM
    at `quant`: too big to hold whole, but Strata can run it by streaming the
    idle experts off the SSD (slow, but it loads)."""
    active = gguf_active_params(name)
    if not active:
        return False
    return gguf_fit(gguf_size_gb(active, quant), hw) not in (None, 'no')


def gguf_label(name, params=None, quant=None, hw=None, engine=None):
    """An install-list row: '✓ 5.1 GB · Qwen3-8B' (mark + estimated size at
    `quant`, then the model), or the bare name when its size is unknown. On the
    Strata engine an MoE model that is too big to hold whole but whose active
    weights fit (gguf_runs_from_ssd) is marked '◔' instead of '✗'."""
    size = gguf_size_gb(params, quant)
    if size is None:
        return name
    fit = gguf_fit(size, hw)
    mark = GGUF_FIT_MARK.get(fit, '')
    if fit == 'no' and engine == 'strata' and gguf_runs_from_ssd(name, quant, hw):
        mark = GGUF_SSD_MARK
    return '%s%s GB · %s' % (mark + ' ' if mark else '',
                             ('%.1f' % size) if size < 10 else '%.0f' % size,
                             name)


def gguf_label_name(label):
    """The model name of an install-list row (its mark and size dropped)."""
    return (label or '').rsplit(' · ', 1)[-1]


ABLITERATED_TAG = ' (O)'
# Manage AI ▸ num_ctx slider stops (tokens).
NUM_CTX_STEPS = (2048, 4096, 8192, 16384, 32768, 65536, 131072)


def gguf_catalog_sections(repos, quant=None, hw=None, abliterated=None,
                          engine=None):
    """(options, dividers) for the install dropdown (every engine): one
    divider per model (gguf_section) with every version of it under it, both in
    natural order; each row carries its estimated size at `quant` and whether
    it fits `hw` (gguf_label). A version with an abliterated GGUF
    (`abliterated`, {name: [repos]}) gets a second row right after it, named
    '<name> (O)'. Remembers each row's repo(s) for the install."""
    groups = {}
    abliterated = abliterated or {}
    for e in repos:
        repo, params = _catalog_entry(e)
        if not repo:
            continue
        name = gguf_display(repo)
        rows = [(name, repo)]
        if abliterated.get(name):
            rows.append((name + ABLITERATED_TAG, abliterated[name]))
        for n, src in rows:
            label = gguf_label(n, params, quant, hw, engine)
            cands = src if isinstance(src, list) else [src]
            _GGUF_NAMES[n] = _GGUF_NAMES[label] = cands[0]
            _GGUF_ALTS[n] = cands
            _GGUF_PARAMS[n] = params     # abliteration keeps the size
            groups.setdefault(gguf_section(name), []).append((n, label))
    opts, divs = [], set()
    for sec in sorted(groups, key=_natural_key):
        d = divider(sec)
        opts.append(d)
        divs.add(d)
        opts.extend(lab for _n, lab in
                    sorted(groups[sec], key=lambda nl: _natural_key(nl[0])))
    return opts, divs


# This session's detect_hardware() result (None until detected; Manage AI
# detects it once, in the background).
HW_INFO = [None]


def detect_hardware():
    """{'gpu': name or '', 'vendor', 'vram_gb', 'ram_gb', 'gpus': [names]} —
    the discrete GPU with the most memory (NVIDIA via nvidia-smi, AMD via the
    amdgpu sysfs counter) and the system RAM. Integrated GPUs share system RAM,
    so they add no VRAM. Never raises; unknown values are 0 / ''."""
    gpus = []                       # (vram_gb, name, vendor)
    if shutil.which('nvidia-smi'):
        try:
            r = subprocess.run(
                ['nvidia-smi', '--query-gpu=name,memory.total',
                 '--format=csv,noheader,nounits'],
                capture_output=True, text=True, timeout=10)
            for line in (r.stdout or '').splitlines():
                name, _sep, mib = line.rpartition(',')
                if name.strip() and mib.strip().isdigit():
                    gpus.append((int(mib) / 1024, name.strip(), 'nvidia'))
        except (OSError, subprocess.SubprocessError):
            dbg_warn('nvidia-smi failed', cat='ai')
    for dev in sorted(Path('/sys/class/drm').glob('card[0-9]*/device')):
        try:
            vram = int((dev / 'mem_info_vram_total').read_text()) / 2 ** 30
        except (OSError, ValueError):
            continue                # not an amdgpu card
        if vram >= 1:               # an APU reports a small carve-out: skip it
            gpus.append((vram, _pci_gpu_name(dev) or 'AMD GPU', 'amd'))
    names = [n for _v, n, _vd in gpus] or _lspci_gpus()
    ram = 0.0
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemTotal:'):
                ram = int(line.split()[1]) / 2 ** 20
                break
    except (OSError, ValueError, IndexError):
        try:
            ram = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') / 2 ** 30
        except (ValueError, OSError, AttributeError):
            pass
    best = max(gpus, default=(0, '', ''))
    hw = {'gpu': best[1], 'vendor': best[2], 'vram_gb': round(best[0], 1),
          'ram_gb': round(ram, 1), 'gpus': names}
    dbg_info('hardware', cat='ai', **{k: v for k, v in hw.items() if k != 'gpus'})
    return hw


def _pci_gpu_name(dev):
    """The marketing name of a PCI GPU from lspci (by its sysfs slot), or ''."""
    try:
        slot = os.path.basename(os.path.realpath(str(dev)))
        r = subprocess.run(['lspci', '-s', slot], capture_output=True,
                           text=True, timeout=5)
        line = (r.stdout or '').strip()
        return line.split(': ', 1)[1] if ': ' in line else ''
    except (OSError, subprocess.SubprocessError):
        return ''


def _lspci_gpus():
    """Every display controller lspci lists (names), [] when it can't run."""
    try:
        r = subprocess.run(['lspci'], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return []
    return [l.split(': ', 1)[1] for l in (r.stdout or '').splitlines()
            if re.search(r'VGA|3D|Display', l) and ': ' in l]


# GPUs Strata supports (its README): NVIDIA RTX 20-50 and GTX 10 / P40 / V100,
# AMD RDNA 2-4 (RX 6700+, 7600+, 9060+, AI PRO R9700, Strix Halo), Intel Arc B.
_STRATA_GPU = re.compile(
    r'(?i)RTX\s*(20|30|40|50)\d\d|GTX\s*10\d0|Tesla\s*(P40|V100)|'
    r'RX\s*(67|68|69|76|77|78|79|90)\d\d|R9700|Strix Halo|Ryzen AI Max|'
    r'Arc.*\bB\d|GB10|DGX Spark')


def strata_supports(hw):
    """True / False whether Strata lists the detected GPU, None if no GPU."""
    gpu = (hw or {}).get('gpu') or ''
    return bool(_STRATA_GPU.search(gpu)) if gpu else None


def free_disk_gb(path):
    """Free space in GB on the disk holding `path` (or its nearest existing
    parent); None when it cannot be read."""
    p = Path(path).expanduser()
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        return shutil.disk_usage(str(p)).free / 1e9
    except OSError:
        return None


def ollama_models_dir():
    """Where a LOCAL Ollama server keeps its models ($OLLAMA_MODELS, else the
    service's /usr/share/ollama/.ollama/models when present, else ~/.ollama)."""
    env = os.environ.get('OLLAMA_MODELS')
    if env:
        return Path(env)
    svc = Path('/usr/share/ollama/.ollama/models')
    return svc if svc.exists() else Path.home() / '.ollama' / 'models'


# Ollama 0.30 moved to a current llama.cpp. The one built into the releases
# before it loads only these GGUF architectures from Hugging Face (the
# LLM_ARCH_NAMES of Ollama 0.24.0); any other fails with "unable to load model".
OLLAMA_MIN_VERSION = (0, 30)
OLLAMA_OLD_ARCHS = frozenset('''
    clip llama llama4 deci falcon grok gpt2 gptj gptneox mpt baichuan
    starcoder refact bert nomic-bert nomic-bert-moe neo-bert jina-bert-v2
    jina-bert-v3 bloom stablelm qwen qwen2 qwen2moe qwen2vl qwen3 qwen3moe
    qwen3next qwen3vl qwen3vlmoe phi2 phi3 phimoe plamo plamo2 codeshell
    orion internlm2 minicpm minicpm3 gemma gemma2 gemma3 gemma3n
    gemma-embedding starcoder2 mamba mamba2 jamba falcon-h1 xverse
    command-r cohere2 dbrx olmo olmo2 olmoe openelm arctic deepseek
    deepseek2 chatglm glm4 glm4moe bitnet t5 t5encoder jais nemotron
    nemotron_h nemotron_h_moe exaone exaone4 rwkv6 rwkv6qwen2 rwkv7 arwkv7
    granite granitemoe granitehybrid chameleon solar wavtokenizer-dec plm
    bailingmoe bailingmoe2 dots1 arcee afmoe ernie4_5 ernie4_5-moe
    hunyuan-moe hunyuan-dense smollm3 gpt-oss lfm2 lfm2moe dream
    smallthinker llada llada-moe seed_oss grovemoe apertus minimax-m2
    cogvlm rnd1 pangu-embedded mistral3
'''.split())
OLLAMA_UPDATE_CMD = 'curl -fsSL https://ollama.com/install.sh | sh'


def ollama_version(host='', timeout=2):
    """The version of the Ollama server at `host` ('0.24.0'), '' if unknown."""
    try:
        r = requests.get(((host or '').rstrip('/') or 'http://localhost:11434')
                         + '/api/version', timeout=timeout)
        r.raise_for_status()
        return str(r.json().get('version') or '')
    except Exception:
        return ''


def ollama_outdated(version):
    """True for an Ollama version before OLLAMA_MIN_VERSION (False if unknown)."""
    m = re.match(r'v?(\d+)\.(\d+)', version or '')
    return bool(m) and (int(m[1]), int(m[2])) < OLLAMA_MIN_VERSION


def ollama_load_hint(err, host=''):
    """What to do about a chat error, when it is Ollama failing to load the
    model ('' for any other error)."""
    if not re.search(r'(?i)unable to load model|unknown model architecture',
                     str(err)):
        return ''
    ver = ollama_version(host)
    if ollama_outdated(ver):
        return ('Ollama %s is probably too old for this model. Update it (%s), '
                'or pick another Model in Manage AI.' % (ver, OLLAMA_UPDATE_CMD))
    return ('Ollama could not load this model: it may need a newer Ollama, or '
            'more memory. Pick another Model in Manage AI.')


def install_warnings(name, quant, engine, hw=None, host='', test=None):
    """Every reason the install of catalog row `name` at `quant` on `engine`
    may not work on this machine, as sentences (empty = nothing to warn).
    Install never blocks on them: Manage AI shows them and lets the user go on.
      - too big for VRAM + RAM (it would not load);
      - Strata does not list the detected GPU;
      - not enough free disk for the download (and, for a split GGUF on
        Ollama, the merge);
      - Ollama: the server's last Test Connection failed, it is too old for
        the model's architecture, or (for a split GGUF) llama-gguf-split is
        missing.
    `test` is the last Test Connection record of `host` (None = untested)."""
    warns = []
    model = gguf_label_name(name)
    params = _GGUF_PARAMS.get(model)
    size = gguf_size_gb(params, quant)
    fit = gguf_fit(size, hw)
    if fit == 'no':
        if engine == 'strata' and gguf_runs_from_ssd(model, quant, hw):
            warns.append('%s is about %.0f GB, more than this machine can hold '
                         '(%s), but Strata runs it by streaming its idle experts '
                         'off the SSD: expect it to be slow.'
                         % (model, size, hardware_summary(hw)))
        else:
            warns.append('%s at %s is about %.0f GB, more than this machine has '
                         '(%s): it will not load.'
                         % (model, quant, size, hardware_summary(hw)))
    if engine == 'strata' and strata_supports(hw) is False:
        warns.append('Strata does not list your GPU (%s) as supported: its '
                     'engine may not start.' % (hw.get('gpu') or '?'))
    if size:
        if engine == 'ollama':
            local = re.match(r'(?i)^(https?://)?(localhost|127\.|\[?::1)',
                             host or 'localhost')
            where = ollama_models_dir() if local else None
            # a split GGUF is first downloaded + merged here (about 2x its size)
            need, where2 = size, GGUF_MODELS_DIR
        else:
            where, need, where2 = GGUF_MODELS_DIR, size, None
        for d, n in ((where, need), (where2, 2 * size)):
            if d is None:
                continue
            free = free_disk_gb(d)
            if free is not None and free < n:
                warns.append('Not enough free disk in %s: about %.0f GB needed, '
                             '%.0f GB free.' % (d, n, free))
                break
    if engine == 'ollama':
        if test is not None and not test.get('ok'):
            warns.append('The last Test Connection to the Ollama server (%s) '
                         'failed: the install will fail unless it is running.'
                         % (host or 'default'))
        base = model[:-len(ABLITERATED_TAG)] \
            if model.endswith(ABLITERATED_TAG) else model
        arch = load_gguf_archs().get(base)
        if arch and arch not in OLLAMA_OLD_ARCHS:
            ver = ollama_version(host)
            if ollama_outdated(ver):
                warns.append('Your Ollama (%s) is probably too old for this model '
                             '(type %s): it may download but not load. Update '
                             'Ollama first: %s' % (ver, arch, OLLAMA_UPDATE_CMD))
        if size and size > 20 and not shutil.which('llama-gguf-split'):
            warns.append('Models this big usually come split in parts, which '
                         'Ollama cannot pull: merging them needs llama-gguf-split '
                         '(sudo apt install llama.cpp-tools-extra).')
    return warns


def hardware_summary(hw):
    """'GeForce GTX 1650 · 4 GB VRAM · 16 GB RAM' (or 'no dedicated GPU')."""
    if not hw:
        return 'detecting…'
    gpu = (hw.get('gpu') or '').replace('NVIDIA ', '')
    parts = ['%s · %g GB VRAM' % (gpu, round(hw.get('vram_gb') or 0))
             if gpu else 'no dedicated GPU']
    if hw.get('ram_gb'):
        parts.append('%g GB RAM' % round(hw['ram_gb']))
    return ' · '.join(parts)


def gguf_repo(name):
    """The Hugging Face repo (org/name) of an install entry: a catalog display
    name (cached or built in) or a repo id itself; '' if none."""
    name = (name or '').strip()
    if name in _GGUF_NAMES:
        return _GGUF_NAMES[name]
    name = gguf_label_name(name)
    if name in _GGUF_NAMES:
        return _GGUF_NAMES[name]
    for repo in GGUF_BUILTIN:
        if gguf_display(repo) == name:
            return repo
    return name if name.count('/') == 1 else ''


def gguf_quant_fallbacks(quant):
    """`quant`, then the nearest quants a repo without it may have: the plain
    one for an Unsloth UD- quant (UD-Q4_K_M → Q4_K_M; Q4_K_XL → Q4_K_M, which
    other publishers use). Never a 3-bit one."""
    out = [quant]
    plain = quant[3:] if (quant or '').startswith('UD-') else quant
    for q in (plain, 'Q4_K_M' if plain == 'Q4_K_XL' else None):
        if q and q not in out:
            out.append(q)
    return out


def gguf_pick_quant(repo, quant):
    """(quant, files) — the first of gguf_quant_fallbacks(quant) `repo` has, and
    its GGUF files ((quant, []) if none). Raises on a network error."""
    for q in gguf_quant_fallbacks(quant):
        files = hf_gguf_files(repo, q)
        if files:
            return q, files
    return quant, []


def gguf_available_quants(name):
    """The GGUF_QUANTS an install row can be installed at: those one of its
    candidate repos has, itself or through a fallback (what gguf_resolve would
    find). [] when there is none. Raises on a network error."""
    repo = gguf_repo(name)
    if not repo:                         # not a Hugging Face GGUF: no limit
        return list(GGUF_QUANTS)
    found = set()
    for repo in _GGUF_ALTS.get(gguf_label_name(name)) or [repo]:
        paths = [p.lower() for p, _sz in hf_gguf_files(repo, '')]
        found.update(q for q in GGUF_QUANTS
                     if any(f.lower() in p for f in gguf_quant_fallbacks(q)
                            for p in paths))
        if len(found) == len(GGUF_QUANTS):
            break
    return [q for q in GGUF_QUANTS if q in found]


def gguf_resolve(name, quant):
    """(repo, quant, files) for an install row: its first candidate repo that has
    the quant (or a fallback) — an (O) row may need its second or third repo.
    (repo, quant, []) when none has it. Raises on a network error."""
    cands = _GGUF_ALTS.get(gguf_label_name(name)) or [gguf_repo(name)]
    first = None
    for repo in cands:
        if not repo:
            continue
        q, files = gguf_pick_quant(repo, quant)
        if files:
            return repo, q, files
        first = first or (repo, quant, [])
    return first or ('', quant, [])


def gguf_download(name, quant, dest=None, fetched=None, progress=None,
                  cancel=None):
    """Download a GGUF install entry (a catalog name such as Qwen4-35B-A3B) at
    `quant` — or its plain quant (Q4_K_M) when the repo has no UD- one — from
    Hugging Face into GGUF_MODELS_DIR/<repo>/, blocking until done; a file
    already there at full size is kept. Returns (ok, message) — on success the
    message is the path of the (first) .gguf, for llama-server -m / Strata.
    `fetched` (a list), when given, collects the files this call downloaded.
    `progress` gets a line per step/file and the byte fraction. Setting
    `cancel` (a threading.Event) stops it; the partial file is deleted (whole
    files already downloaded are kept, so a retry resumes after them)."""
    repo = gguf_repo(name)
    if not repo:
        return False, '%s is not a Hugging Face GGUF model' % name
    if not REQUESTS_AVAILABLE:
        return False, 'requests library not installed'
    dest_root = Path(dest or GGUF_MODELS_DIR)
    dbg_info('gguf download', cat='ai', repo=repo, quant=quant,
             dest=str(dest_root))
    try:
        _report(progress, 'Looking up %s %s on Hugging Face…'
                % (gguf_label_name(name), quant))
        asked = quant
        repo, quant, files = gguf_resolve(name, quant)
        if not files:
            return False, 'no %s GGUF file in %s' % (quant, repo)
        dest = Path(dest_root) / repo.rsplit('/', 1)[-1]
        _report(progress, 'Repo: %s' % repo)
        if quant != asked:
            _report(progress, 'No %s in this repo — using %s.' % (asked, quant))
        total = sum(sz for _p, sz in files) or 1
        _report(progress, '%d file(s), %s → %s' % (len(files), _gb(total), dest))
        done, first = 0, None
        last = (-1.0, 0.0)
        for i, (path, size) in enumerate(files, 1):
            out = dest / path
            first = first or out
            if out.exists() and (not size or out.stat().st_size == size):
                done += size
                _report(progress, '[%d/%d] %s already downloaded'
                        % (i, len(files), out.name), done / total)
                continue
            _report(progress, '[%d/%d] Downloading %s (%s)…'
                    % (i, len(files), out.name, _gb(size)))
            out.parent.mkdir(parents=True, exist_ok=True)
            part = out.with_name(out.name + '.part')
            with requests.get('%s/%s/resolve/main/%s' % (HF_BASE, repo, path),
                              stream=True, timeout=(15, 120)) as r:
                r.raise_for_status()
                with open(part, 'wb') as f:
                    for chunk in r.iter_content(1 << 20):
                        if _aborted(cancel):
                            break
                        f.write(chunk)
                        done += len(chunk)
                        frac, now = done / total, time.monotonic()
                        if frac - last[0] >= 0.01 or now - last[1] >= 0.5:
                            last = (frac, now)
                            _report(progress, None, min(frac, 0.99))
            if _aborted(cancel):
                try:
                    part.unlink()
                except OSError:
                    pass
                return False, ABORTED
            part.replace(out)
            if fetched is not None:
                fetched.append(out)
        _report(progress, 'Saved: %s' % first, 1.0)
        dbg_ok('gguf download done', cat='ai', path=str(first))
        return True, str(first)
    except Exception as e:
        dbg_exc('gguf download failed', cat='ai', repo=repo, quant=quant)
        return False, str(e)


def ollama_install_gguf(host, name, quant, dest=None, progress=None,
                        cancel=None):
    """Install a catalog GGUF onto the Ollama server at `host`, blocking until
    done. Returns (ok, message). A single-file GGUF is pulled straight from
    Hugging Face (`ollama pull hf.co/<repo>:<quant>`). A split one (big models,
    e.g. Qwen4-35B-A3B, come in parts) is tried the same way first; Ollama has
    not loaded split GGUFs, so if that fails the parts are downloaded, merged
    with llama.cpp's llama-gguf-split and imported with `ollama create`
    (tagged e.g. qwen4-35b-a3b:ud-q4_k_m); the downloaded and merged files are
    deleted afterwards (Ollama keeps its own copy). `progress` gets every step;
    setting `cancel` (a threading.Event) aborts at the next check."""
    repo = gguf_repo(name)
    if not repo:
        return ollama_pull(host, name, progress, cancel)
    try:
        _report(progress, 'Looking up %s %s on Hugging Face…'
                % (gguf_label_name(name), quant))
        asked = quant
        repo, quant, files = gguf_resolve(name, quant)
    except Exception as e:
        return False, 'Hugging Face: %s' % e
    if not files:
        return False, 'no %s GGUF file in %s' % (quant, repo)
    _report(progress, 'Repo: %s' % repo)
    if quant != asked:
        _report(progress, 'No %s in this repo — using %s.' % (asked, quant))
    _report(progress, '%d file(s), %s' % (
        len(files), _gb(sum(sz for _p, sz in files))))
    if _aborted(cancel):
        return False, ABORTED
    ok, msg = ollama_pull(host, 'hf.co/%s:%s' % (repo, quant), progress, cancel)
    if ok or len(files) == 1 or _aborted(cancel):
        return ok, msg
    dbg_warn('split GGUF not pulled by Ollama; importing it', cat='ai',
             repo=repo, quant=quant, err=msg)
    _report(progress, 'Ollama could not pull the split GGUF (%s) — downloading, '
            'merging and importing it instead.' % msg, 0.0)
    return ollama_import_split(host, name, quant, dest, progress, cancel)


def ollama_import_split(host, name, quant, dest=None, progress=None,
                        cancel=None):
    """Download a split GGUF, merge it into one file and `ollama create` it on
    the server at `host`. Returns (ok, message). `progress`: download 0-80%,
    merge 80-90%, import 90-100%."""
    merger, cli = shutil.which('llama-gguf-split'), shutil.which('ollama')
    if not merger:
        return False, ('%s %s is split in parts, which Ollama cannot pull: merging '
                       'needs llama-gguf-split (sudo apt install '
                       'llama.cpp-tools-extra)' % (name, quant))
    if not cli:
        return False, 'importing a split GGUF needs the ollama command on PATH'
    fetched = []
    ok, first = gguf_download(name, quant, dest, fetched=fetched,
                              progress=_sub_progress(progress, 0.0, 0.8),
                              cancel=cancel)
    if not ok:
        return ok, first
    first = Path(first)
    # the model's name; an (O) row → '<name>-abliterated'
    display = gguf_label_name(name).replace(ABLITERATED_TAG, '-abliterated')
    merged = first.parent / ('%s-%s.gguf' % (display, quant))
    modelfile = merged.with_suffix('.Modelfile')
    tag = ('%s:%s' % (display, quant)).lower()
    done = False
    env = dict(os.environ)
    if host:
        env['OLLAMA_HOST'] = host
    try:
        _report(progress, 'Merging the parts into %s…' % merged.name, 0.8)
        code, out = _run_abortable([merger, '--merge', str(first), str(merged)],
                                   cancel)
        if code is None:
            return False, ABORTED
        if code:
            return False, 'merge failed: %s' % out.strip()[-300:]
        modelfile.write_text('FROM %s\n' % merged, encoding='utf-8')
        _report(progress, 'Importing into Ollama as %s (ollama create)…' % tag, 0.9)
        code, out = _run_abortable([cli, 'create', tag, '-f', str(modelfile)],
                                   cancel, env=env)
        if code is None:
            return False, ABORTED
        if code:
            return False, 'ollama create failed: %s' % out.strip()[-300:]
        dbg_ok('split gguf imported', cat='ai', tag=tag)
        _report(progress, 'Removing the downloaded files (Ollama keeps its copy).')
        done = True
        return True, 'installed ' + tag
    except OSError as e:
        return False, str(e)
    finally:
        # The merged copy always goes; the downloaded parts only once Ollama has
        # the model (a failed import keeps them, so a retry needn't re-download).
        for p in [merged, modelfile] + (fetched if done else []):
            try:
                Path(p).unlink()
            except OSError:
                pass


def openai_options(options):
    """Ollama-style chat options mapped onto standard OpenAI chat fields
    (temperature, top_p, max_tokens, stop, seed). Server-side settings
    (num_ctx, num_thread) and Ollama-only samplers are dropped: llama.cpp and
    Strata take those as launch flags."""
    out = {}
    for k in ('temperature', 'top_p', 'seed', 'stop'):
        if k in options:
            out[k] = options[k]
    n = options.get('num_predict')
    if isinstance(n, int) and n > 0:
        out['max_tokens'] = n
    return out


def openai_list_models(host, timeout=6):
    """The model ids an OpenAI-compatible engine serves (GET /v1/models).
    Raises on a connection or HTTP error."""
    r = requests.get(openai_base(host) + '/v1/models', timeout=timeout)
    r.raise_for_status()
    return sorted(m.get('id', '') for m in (r.json().get('data') or [])
                  if m.get('id'))


def is_ollama_server(host, timeout=6):
    """True when `host` is an Ollama server: only Ollama serves /api/version
    (it also answers the OpenAI-style /v1 API, like llama.cpp and Strata).
    Raises on a connection error."""
    r = requests.get(openai_base(host) + '/api/version', timeout=timeout)
    try:
        return r.status_code == 200 and 'version' in r.json()
    except (ValueError, TypeError):
        return False


# ── Install progress ──
# The install functions take an optional `progress(msg=None, frac=None)`
# callback (called on THEIR thread): `msg` is a log line, `frac` the overall
# 0..1 completion. Manage AI shows them in the Install popup.
def _report(progress, msg=None, frac=None):
    if progress is not None:
        try:
            progress(msg, frac)
        except Exception:
            dbg_exc('install progress callback failed', cat='ai')


def _sub_progress(progress, lo, hi):
    """A progress callback mapping its 0..1 onto [lo, hi] of `progress`."""
    if progress is None:
        return None
    return lambda msg=None, frac=None: progress(
        msg, None if frac is None else lo + (hi - lo) * frac)


def _gb(n):
    return '%.1f GB' % (n / 1e9) if n >= 1e8 else '%.0f MB' % (n / 1e6)


ABORTED = 'aborted by user'


def _aborted(cancel):
    """True once the user aborted (`cancel` is a threading.Event or None)."""
    return cancel is not None and cancel.is_set()


def _run_abortable(cmd, cancel, **kw):
    """subprocess.run() that the user can abort: the command is terminated
    (then killed) when `cancel` is set. Returns (returncode, output); returncode
    None = aborted."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, **kw)
    while True:
        try:
            out, _err = proc.communicate(timeout=0.5)
            return proc.returncode, out or ''
        except subprocess.TimeoutExpired:
            if _aborted(cancel):
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return None, ''


class _PullTracker:
    """Turns Ollama pull events ({status, digest, total, completed}) into
    progress: a log line per new status, the bar from the summed layer bytes
    (throttled to one update per 1% or 0.5 s)."""
    def __init__(self, progress):
        self.progress, self.layers, self.status = progress, {}, None
        self._last = (-1.0, 0.0)

    def event(self, ev):
        get = ev.get if isinstance(ev, dict) else (
            lambda k, d=None: getattr(ev, k, d))
        status = get('status') or ''
        if status and status != self.status and not (
                status.startswith('pulling ') and get('total')
                and status[8:] in self.layers):
            self.status = status
            total = get('total')
            _report(self.progress, status + (' (%s)' % _gb(total) if total else ''))
        digest, total = get('digest'), get('total')
        if digest and total:
            self.layers[digest] = (get('completed') or 0, total)
            done = sum(c for c, _t in self.layers.values())
            whole = sum(t for _c, t in self.layers.values())
            frac = done / whole if whole else None
            now = time.monotonic()
            if frac is not None and (frac - self._last[0] >= 0.01
                                     or now - self._last[1] >= 0.5):
                self._last = (frac, now)
                _report(self.progress, None, frac * 0.98)
        return status


def ollama_pull(host, model, progress=None, cancel=None):
    """Pull (install) a model onto the Ollama server at `host`, blocking until the
    download finishes. Returns (ok, message). Uses the ollama library, or —
    when it is not installed — the server's own HTTP API (POST /api/pull).
    `progress` gets each new status and the download fraction; setting
    `cancel` (a threading.Event) stops it: the stream is closed, which makes
    the server drop the pull."""
    model = (model or '').strip()
    if not model:
        return False, 'no model selected'
    dbg_info('ollama pull', cat='ai', model=model, host=host or 'default')
    _report(progress, 'ollama pull %s (server %s)' % (model, host or 'default'))
    try:
        if not OLLAMA_AVAILABLE:
            return _ollama_pull_http(host, model, progress, cancel)
        tracker = _PullTracker(progress)
        stream = ollama_lib.Client(host=host).pull(model, stream=True)
        try:
            for ev in stream:
                if _aborted(cancel):
                    return False, ABORTED
                tracker.event(ev)
        finally:
            close = getattr(stream, 'close', None)
            if close:
                close()
        dbg_ok('ollama pull done', cat='ai', model=model)
        return True, 'installed ' + model
    except Exception as e:
        dbg_exc('ollama pull failed', cat='ai', model=model)
        return False, str(e)


def _ollama_pull_http(host, model, progress=None, cancel=None):
    """ollama_pull without the ollama library: POST /api/pull, reading the
    streamed status lines until 'success' or an error."""
    if not REQUESTS_AVAILABLE:
        return False, 'neither the ollama nor the requests library is installed'
    url = (host or 'http://localhost:11434').rstrip('/') + '/api/pull'
    tracker = _PullTracker(progress)
    with requests.post(url, json={'model': model, 'stream': True},
                       stream=True, timeout=(10, 3600)) as r:
        r.raise_for_status()
        last = ''
        for line in r.iter_lines():
            if _aborted(cancel):
                return False, ABORTED
            if not line:
                continue
            ev = json.loads(line)
            if ev.get('error'):
                return False, ev['error']
            last = tracker.event(ev) or last
    if last != 'success':
        return False, 'pull ended with status: %s' % (last or 'unknown')
    dbg_ok('ollama pull done (http)', cat='ai', model=model)
    return True, 'installed ' + model


def _claude_neutral_dir():
    """A stable, EMPTY working dir for the Wizard's Claude sessions, so no stray
    project CLAUDE.md / settings apply to them. Under ~/.mitmagick; a temp dir if
    that can't be made."""
    d = os.path.expanduser('~/.mitmagick/wizard-claude')
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        dbg_warn('claude neutral dir unavailable, using temp', cat='ai', path=d)
        d = tempfile.gettempdir()
    return d


class claude_cli:
    """Wizard backend that drives the Claude Code CLI as a PERSISTENT, headless
    session — with NO API key: it rides the CLI's own login (subscription). Each
    turn is a fresh `claude -p` subprocess — the first fixes a session id
    (--session-id), later turns --resume it — so the on-disk conversation carries
    context across turns (the same trick Polaris uses for its background
    sessions). Pure chat: --safe-mode, every file/exec tool disallowed, run in a
    neutral empty dir. It mirrors the `ollama` class's chat_stream() contract, so
    the Wizard is backend-agnostic.

    Persistence maps the Wizard's stateless message list onto the CLI's stateful
    session: the FIRST turn seeds the session with all prior context (the
    knowledge-base grounding, the distilled memory, any reloaded history) ahead
    of the question; every turn after sends only the new question, with the
    knowledge that matches it, and lets --resume supply the rest."""

    EXE = 'claude'

    def __init__(self, model='default', temperature=0.7,
                 session_id=None, cwd=None):
        """`model` is a CLAUDE_MODELS entry. `temperature` is accepted for
        parity with `ollama` but the CLI has no such flag, so it is ignored.
        A fresh `session_id` is minted per client — i.e. per Wizard conversation;
        rebuilding the client (a Manage AI change) starts a new session."""
        self.model = model or 'default'
        self.temperature = temperature      # unused by the CLI; kept for parity
        # Same knowledge base the Ollama backend exposes, so
        # the Wizard's chat and Analyze actions are grounded identically.
        self.kb = KnowledgeBase()
        self.tips_kb = TipsKnowledge()
        self.session_id = session_id or str(uuid.uuid4())
        self.cwd = cwd or _claude_neutral_dir()
        self._started = False

    def _system_text(self, messages):
        """The system prompt appended to every turn: the system message heading
        `messages`, if any ('' otherwise — the model runs raw, no persona)."""
        msgs = messages or []
        head = (msgs[0].get('content') or '') if (
            msgs and msgs[0].get('role') == 'system') else ''
        return head.strip()

    def _turn_prompt(self, messages):
        """The text to send THIS turn. The current question is the last `user`
        message. On the first turn everything before it (KB grounding, memory,
        any reloaded history — the system message excepted) is flattened in ahead
        of it to seed the session; later turns send the question with only the
        knowledge that matches it, since --resume already carries the rest."""
        msgs = list(messages or [])
        idx = -1
        for i, m in enumerate(msgs):
            if m.get('role') == 'user':
                idx = i
        question = ((msgs[idx].get('content') if idx >= 0 else '') or '').strip()
        if self._started:
            notes = [m['content'] for m in msgs[:max(idx, 0)]
                     if m.get('role') == 'user'
                     and (m.get('content') or '').startswith(KB_HEAD)]
            return '\n\n'.join(notes[:1] + [question]).strip()
        seed = []
        for m in msgs[:idx if idx >= 0 else len(msgs)]:
            role, c = m.get('role'), (m.get('content') or '').strip()
            if role == 'system' or not c:
                continue
            seed.append(('(Earlier you replied) ' + c) if role == 'assistant'
                        else c)
        return ('\n\n'.join(seed + [question]) if seed else question).strip()

    def _args(self, system, model):
        """The `claude` argv for one turn: --session-id first, --resume after;
        the model (unless 'default'); any system message as --append-system-prompt; the
        pure-chat sandbox; and stream-json output so tokens arrive live."""
        mdl = model or self.model or 'default'
        args = ['-p']
        args += (['--resume', self.session_id] if self._started
                 else ['--session-id', self.session_id])
        if mdl and mdl != 'default':
            args += ['--model', mdl]
        if system:
            args += ['--append-system-prompt', system]
        args += ['--safe-mode',
                 '--disallowedTools', *CLAUDE_DISALLOWED_TOOLS,
                 '--output-format', 'stream-json', '--verbose',
                 '--include-partial-messages']
        return args

    def chat_stream(self, messages, model=None, on_token=None,
                    is_cancelled=None):
        """Same contract as ollama.chat_stream: stream a reply (per-chunk through
        on_token on the calling thread), return the full text, or a bracketed
        error string on failure. Drives one `claude -p` subprocess, parsing its
        stream-json events — text_delta chunks live, the final `result` event as
        the authoritative full text."""
        if not claude_cli_available():
            dbg_warn('claude chat skipped: CLI not found', cat='ai')
            msg = ('[Claude CLI not found — install Claude Code and run `claude` '
                   'once to sign in]')
            if on_token:
                on_token(msg)
            return msg
        system = self._system_text(messages)
        prompt = self._turn_prompt(messages)
        if not prompt:
            dbg_warn('claude chat skipped: empty prompt', cat='ai')
            return ''
        parts, streamed, result_text = [], False, None
        proc = None
        mdl = model or self.model or 'default'
        dbg_info('claude chat', cat='ai', model=mdl,
                 resume=self._started, prompt_len=len(prompt))
        _t0 = time.monotonic()
        try:
            proc = subprocess.Popen(
                [self.EXE, *self._args(system, model)], cwd=self.cwd,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, bufsize=1)
            # The session id is now claimed on disk — later turns resume it even
            # if this one is cancelled or errors.
            self._started = True
            try:
                proc.stdin.write(prompt)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                dbg_exc('claude stdin write failed', cat='ai')
            for line in proc.stdout:
                if is_cancelled and is_cancelled():
                    proc.terminate()
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                t = ev.get('type')
                if t == 'stream_event':
                    inner = ev.get('event') or {}
                    if inner.get('type') == 'content_block_delta':
                        delta = inner.get('delta') or {}
                        if delta.get('type') == 'text_delta':
                            chunk = delta.get('text', '')
                            if chunk:
                                parts.append(chunk)
                                streamed = True
                                if on_token:
                                    on_token(chunk)
                elif t == 'assistant' and not streamed:
                    # Fallback when partial streaming yielded nothing: emit the
                    # assistant message's text block(s) once.
                    for blk in (ev.get('message') or {}).get('content', []):
                        if blk.get('type') == 'text' and blk.get('text'):
                            parts.append(blk['text'])
                            if on_token:
                                on_token(blk['text'])
                elif t == 'result':
                    if ev.get('is_error'):
                        raise RuntimeError(ev.get('result') or 'Claude CLI error')
                    result_text = ev.get('result')
            try:
                proc.wait(timeout=5)
            except Exception:
                dbg_warn('claude process wait timed out', cat='ai')
            dbg_ok('claude chat done', cat='ai', model=mdl, streamed=streamed,
                   resp_len=len(result_text if result_text is not None
                                 else ''.join(parts)),
                   ms=int((time.monotonic() - _t0) * 1000))
            if result_text is not None and not parts:
                if on_token:
                    on_token(result_text)
                return result_text
            return result_text if result_text is not None else ''.join(parts)
        except Exception as e:
            dbg_exc('claude chat failed', cat='ai', model=mdl,
                    ms=int((time.monotonic() - _t0) * 1000))
            err = f'[AI error: {e}]'
            log_event('✖ AI (Claude): %s' % e)
            if on_token:
                on_token(err)
            return ''.join(parts) + err
        finally:
            try:
                if proc is not None and proc.poll() is None:
                    proc.kill()
            except Exception:
                dbg_exc('claude process kill failed', cat='ai')

    @classmethod
    def ping(cls, model='default', timeout=150):
        """Manage AI's Test Connection: a tiny one-shot prompt in a throwaway
        session. Returns {'ok', 'msg', 'models'} like the Ollama test. Needs a
        working `claude` login — no API key."""
        models = list(CLAUDE_MODELS)
        if not claude_cli_available():
            dbg_warn('claude ping skipped: CLI not found', cat='ai')
            return {'ok': False, 'msg': '✗  Claude CLI not found',
                    'models': models}
        args = [cls.EXE, '-p', '--output-format', 'json', '--safe-mode',
                '--disallowedTools', *CLAUDE_DISALLOWED_TOOLS]
        if model and model != 'default':
            args += ['--model', model]
        dbg_info('claude ping', cat='ai', model=model or 'default')
        try:
            r = subprocess.run(args, cwd=_claude_neutral_dir(),
                               input='Reply with exactly: OK',
                               capture_output=True, text=True, timeout=timeout)
            try:
                data = json.loads((r.stdout or '').strip() or '{}')
            except ValueError:
                dbg_warn('claude ping: unparseable output', cat='ai',
                         rc=r.returncode)
                data = {}
            if r.returncode == 0 and 'result' in data and not data.get('is_error'):
                mu = data.get('modelUsage') or {}
                mdl = next(iter(mu), '') or (model if model != 'default'
                                             else 'default')
                dbg_ok('claude ping connected', cat='ai', model=mdl)
                return {'ok': True, 'msg': '●  Connected — %s' % mdl,
                        'models': models}
            why = (data.get('result') or (r.stderr or '').strip()
                   or 'Could not run claude')
            dbg_warn('claude ping failed', cat='ai', rc=r.returncode)
            return {'ok': False,
                    'msg': '✗  ' + (str(why).splitlines() or [''])[0][:70],
                    'models': models}
        except subprocess.TimeoutExpired:
            dbg_warn('claude ping timed out', cat='ai', timeout=timeout)
            return {'ok': False, 'msg': '✗  Timed out', 'models': models}
        except Exception as e:
            dbg_exc('claude ping error', cat='ai')
            return {'ok': False, 'msg': '✗  ' + str(e)[:70], 'models': models}
