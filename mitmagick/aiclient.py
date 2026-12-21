# ── mitmagick/aiclient.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# AI client
# ─────────────────────────────────────────────
class KnowledgeBase:
    """Loads the PortSwigger (Web Security Academy) knowledge base JSON — every
    lab (description, hints, solution) plus the cheat-sheet payloads, built by
    build-portswigger-data.py — and exposes a phase-agnostic module → section
    view of its leaf markdown content (either shape works: flat
    modules > sections, or nested phases > modules > categories). Serves a
    compact topic index and a per-query relevant() search, injected as context
    to ground the Wizard (chat + the Analyze actions). Parsed lazily on first
    use."""

    # Bundled with the app (repo / install dir), so every install carries it.
    BUNDLED = ('portswigger', 'portswigger_kb.json')
    # Categories that are labs / practical exercises rather than theory — dropped
    # on load. (PortSwigger labs are their own modules, not a 'practice'
    # category, so nothing in the shipped base is actually pruned.)
    EXCLUDE_CATEGORIES = {'practice'}

    def __init__(self, path=None):
        """`path` pins the base (default: the bundled PortSwigger copy)."""
        self.path = path or self._resolve_path()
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
                self._data = self._prune(json.load(f))
            self.error = '' if self.available() else 'empty knowledge base'
            dbg_ok('knowledge base loaded', cat='ai',
                   modules=len(self._module_dicts()), ok=self.available())
        except Exception as e:
            dbg_exc('loading knowledge base', cat='ai', path=self.path)
            self._data = None
            self.error = str(e)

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
        """A compact index of the modules the knowledge base covers (with their
        section counts), injected as model context so the AI knows what it can
        draw on. The content itself reaches the model through relevant()."""
        if not self.available():
            return ''
        if self._index_cache is None:
            meta = self.data.get('metadata', {})
            lines = ["Web-pentest knowledge base (" + meta.get('source', '')
                     + "). Modules (sections):"]
            lines.append('; '.join(
                '%s (%d)' % (m.get('module', ''), len(self._sections_of(m)))
                for m in self._module_dicts()))
            self._index_cache = '\n'.join(lines)
        return self._index_cache[:cap]

    _STOP = frozenset((
        'the and for with that this from what how can you are not but was has '
        'have does into about which when where why who use using used its it\'s '
        'any all get got give show tell me my our your there their then than '
        'them they would could should will just like some more most also only '
        'please test tests testing node nodes').split())

    @classmethod
    def _terms(cls, text):
        return [w for w in re.findall(r'[a-z0-9][a-z0-9_+-]{2,}',
                                      (text or '').lower())
                if w not in cls._STOP]

    def _search_index(self):
        """Per section: (module, title, content, title terms, content terms)."""
        if self._search_cache is None:
            idx = []
            for m in self._module_dicts():
                mod = m.get('module', '')
                for c in self._sections_of(m):
                    title = self._sec_title(c)
                    content = c.get('content', '') or ''
                    idx.append((mod, title, content,
                                set(self._terms(mod + ' ' + title)),
                                set(self._terms(content))))
            self._search_cache = idx
        return self._search_cache

    def relevant(self, query, k=3, budget=3000):
        """The knowledge-base sections that best match `query` (keyword overlap:
        a title/module hit outweighs a content hit; rarer terms weigh more), as
        one text block of at most `budget` characters — each section headed by
        its module and title, cut to its share. '' when nothing matches."""
        if not self.available():
            return ''
        terms = set(self._terms((query or '')[:4000]))
        if not terms:
            return ''
        idx = self._search_index()
        n = len(idx) or 1
        df = {t: sum(1 for e in idx if t in e[3] or t in e[4]) for t in terms}
        weight = {t: math.log(1 + n / (1 + df[t])) for t in terms if df[t]}
        scored = []
        for mod, title, content, tt, ct in idx:
            sc = sum(w * (3 if t in tt else 1) for t, w in weight.items()
                     if t in tt or t in ct)
            if sc > 0:
                scored.append((sc, mod, title, content))
        scored.sort(key=lambda r: -r[0])
        top = scored[:k]
        if not top:
            return ''
        share = max(400, budget // len(top))
        parts = []
        for _sc, mod, title, content in top:
            body = content.strip()
            if len(body) > share:
                body = body[:share].rsplit(' ', 1)[0] + ' …'
            parts.append('### %s — %s\n%s' % (mod, title, body))
        return '\n\n'.join(parts)[:budget + 200]


WIZARD_MODELFILE = 'Modelfile.wizard-ai'
# Modelfile PARAMETERs that are numbers, by type; `stop` collects a list.
_MF_INT = {'top_k', 'num_ctx', 'num_predict', 'num_thread', 'num_gpu',
           'repeat_last_n', 'seed', 'mirostat'}
_mf_cache = {}


def parse_wizard_modelfile(text):
    """(system_prompt, options) from an Ollama Modelfile: the SYSTEM instruction
    (triple-quoted, quoted or rest-of-line) and every PARAMETER as an Ollama
    `options` entry (numbers typed, repeated `stop` lines collected into a
    list). FROM / TEMPLATE / comments are ignored."""
    system = ''
    m = re.search(r'(?m)^SYSTEM[ \t]+', text or '')
    if m:
        rest = text[m.end():]
        if rest.startswith('"""'):
            end = rest.find('"""', 3)
            system = rest[3:end] if end != -1 else rest[3:]
        elif rest[:1] == '"':
            end = rest.find('"', 1)
            system = rest[1:end] if end != -1 else rest[1:]
        else:
            system = rest.split('\n', 1)[0]
    options = {}
    for pm in re.finditer(r'(?m)^PARAMETER[ \t]+(\w+)[ \t]+(.+?)[ \t]*$',
                          text or ''):
        name, val = pm.group(1), pm.group(2).strip()
        if name == 'stop':
            options.setdefault('stop', []).append(val.strip('"'))
            continue
        try:
            options[name] = int(val) if name in _MF_INT else float(val)
        except ValueError:
            options[name] = val.strip('"')
    return system.strip(), options


def load_wizard_modelfile(path=None):
    """The Wizard's instruction file (Modelfile.wizard-ai) parsed into
    (system_prompt, options), re-read only when the file changes. ('', {}) when
    it is missing — the model then runs on its own defaults."""
    path = path or resource_path(WIZARD_MODELFILE)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        dbg('wizard modelfile not found', cat='ai', path=path)
        return '', {}
    hit = _mf_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        with open(path, encoding='utf-8') as f:
            parsed = parse_wizard_modelfile(f.read())
    except OSError:
        dbg_warn('wizard modelfile unreadable', cat='ai', path=path)
        return '', {}
    _mf_cache[path] = (mtime, parsed)
    return parsed


class ollama:
    """Ollama client: holds the model/host/temperature config and makes the
    chat requests, returning the model's text output. (Named per the project's
    class scheme; the underlying ollama library is imported as `ollama_lib`.)"""
    def __init__(self, model='', host='', temperature=0.7,
                 modelfile=None):
        """Store the model name, Ollama host (empty = library default), and
        sampling temperature. `modelfile` (default: the bundled
        Modelfile.wizard-ai) is the Wizard's instruction file: its SYSTEM prompt
        and PARAMETERs are sent with EVERY request, so any standard model picked
        in Manage AI (e.g. qwen3:4b, llama3.1:8b) gets the same persona and
        settings — there is no custom 'wizard-ai' model to build."""
        self.model = model
        self.host = host
        self.temperature = temperature
        self.modelfile = modelfile
        # Shared PortSwigger knowledge base — its compact topic index grounds the Wizard
        # (chat + the Analyze actions). Parsed lazily on first use (large file).
        self.kb = KnowledgeBase()

    def _client(self):
        """The Ollama client to use: a host-bound Client when a host is
        configured, otherwise the module-level default."""
        if self.host:
            return ollama_lib.Client(host=self.host)
        return ollama_lib

    def request(self, messages, model=None):
        """(model, messages, options) for one chat: the Wizard instruction file's
        SYSTEM prompt prepended as a system message (so whichever standard model
        is picked gets the Wizard persona), and its PARAMETERs as options, with
        the Manage AI temperature on top."""
        system, opts = load_wizard_modelfile(self.modelfile)
        options = dict(opts)
        options['temperature'] = self.temperature
        msgs = list(messages)
        if system and not (msgs and msgs[0].get('role') == 'system'):
            msgs.insert(0, {'role': 'system', 'content': system})
        return model or self.model, msgs, options

    def chat_stream(self, messages, model=None, on_token=None,
                    is_cancelled=None):
        """Stream a multi-turn chat completion (used by the Wizard assistant).
        `messages` is the conversation so far (the Wizard instruction file's
        SYSTEM prompt is added by request()). `on_token(chunk)` is called per streamed chunk on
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
            err = f'[AI error: {e}]'
            log_event('✖ AI: %s' % e)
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


def ollama_model_sections(models):
    """(options, dividers) grouping Ollama model names by family — the leading
    letters of the name before its ':tag' — e.g. 'Qwen' ▸ 'qwen3:4b'. The entries
    keep the exact model name the server uses. `models` is the server's list."""
    fams = {}
    for m in models:
        base = (m or '').split(':', 1)[0]
        mt = re.match(r'[A-Za-z]+', base)
        fam = mt.group(0).capitalize() if mt else (base or 'Models')
        fams.setdefault(fam, []).append(m)
    opts, divs = [], set()
    for fam in sorted(fams):
        d = divider(fam)
        opts.append(d)
        divs.add(d)
        opts.extend(sorted(fams[fam]))
    return opts, divs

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


# Popular Ollama models the Manage AI dialog offers to install (pull) onto the
# server, grouped into families by ollama_model_sections. The Wizard works with
# any model; these are sensible coder/general picks (Qwen3-Coder first, the
# build-mitmagick-ai.sh default). Any other model can still be pulled from a
# terminal with `ollama pull <name>`.
OLLAMA_INSTALLABLE = (
    'qwen3-coder:30b', 'qwen2.5-coder:7b', 'qwen2.5:14b', 'qwen2.5:7b',
    'qwen3:8b', 'qwen3:4b',
    'llama3.1:8b', 'llama3.2:3b',
    'mistral:7b', 'gemma3:4b', 'gemma3:12b',
    'deepseek-r1:8b', 'phi4',
)


def ollama_pull(host, model):
    """Pull (install) a model onto the Ollama server at `host`, blocking until the
    download finishes. Returns (ok, message)."""
    if not OLLAMA_AVAILABLE:
        return False, 'ollama library not installed'
    model = (model or '').strip()
    if not model:
        return False, 'no model selected'
    dbg_info('ollama pull', cat='ai', model=model, host=host or 'default')
    try:
        ollama_lib.Client(host=host).pull(model)
        dbg_ok('ollama pull done', cat='ai', model=model)
        return True, 'installed ' + model
    except Exception as e:
        dbg_exc('ollama pull failed', cat='ai', model=model)
        return False, str(e)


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
    of the question; every turn after sends only the new question and lets
    --resume supply the rest."""

    EXE = 'claude'

    def __init__(self, model='default', temperature=0.7, modelfile=None,
                 session_id=None, cwd=None):
        """`model` is a CLAUDE_MODELS entry. `temperature` is accepted for
        parity with `ollama` but the CLI has no such flag, so it is ignored.
        A fresh `session_id` is minted per client — i.e. per Wizard conversation;
        rebuilding the client (a Manage AI change) starts a new session."""
        self.model = model or 'default'
        self.temperature = temperature      # unused by the CLI; kept for parity
        self.modelfile = modelfile
        # Same PortSwigger grounding object the Ollama backend exposes, so
        # the Wizard's chat and Analyze actions are grounded identically.
        self.kb = KnowledgeBase()
        self.session_id = session_id or str(uuid.uuid4())
        self.cwd = cwd or _claude_neutral_dir()
        self._started = False

    def _system_text(self, messages):
        """The system prompt appended to every turn: the Wizard instruction file's
        SYSTEM persona (Modelfile.wizard-ai — the SAME text Ollama gets as a system
        message), plus any system message already heading `messages`."""
        system, _opts = load_wizard_modelfile(self.modelfile)
        msgs = messages or []
        head = (msgs[0].get('content') or '') if (
            msgs and msgs[0].get('role') == 'system') else ''
        return '\n\n'.join(t for t in (system, head) if t).strip()

    def _turn_prompt(self, messages):
        """The text to send THIS turn. The current question is the last `user`
        message. On the first turn everything before it (KB grounding, memory,
        any reloaded history — the system message excepted) is flattened in ahead
        of it to seed the session; later turns send the question alone, since
        --resume already carries the rest."""
        msgs = list(messages or [])
        idx = -1
        for i, m in enumerate(msgs):
            if m.get('role') == 'user':
                idx = i
        question = ((msgs[idx].get('content') if idx >= 0 else '') or '').strip()
        if self._started:
            return question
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
        the model (unless 'default'); the persona as --append-system-prompt; the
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
