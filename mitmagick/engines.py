# ── mitmagick/engines.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files are already defined when this
# runs; this file is NOT meant to import standalone.
#
# Turning the local AI engines (Ollama, llama.cpp, Strata) on and off, for the
# ON/OFF button of the Wizard popup and for Manage AI, which turns the previous
# engine off on Apply. install.sh only installs them. The engine_* functions
# block: call them from a worker thread (run_engine_work). A server is recognised by what answers
# and listens at its Host, never by a saved pid, so one started in an earlier
# session (or by hand) is handled too.

import signal as _signal
from urllib.parse import urlsplit as _urlsplit

ENGINE_LOG_DIR = Path.home() / '.mitmagick' / 'logs'
_ENGINE_LOCK = threading.RLock()         # one start / stop at a time
_LLAMA_PRESET = 'llama-models.ini'       # generated in GGUF_MODELS_DIR


def engine_local_port(host):
    """The port of an engine Host on THIS machine, None for a remote one (which
    can't be started or stopped from here)."""
    host = (host or '').strip()
    try:
        u = _urlsplit(host if '://' in host else 'http://' + host)
        port = u.port or (443 if u.scheme == 'https' else 80)
    except ValueError:
        return None
    return port if u.hostname in ('localhost', '127.0.0.1', '::1',
                                  '0.0.0.0') else None


def engine_running(engine, host, timeout=2):
    """True when a server of `engine`'s kind answers at `host`. (llama.cpp and
    Strata speak the same API and can't be told apart here.)"""
    try:
        if is_ollama_server(host, timeout=timeout):
            return engine == 'ollama'
        if engine == 'ollama':
            return False
        r = requests.get(openai_base(host) + '/v1/models', timeout=timeout)
        return r.status_code == 200 and isinstance(r.json().get('data'), list)
    except Exception:
        return False


def _port_open(port):
    for addr in ('127.0.0.1', '::1'):
        try:
            with socket.create_connection((addr, port), timeout=1):
                return True
        except OSError:
            pass
    return False


def _listener_pids(port, word):
    """This user's processes listening on TCP `port` whose command line has
    `word` in it (so another program on that port is never touched)."""
    inodes = set()
    for table in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            f = row.split()
            if f[3] == '0A' and int(f[1].rsplit(':', 1)[1], 16) == port:
                inodes.add('socket:[%s]' % f[9])
    pids = []
    for proc in Path('/proc').glob('[0-9]*') if inodes else ():
        try:
            if proc.stat().st_uid != os.getuid() \
                    or word not in _cmdline(proc.name):
                continue
            if any(os.readlink(fd) in inodes for fd in (proc / 'fd').iterdir()):
                pids.append(int(proc.name))
        except OSError:
            continue
    return pids


def _cmdline(pid):
    try:
        return Path('/proc/%s/cmdline' % pid).read_bytes().replace(
            b'\0', b' ').decode('utf-8', 'replace')
    except OSError:
        return ''


def _wait(cond, seconds):
    end = time.monotonic() + seconds
    while not cond():
        if time.monotonic() >= end:
            return False
        time.sleep(0.25)
    return True


def _run_quiet(cmd, timeout):
    """(exit code, output) of a command without a terminal."""
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def _find_program(name):
    """A program on PATH or in ~/.local/bin (where Strata installs itself; a
    menu-launched app may not have it on PATH). None if missing."""
    local = Path.home() / '.local' / 'bin' / name
    return shutil.which(name) or (str(local) if os.access(local, os.X_OK) else None)


def _ollama_service():
    """True when Ollama is a systemd service here (its official installer sets
    that up); without systemd (e.g. WSL) `ollama serve` is run directly."""
    return Path('/run/systemd/system').is_dir() and bool(
        shutil.which('systemctl')) \
        and _run_quiet(['systemctl', 'cat', 'ollama.service'], 10)[0] == 0


def _systemctl(action):
    """Start / stop the Ollama service. It belongs to root, so the desktop asks
    for the password; hence the long timeout."""
    code, out = _run_quiet(['systemctl', action, 'ollama.service'], 180)
    if code == 0:
        return True, ''
    return False, ('could not %s the Ollama service: %s\n\nFrom a terminal: '
                   'sudo systemctl %s ollama' % (action, out or 'no answer',
                                                 action))


def _spawn(engine, cmd, env=None):
    """Run a server detached from the app, its output in the engine's log file.
    Returns (process, log path)."""
    ENGINE_LOG_DIR.mkdir(parents=True, exist_ok=True)
    log = ENGINE_LOG_DIR / ('engine-%s.log' % engine)
    with open(log, 'wb') as out:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT, start_new_session=True,
                                env=dict(os.environ, **(env or {})))
    return proc, log


def local_gguf_models():
    """The GGUF models Install downloaded, newest first: one path per model (the
    first part of a split one; no vision projectors)."""
    found = []
    for p in Path(GGUF_MODELS_DIR).rglob('*.gguf'):
        part = re.search(r'-(\d{5})-of-\d{5}$', p.stem)
        if 'mmproj' in p.name.lower() or (part and int(part.group(1)) != 1):
            continue
        try:
            found.append((p.stat().st_mtime, p))
        except OSError:
            continue
    return [p for _t, p in sorted(found, reverse=True)]


def write_llama_preset(models, num_ctx):
    """Write llama-server's model list (its --models-preset file): every
    downloaded GGUF, named by its file, loaded when first asked for."""
    path = Path(GGUF_MODELS_DIR) / _LLAMA_PRESET
    lines = ['version = 1', '', '[*]', 'ctx-size = %d' % int(num_ctx or 8192)]
    for name, p in sorted({p.name: p for p in reversed(models)}.items()):
        lines += ['', '[%s]' % name, 'model = %s' % p]
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


def _strata_pick(models, prefer):
    """The GGUF Strata is started with (it serves one model): the first that is
    called one of the `prefer` names, else the newest."""
    for want in prefer or ():
        for p in models:
            if want and want in (p.name, model_display_name(p.name)):
                return p
    return models[0]


def engine_start(engine, host, num_ctx=8192, prefer=()):
    """Turn `engine` on at `host` and wait until it answers. `prefer`: names of
    the model to give Strata. Returns (ok, message)."""
    label = engine_label(engine)
    port = engine_local_port(host)
    if port is None:
        return False, 'Host is not on this machine: start %s there.' % label
    with _ENGINE_LOCK:
        if engine_running(engine, host):
            return True, '%s is already on' % label
        if _port_open(port):
            return False, ('port %d is already used by another program. Close '
                           'it or change Host.' % port)
        try:
            return _engine_start(engine, host, port, label, num_ctx, prefer)
        except OSError as e:
            dbg_exc('engine start failed', cat='ai', engine=engine)
            return False, str(e)


def _engine_start(engine, host, port, label, num_ctx, prefer):
    program = _find_program({'ollama': 'ollama', 'llamacpp': 'llama-server',
                             'strata': 'strata'}[engine])
    if not program:
        return False, '%s is not installed. Run install.sh.' % label
    proc = log = None
    if engine == 'ollama':
        if _ollama_service():
            ok, msg = _systemctl('start')
            if not ok:
                return False, msg
        else:
            proc, log = _spawn(engine, [program, 'serve'],
                               {'OLLAMA_HOST': '127.0.0.1:%d' % port})
    else:
        models = local_gguf_models()
        if not models:
            return False, ('%s has no model yet: use Install model first.'
                           % label)
        if engine == 'llamacpp':
            proc, log = _spawn(engine, [
                program, '--host', '127.0.0.1', '--port', str(port),
                '--models-preset', str(write_llama_preset(models, num_ctx)),
                '--models-max', '1'])
        else:
            # Serves in the background and returns; the first start also
            # downloads its engine, so it can take long.
            code, out = _run_quiet([
                program, 'launch', '--model-path',
                str(_strata_pick(models, prefer)), '--context', str(int(num_ctx)),
                '--port', str(port), '--no-tui', '--yes'], 3600)
            if code not in (0, 6):           # 6 = the model is still loading
                return False, out[-800:] or 'strata launch failed'
            if not _wait(lambda: engine_running(engine, host), 600):
                return False, out[-800:] or 'Strata did not start'
            return True, 'Strata is on'
    _wait(lambda: engine_running(engine, host)
          or (proc is not None and proc.poll() is not None), 30)
    if engine_running(engine, host):
        return True, '%s is on' % label
    tail = ''
    if log is not None:
        tail = '\n\n' + log.read_text(errors='replace')[-600:].strip()
    return False, '%s was started but does not answer at %s.%s' % (
        label, host, tail)


def engine_stop(engine, host):
    """Turn `engine` off at `host` (nothing to do when it isn't running there).
    Returns (ok, message)."""
    label = engine_label(engine)
    port = engine_local_port(host)
    if port is None:
        return False, 'Host is not on this machine: stop %s there.' % label
    with _ENGINE_LOCK:
        if not engine_running(engine, host):
            return True, '%s is off' % label
        word = {'ollama': 'ollama', 'llamacpp': 'llama-server',
                'strata': 'strata'}[engine]
        if engine == 'ollama' and _ollama_service() and _run_quiet(
                ['systemctl', 'is-active', '--quiet', 'ollama.service'],
                10)[0] == 0:
            ok, msg = _systemctl('stop')
            if not ok:
                return False, msg
        elif engine == 'strata' and _find_program('strata'):
            _run_quiet([_find_program('strata'), 'launch', '--stop'], 120)
        if engine_running(engine, host):
            for pid in _listener_pids(port, word):
                try:
                    os.kill(pid, _signal.SIGTERM)
                except OSError:
                    pass
        if _wait(lambda: not engine_running(engine, host), 15):
            return True, '%s is off' % label
        return False, ('%s still answers at %s: it was not started by this '
                       'user, or another program is there.' % (label, host))


def engine_reload(engine, host, num_ctx=8192):
    """After a download: restart a llama-server that MitMagick started, so it
    lists the new model. Returns True if it was restarted."""
    port = engine_local_port(host)
    if engine != 'llamacpp' or port is None:
        return False
    with _ENGINE_LOCK:
        if not any(_LLAMA_PRESET in _cmdline(p)
                   for p in _listener_pids(port, 'llama-server')):
            return False
        return engine_stop(engine, host)[0] \
            and engine_start(engine, host, num_ctx)[0]


def other_engines(settings):
    """[(engine, Host)] on this machine that should be off with these settings:
    all but the selected engine, or every one with Claude."""
    keep = None if settings.get('ai_provider') == 'claude' \
        else settings.get('ollama_engine') or 'ollama'
    return [(k, h) for k, h in engine_hosts(settings).items()
            if k != keep and engine_local_port(h) is not None]


def stop_engines(engines):
    """Turn off each (engine, Host) that is running → (ok, message)."""
    off, failed = [], []
    for engine, host in engines:
        if engine_running(engine, host):
            ok, msg = engine_stop(engine, host)
            (off if ok else failed).append(msg)
    return not failed, '\n\n'.join(failed or off)


def test_engine(engine, host):
    """Ask the engine at `host` for its models → (Test Connection record, error
    detail)."""
    detail = ''
    try:
        if engine == 'ollama':
            r = requests.get(host + '/api/tags', timeout=6)
            r.raise_for_status()
            models = sorted(m.get('name', '') for m in
                            r.json().get('models', []) if m.get('name'))
        elif is_ollama_server(host):
            # Ollama also answers /v1/models: its models are not this engine's.
            return {'host': host, 'engine': engine, 'ok': False, 'models': [],
                    'msg': '✗  Host is an Ollama server, not %s — set Host to '
                    'the %s server' % ((engine_label(engine),) * 2)}, ''
        else:
            models = openai_list_models(host)
        return {'host': host, 'engine': engine, 'ok': True, 'models': models,
                'msg': '●  Connected — %d model(s)' % len(models)}, ''
    except Exception as e:
        detail = str(e)
    return {'host': host, 'engine': engine, 'ok': False, 'models': [],
            'msg': '✗  Could not connect'}, detail


def forget_engine_test(engines):
    """An engine that was turned off no longer counts as connected (UI thread)."""
    rec = AI_TESTED.get('ollama')
    if rec and rec.get('engine', 'ollama') in engines:
        mark_ai_tested('ollama', None)


def run_engine_work(window, work, done=None):
    """Run `work()` → (ok, message) on a worker thread, then `done(ok)` on the UI
    thread and, if it failed, an error box. `window` must outlive the work: pass
    the main window, not a popup that may be closed meanwhile."""
    inbox = UiInbox.of(window)

    def end(ok, msg):
        if done is not None:
            done(ok)
        if not ok:
            messagebox.showerror('AI engine', msg, parent=window)

    def worker():
        try:
            ok, msg = work()
        except Exception as e:
            dbg_exc('engine work failed', cat='ai')
            ok, msg = False, str(e)
        if msg:
            log_event('%s AI engine: %s' % ('✔' if ok else '✖', msg))
        inbox.post(lambda: end(ok, msg))

    threading.Thread(target=worker, daemon=True).start()
