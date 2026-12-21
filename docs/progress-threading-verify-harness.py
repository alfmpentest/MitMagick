"""Verify the threaded import/export ops: real Tk root + real ProgressPopup,
minimal app with stub panels, queue pumped like _drain_ui_queue. No internet.
Run: xvfb-run -a /usr/bin/python3 verify_progress.py
"""
import sys, os, json, time, queue, threading, tempfile
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m
tk = m.tk

PASS, FAIL = [], []
def check(n, c, d=''):
    (PASS if c else FAIL).append(n); print(('PASS ' if c else 'FAIL ')+n+((' — '+d) if d else ''))

root = tk.Tk(); root.withdraw()

class GraphStub:
    def __init__(self): self.nodes = {}; self.active_host = 'h'; self._added = []
    def clear(self): self.nodes = {}; self._added = []
    def add_node(self, n):
        self.nodes[getattr(n, 'url', id(n))] = n; self._added.append(n)
    def ensure_graph(self, u): pass
    def all_graphs(self): return {'h': list(self.nodes.values())}

class PanelStub:
    def __init__(self): self.history = []; self._history_win = None

class ProxyStub:
    def __init__(self): self.hs = {}
    def record_ws_handshake(self, url, headers): self.hs[url] = dict(headers)
    def ws_handshake(self, url): return dict(self.hs.get(url, {}))

def make_app():
    a = m.app.__new__(m.app)
    a.root = root
    a._ui_queue = queue.Queue()
    a.ui_call = a._ui_queue.put
    a._shutting_down = False
    a.graph_panel = GraphStub()
    a.proxy_panel = PanelStub()
    a.proxy = ProxyStub()
    a.session = None
    a._statuses = []
    a._status = lambda msg: a._statuses.append(msg)
    a._har_graph_add = lambda node: a.graph_panel.add_node(node)
    return a

def pump_until(app, cond, timeout=10.0):
    """Drain the app's ui queue + service Tk, like _drain_ui_queue, until cond()."""
    end = time.time() + timeout
    while time.time() < end:
        while True:
            try: fn = app._ui_queue.get_nowait()
            except queue.Empty: break
            try: fn()
            except Exception as e: print('  ui cb error:', e)
        try: root.update()
        except Exception: pass
        if cond(): return True
        time.sleep(0.01)
    return False

# ── Build a HAR file to import (via build_har so it round-trips) ──
recs = []
recs.append({'method':'GET','url':'http://x/','status':200,'reason':'OK',
             'req_headers':{'Host':'x'},'resp_headers':{'Content-Type':'text/html'},
             'req_head':'GET / HTTP/1.1','resp_head':'HTTP/1.1 200 OK',
             'req_body':'','resp_body':'<h1>hi</h1>','tags':[],'note':'','flag':''})
for i in range(120):
    recs.append({'method':'GET','url':f'http://x/p{i}','status':200,'reason':'OK',
                 'req_headers':{'Host':'x'},'resp_headers':{},'req_head':f'GET /p{i} HTTP/1.1',
                 'resp_head':'HTTP/1.1 200 OK','req_body':'','resp_body':'ok','tags':[],'note':'','flag':''})
tmpdir = tempfile.mkdtemp()
har_path = os.path.join(tmpdir, 'in.har')
with open(har_path, 'w') as f:
    json.dump(m.build_har(recs), f)

# ── TEST 1: import_har threads, applies all records, finishes ──
a = make_app()
a.import_har(path=har_path)
ok = pump_until(a, lambda: any('Imported 121' in x for x in a._statuses), 10)
check('import_har: all records applied to history', len(a.proxy_panel.history) == 121,
      f'{len(a.proxy_panel.history)}')
check('import_har: graph nodes added', len(a.graph_panel._added) >= 121,
      f'{len(a.graph_panel._added)}')
check('import_har: status set', any('Imported 121' in s for s in a._statuses),
      str(a._statuses[-1:]))

# ── TEST 2: export_har threads, writes a valid HAR ──
a2 = make_app()
a2.proxy_panel.history = list(recs)
out_path = os.path.join(tmpdir, 'out.har')
a2.export_har(path=out_path)
ok = pump_until(a2, lambda: os.path.exists(out_path) and any('Exported' in x for x in a2._statuses), 10)
check('export_har: file written', os.path.exists(out_path))
if os.path.exists(out_path):
    with open(out_path) as f: har = json.load(f)
    back = m.parse_har(har)
    check('export_har: round-trips all 121 records', len(back) == 121, f'{len(back)}')

# ── TEST 3: import of a BAD file → p.fail (no crash, no records) ──
bad = os.path.join(tmpdir, 'bad.har'); open(bad,'w').write('{ not json')
a3 = make_app()
a3.import_har(path=bad)
# worker hits json/parse error → ui_call(p.fail); pump a bit
pump_until(a3, lambda: False, 1.5)
check('import_har: bad file does not crash / applies nothing', len(a3.proxy_panel.history) == 0)

# ── TEST 4: _ui_sync aborts on shutdown (never hangs) ──
a4 = make_app()
res = {}
def worker():
    try:
        a4._ui_sync(lambda: 1, popup=None, timeout=5)   # never pumped → must bail
        res['r'] = 'returned'
    except m._ProgressAborted:
        res['r'] = 'aborted'
    except Exception as e:
        res['r'] = f'err:{e}'
a4._shutting_down = True              # force the bail path
t = threading.Thread(target=worker, daemon=True); t.start(); t.join(3)
check('_ui_sync bails on shutdown (no hang)', res.get('r') == 'aborted', str(res))

# ── TEST 5: _ui_sync returns the callback result when pumped ──
a5 = make_app()
res2 = {}
def worker2():
    try: res2['r'] = a5._ui_sync(lambda: 42, popup=None, timeout=5)
    except Exception as e: res2['r'] = f'err:{e}'
t2 = threading.Thread(target=worker2, daemon=True); t2.start()
pump_until(a5, lambda: 'r' in res2, 3); t2.join(1)
check('_ui_sync returns callback result when pumped', res2.get('r') == 42, str(res2))

print(f'\n{len(PASS)} passed, {len(FAIL)} failed')
try: root.destroy()
except Exception: pass
sys.exit(1 if FAIL else 0)
