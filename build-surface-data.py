#!/usr/bin/env python3
"""Build mitmagick_surface_data.json — the bundled data the Possible Attack
Surface rules (mitmagick/surface.py) read:

  • gitleaks   — secret / token formats (github.com/gitleaks/gitleaks,
                 config/gitleaks.toml, MIT)
  • retire     — JavaScript libraries with known vulnerabilities
                 (github.com/RetireJS/retire.js, repository/jsrepository-v4.json,
                 Apache-2.0)

Usage:
  ./build-surface-data.py                 # download both from upstream
  ./build-surface-data.py --from-dir DIR  # use DIR/gitleaks.toml + DIR/retire.json

Only what the rules use is kept: each gitleaks rule's id, description, regex,
keywords, entropy, secret group and allowlist; each retire.js library's uri /
filename / filecontent extractors and its vulnerability ranges. Regexes Python
can't compile are dropped and counted."""
import argparse
import datetime
import json
import pathlib
import re
import sys
import tomllib
import urllib.request
import warnings

GITLEAKS_URL = ('https://raw.githubusercontent.com/gitleaks/gitleaks/master/'
                'config/gitleaks.toml')
RETIRE_URL = ('https://raw.githubusercontent.com/RetireJS/retire.js/master/'
              'repository/jsrepository-v4.json')
OUT = pathlib.Path(__file__).resolve().parent / 'mitmagick_surface_data.json'
VERSION = '§§version§§'


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'mitmagick-build'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def py_regex(rx):
    """Go RE2 → Python: the few syntax differences gitleaks uses."""
    rx = rx.replace('(?-i:', '(?:')          # Python can't scope-off flags this way
    rx = re.sub(r'(?<!\\)\\z', r'\\Z', rx)       # RE2 end-of-text \z → \Z
    # A flag group not at the very start applies (in RE2) from there on;
    # Python only allows that at the start, so scope it: X(?i)Y → X(?i:Y).
    while True:
        m = next((m for m in re.finditer(r'\(\?([imsx]+)\)', rx)
                  if m.start() > 0), None)
        if m is None:
            return rx
        rx = rx[:m.start()] + '(?%s:' % m.group(1) + rx[m.end():] + ')'


def build_gitleaks(raw):
    conf = tomllib.loads(raw.decode('utf-8'))
    rules, dropped = [], []
    for r in conf.get('rules', []):
        if not r.get('regex'):
            continue                          # path-only rules: not for bodies
        rx = py_regex(r['regex'])
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', FutureWarning)
                re.compile(rx)
        except re.error as e:
            dropped.append((r.get('id'), str(e)))
            continue
        allow_rx, stop = [], []
        for al in r.get('allowlists', []) + ([r['allowlist']] if r.get('allowlist')
                                             else []):
            for a in al.get('regexes', []):
                try:
                    re.compile(py_regex(a))
                    allow_rx.append(py_regex(a))
                except re.error:
                    pass
            stop += al.get('stopwords', [])
        rules.append({'id': r['id'], 'description': r.get('description', ''),
                      'regex': rx, 'keywords': [k.lower() for k in
                                                r.get('keywords', [])],
                      'entropy': r.get('entropy'),
                      'secretGroup': r.get('secretGroup'),
                      'allow': allow_rx, 'stopwords': stop})
    return rules, dropped


def build_retire(raw):
    repo = json.loads(raw.decode('utf-8'))
    libs, dropped = {}, []
    for name, lib in repo.items():
        if name == 'retire-example':
            continue
        ext = lib.get('extractors') or {}
        keep = {}
        for kind in ('uri', 'filename', 'filecontent'):
            pats = []
            for p in ext.get(kind, []):
                rx = p.replace(VERSION, '[0-9][0-9a-z._\\-]*')
                try:
                    re.compile(rx)
                    pats.append(p)
                except re.error:
                    dropped.append((name, kind))
            if pats:
                keep[kind] = pats
        vulns = []
        for v in lib.get('vulnerabilities', []):
            ids = v.get('identifiers') or {}
            vulns.append({'below': v.get('below'), 'atOrAbove': v.get('atOrAbove'),
                          'severity': v.get('severity', 'medium'),
                          'summary': ids.get('summary', ''),
                          'cve': ids.get('CVE', [])})
        if keep and vulns:
            libs[name] = {'extractors': keep, 'vulnerabilities': vulns}
    return libs, dropped


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--from-dir', help='read gitleaks.toml + retire.json here')
    a = ap.parse_args()
    if a.from_dir:
        d = pathlib.Path(a.from_dir)
        gl, rt = (d / 'gitleaks.toml').read_bytes(), (d / 'retire.json').read_bytes()
    else:
        gl, rt = fetch(GITLEAKS_URL), fetch(RETIRE_URL)
    rules, gdrop = build_gitleaks(gl)
    libs, rdrop = build_retire(rt)
    data = {'built': datetime.date.today().isoformat(),
            'sources': {'gitleaks': GITLEAKS_URL, 'retire': RETIRE_URL},
            'gitleaks': rules, 'retire': libs}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':')),
                   encoding='utf-8')
    print(f'{OUT.name}: {len(rules)} gitleaks rules ({len(gdrop)} dropped), '
          f'{len(libs)} retire.js libraries ({len(rdrop)} extractors dropped), '
          f'{OUT.stat().st_size // 1024} KB')
    for rid, err in gdrop:
        print(f'  dropped gitleaks {rid}: {err}', file=sys.stderr)


if __name__ == '__main__':
    main()
