#!/usr/bin/env python3
"""Build MitMagick's PortSwigger data: cheat-sheet payload lists + a knowledge
base of every Web Security Academy lab.

Outputs (committed in the repo, so an install on another PC ships them):

    portswigger/cheat-sheets/<sheet>-<category>.txt
        Payloads only, one per line, no comments or descriptions:
          xss-*.txt   the Cross-site scripting cheat sheet (every section; the
                      event-handler section from its data file, one vector per
                      tag+event)
          sqli-*.txt  the SQL injection cheat sheet, one file per database
          url-validation-bypass-*.txt
                      the URL validation bypass cheat sheet (SSRF / CORS /
                      open redirect), one file per payload group; the
                      <allowed> / <attacker> placeholders are kept as-is
    portswigger/portswigger_kb.json
        Knowledge base in the flat KnowledgeBase shape (modules > sections):
        one module per Academy topic, one section per lab (title, description,
        solution), plus a "PortSwigger cheat sheets" module whose sections hold
        the payloads above. Loaded by aiclient.KnowledgeBase as the Wizard's
        knowledge base and searched per question.

build-attack-wordlists.py copies the cheat-sheet lists into the Places
wordlists (prefix PS-); run it with --reindex after this script.

All pages are public (no login). Requests are paced (--delay, default 1 s) and
cached under --cache (default ~/.cache/mitmagick-portswigger), so a re-run only
re-parses. Content (c) PortSwigger Ltd — bundled for local, personal use.

    python3 build-portswigger-data.py            # fetch (cached) + build
    python3 build-portswigger-data.py --refresh  # ignore the cache
"""
import argparse
import hashlib
import html
import json
import os
import re
import shutil
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, 'portswigger')
SHEETS = os.path.join(OUT, 'cheat-sheets')
KB_FILE = os.path.join(OUT, 'portswigger_kb.json')
BASE = 'https://portswigger.net'
UA = 'Mozilla/5.0 (X11; Linux x86_64) MitMagick-KB-builder'

XSS_PAGE = BASE + '/web-security/cross-site-scripting/cheat-sheet'
XSS_DATA = BASE + '/web-security/cross-site-scripting/cheat-sheet-data.js'
SQLI_PAGE = BASE + '/web-security/sql-injection/cheat-sheet'
URL_APP = 'https://cheat-sheets.portswigger.net/'
SITEMAP = BASE + '/sitemap.xml'

# Academy topic slug -> display name (others: title-cased slug).
TOPIC_NAMES = {
    'sql-injection': 'SQL injection', 'nosql-injection': 'NoSQL injection',
    'cross-site-scripting': 'Cross-site scripting (XSS)',
    'csrf': 'Cross-site request forgery (CSRF)', 'cors': 'CORS',
    'xxe': 'XML external entity (XXE) injection', 'ssrf': 'Server-side request forgery (SSRF)',
    'request-smuggling': 'HTTP request smuggling', 'os-command-injection': 'OS command injection',
    'server-side-template-injection': 'Server-side template injection (SSTI)',
    'file-path-traversal': 'Path traversal', 'access-control': 'Access control',
    'authentication': 'Authentication', 'websockets': 'WebSockets',
    'web-cache-poisoning': 'Web cache poisoning', 'web-cache-deception': 'Web cache deception',
    'deserialization': 'Insecure deserialization', 'information-disclosure': 'Information disclosure',
    'logic-flaws': 'Business logic vulnerabilities', 'host-header': 'HTTP Host header attacks',
    'oauth': 'OAuth authentication', 'jwt': 'JWT attacks', 'dom-based': 'DOM-based vulnerabilities',
    'clickjacking': 'Clickjacking', 'prototype-pollution': 'Prototype pollution',
    'graphql': 'GraphQL API vulnerabilities', 'race-conditions': 'Race conditions',
    'llm-attacks': 'Web LLM attacks', 'api-testing': 'API testing',
    'file-upload': 'File upload vulnerabilities', 'essential-skills': 'Essential skills',
}


# ── fetching ────────────────────────────────────────────────────────────────
class Fetcher:
    def __init__(self, cache, delay, refresh):
        self.cache, self.delay, self.refresh = cache, delay, refresh
        self._last = 0.0
        os.makedirs(cache, exist_ok=True)

    def get(self, url):
        key = hashlib.sha1(url.encode()).hexdigest()
        path = os.path.join(self.cache, key)
        if not self.refresh and os.path.exists(path):
            with open(path, encoding='utf-8') as f:
                return f.read()
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(url, headers={'User-Agent': UA})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    text = r.read().decode('utf-8', 'replace')
                break
            except Exception as e:          # transient: back off and retry
                if attempt == 2:
                    raise RuntimeError('%s: %s' % (url, e))
                time.sleep(3 * (attempt + 1))
        self._last = time.time()
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        return text


# ── helpers ─────────────────────────────────────────────────────────────────
def slug(s):
    return re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')


def one_line(code):
    """A payload on one line: HTML-unescaped, inner newlines/indent folded."""
    code = html.unescape(re.sub(r'<[^>]+>', '', code))
    return re.sub(r'\s*\n\s*', ' ', code).strip()


def dedup(lines):
    seen, out = set(), []
    for ln in lines:
        if ln and ln not in seen:
            seen.add(ln)
            out.append(ln)
    return out


SKIPPED = []      # (reason, payload) a one-per-line list cannot hold


def unstorable(p):
    """Why payload `p` cannot sit in a one-per-line UTF-8 list ('' when it
    can): a lone UTF-16 surrogate (no UTF-8 file can hold it, e.g. the
    URL-splitting '<attacker>\\uD83C<allowed>'), or a raw carriage return
    (text-mode readers — the Fuzzer's wordlist loader included — turn it into
    a line break, splitting the payload in two). An altered copy would not be
    the upstream payload, so these are skipped and reported instead."""
    if re.search('[\ud800-\udfff]', p):
        return 'lone surrogate, not storable in UTF-8'
    if '\r' in p:
        return 'raw carriage return, read as a line break'
    return ''


def storable(p):
    why = unstorable(p)
    if why:
        SKIPPED.append((why, p.encode('unicode_escape').decode('ascii')))
    return not why


def write_list(relpath, lines):
    """Write a payload list at `relpath` under SHEETS (its folder is created);
    returns how many storable payloads were written."""
    lines = [ln for ln in dedup(lines) if storable(ln)]
    if not lines:
        return 0
    path = os.path.join(SHEETS, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    return len(lines)


def js_unescape(s):
    """A JS double-quoted string body -> text (\\xNN, \\uNNNN, \\\\, \\")."""
    s = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: '\\u00' + m.group(1), s)
    try:
        return json.loads('"%s"' % s)
    except ValueError:
        return s


# ── cheat sheets ────────────────────────────────────────────────────────────
def build_xss(f):
    """{category: [payloads]} from the XSS cheat sheet."""
    out = {}
    data = f.get(XSS_DATA)
    d = json.loads(data[data.index('{'):data.rindex('}') + 1])
    ev = []
    for _event, v in sorted(d.items()):
        for t in v.get('tags', []):
            ev.append(one_line(t.get('code', '')))
    out['event-handlers'] = ev
    page = f.get(XSS_PAGE)
    heads = list(re.finditer(r'<h2[^>]*id="([^"]+)"[^>]*>(.*?)</h2>', page, re.S))
    for i, h in enumerate(heads):
        if h.group(1) == 'event-handlers':
            continue                        # rendered from the data file above
        end = heads[i + 1].start() if i + 1 < len(heads) else len(page)
        codes = re.findall(r'<code[^>]*>(.*?)</code>', page[h.end():end], re.S)
        out.setdefault(slug(re.sub(r'<[^>]+>', '', h.group(2))), []).extend(
            one_line(c) for c in codes)
    return out


def build_sqli(f):
    """{database: [payloads]} from the SQL injection cheat sheet tables."""
    page = f.get(SQLI_PAGE)
    out = {}
    for row in re.finditer(r'<tr>\s*<th>(.*?)</th>\s*<td>(.*?)</td>', page, re.S):
        db = slug(one_line(row.group(1)))
        for code in re.findall(r'<code[^>]*>(.*?)</code>', row.group(2), re.S):
            out.setdefault(db, []).append(one_line(code))
    return out


def build_url_bypass(f):
    """{group: [payloads]} from the URL validation bypass cheat sheet app
    (payload = prefix + payload + suffix; placeholders kept)."""
    app = f.get(URL_APP)
    m = re.search(r'src="(/index-[^"]+\.js)"', app)
    if not m:
        raise RuntimeError('URL validation bypass cheat sheet: bundle not found')
    js = f.get(URL_APP.rstrip('/') + m.group(1))
    groups = [(g.start(), js_unescape(g.group(1)))
              for g in re.finditer(r'\{name:"((?:\\.|[^"\\])*)",payloads:\[', js)]
    out = {}

    def field(obj, name):
        fm = re.search(r'(?:[{,])%s:"((?:\\.|[^"\\])*)"' % name, obj)
        return js_unescape(fm.group(1)) if fm else ''
    for pm in re.finditer(r'\{[^{}]*payload:"(?:\\.|[^"\\])*"[^{}]*\}', js):
        obj = pm.group(0)
        group = next((n for pos, n in reversed(groups) if pos < pm.start()),
                     'other')
        p = field(obj, 'prefix') + field(obj, 'payload') + field(obj, 'suffix')
        if p.strip() and '\n' not in p:
            out.setdefault(slug(group) or 'other', []).append(p)
    return out


# ── labs ────────────────────────────────────────────────────────────────────
def html_to_text(frag):
    """Readable markdown-ish text from a lab fragment: paragraphs, numbered /
    bulleted lists, `code`, code blocks."""
    s = re.sub(r'(?is)<(script|style|svg)[^>]*>.*?</\1>', '', frag)
    blocks = []

    def keep_block(m):
        # Code blocks keep their line breaks: parked behind a placeholder
        # while the rest of the HTML has its whitespace folded.
        blocks.append(html.unescape(re.sub(r'<[^>]+>', '', m.group(1))).strip())
        return '\x00%d\x00' % (len(blocks) - 1)
    s = re.sub(r'(?is)<code class="code-scrollable"[^>]*>(.*?)</code>',
               keep_block, s)
    s = re.sub(r'(?is)<pre[^>]*>(.*?)</pre>', keep_block, s)
    s = re.sub(r'\s+', ' ', s)
    s = re.sub(r'(?is)<code[^>]*>(.*?)</code>',
               lambda m: '`%s`' % one_line(m.group(1)), s)
    s = re.sub(r'(?is)<li[^>]*>', '\n- ', s)
    s = re.sub(r'(?is)</(p|div|ol|ul|h\d|details|summary)>', '\n', s)
    s = re.sub(r'(?is)<br\s*/?>', '\n', s)
    s = html.unescape(re.sub(r'<[^>]+>', '', s))
    s = re.sub(r'\x00(\d+)\x00',
               lambda m: '\n```\n%s\n```\n' % blocks[int(m.group(1))], s)
    lines = [re.sub(r'[ \t]+', ' ', ln).strip() for ln in s.split('\n')]
    out, blank = [], False
    for ln in lines:
        if not ln:
            blank = True
            continue
        if blank and out:
            out.append('')
        out.append(ln)
        blank = False
    return '\n'.join(out).strip()


def parse_lab(page, url):
    t = re.search(r'<h1[^>]*>(.*?)</h1>', page, re.S)
    title = one_line(t.group(1)) if t else url.rsplit('/', 1)[-1]
    title = re.sub(r'^Lab:\s*', '', title)
    body_start = t.end() if t else 0
    stop = page.find('Community solutions', body_start)
    seg = page[body_start:stop if stop != -1 else len(page)]
    first_sol = seg.find('<div class="component-solution')
    desc = html_to_text(seg[:first_sol] if first_sol != -1 else seg)
    hints, solutions = [], []
    for box in re.finditer(
            r'(?s)<summary>(.*?)</summary>\s*<div class="content">(.*?)</details>',
            seg):
        label = one_line(box.group(1))
        text = html_to_text(box.group(2))
        if 'solution' in label.lower():
            # 'Solution', or several ('Manual solution', 'DOM Invader
            # solution'); 'Community solutions' are only video links.
            if not label.lower().startswith('community') and text:
                solutions.append((label, text))
        elif text:
            hints.append('%s: %s' % (label or 'Hint', text))
    parts = [desc] + hints
    for label, text in solutions:
        parts.append(('Solution:\n' if label.lower() == 'solution' else
                      'Solution (%s):\n' % label) + text)
    if not solutions:
        parts.append('Solution: PortSwigger has not published one for this lab.')
    return title, '\n\n'.join(p for p in parts if p)


def lab_urls(f):
    sm = f.get(SITEMAP)
    urls = sorted(set(re.findall(
        r'<loc>(https://portswigger\.net/web-security/[^<]*/lab-[^<]*)</loc>', sm)))
    return urls


def topic_of(url):
    path = url.split('/web-security/', 1)[1]
    t = path.split('/', 1)[0]
    return TOPIC_NAMES.get(t, t.replace('-', ' ').capitalize())


# ── main ────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--cache', default=os.path.expanduser(
        '~/.cache/mitmagick-portswigger'))
    ap.add_argument('--delay', type=float, default=1.0)
    ap.add_argument('--refresh', action='store_true')
    a = ap.parse_args()
    f = Fetcher(a.cache, a.delay, a.refresh)
    shutil.rmtree(SHEETS, ignore_errors=True)   # fresh per-type subfolders
    os.makedirs(SHEETS, exist_ok=True)

    # (sheet slug = subfolder = filename prefix, list name, cheat-sheet title,
    # builder). The payload lists feed the Wizard knowledge base and the PS-
    # copies in the attack wordlists; the Tips "Cheat sheets" section is now a
    # separate, curated set (build-cheat-sheets.py), not these raw dumps.
    sheet_defs = [('xss', 'XSS', 'Cross-site scripting (XSS) cheat sheet',
                   build_xss),
                  ('sqli', 'SQLi', 'SQL injection cheat sheet', build_sqli),
                  ('url-validation-bypass', 'URL validation bypass',
                   'URL validation bypass cheat sheet', build_url_bypass)]
    sheet_sections, index, total = [], [], 0
    for slug, place, title, builder in sheet_defs:
        cats = builder(f)
        n_files = 0
        for cat, lines in sorted(cats.items()):
            name = '%s-%s.txt' % (slug, cat)
            n = write_list(os.path.join(slug, name), lines)
            if n:
                total += n
                n_files += 1
                sheet_sections.append({
                    'section': name[:-4], 'title': '%s — %s' % (
                        title, cat.replace('-', ' ')),
                    'content': 'Payloads (one per line):\n\n' +
                               '\n'.join(ln for ln in dedup(lines)
                                         if not unstorable(ln))})
        index.append({'slug': slug, 'name': place, 'title': title,
                      'files': n_files})
        print('%-45s %d files' % (title, n_files))
    # index.json: a manifest of the per-type subfolders (slug/name/count).
    with open(os.path.join(SHEETS, 'index.json'), 'w', encoding='utf-8') as fh:
        json.dump({'category': 'Cheat sheets', 'types': index}, fh, indent=2)
        fh.write('\n')
    print('cheat-sheet payloads: %d' % total)
    for why, p in sorted(set(SKIPPED)):
        print('  skipped (%s): %s' % (why, p))

    urls = lab_urls(f)
    print('labs in sitemap: %d' % len(urls))
    modules = {}
    for i, url in enumerate(urls, 1):
        try:
            title, content = parse_lab(f.get(url), url)
        except RuntimeError as e:
            print('  ! skipped %s' % e, file=sys.stderr)
            continue
        modules.setdefault(topic_of(url), []).append(
            {'section': url.rsplit('/', 1)[-1], 'title': title,
             'url': url, 'content': content})
        if i % 25 == 0:
            print('  labs: %d/%d' % (i, len(urls)))

    kb = {'metadata': {
              'source': 'PortSwigger Web Security Academy',
              'retrieved': time.strftime('%Y-%m-%d'),
              'note': 'Content (c) PortSwigger Ltd. Bundled for local, personal use.',
              'labs': sum(len(v) for v in modules.values()),
              'cheat_sheet_payloads': total},
          'modules': [{'module': 'Labs — ' + m, 'sections': secs}
                      for m, secs in sorted(modules.items())]
                     + [{'module': 'PortSwigger cheat sheets',
                         'sections': sheet_sections}]}
    with open(KB_FILE, 'w', encoding='utf-8') as fh:
        json.dump(kb, fh, ensure_ascii=False, indent=1)
        fh.write('\n')
    print('knowledge base: %s (%d labs in %d topics, %.1f MB)' % (
        os.path.relpath(KB_FILE, ROOT), kb['metadata']['labs'], len(modules),
        os.path.getsize(KB_FILE) / 1e6))


if __name__ == '__main__':
    main()
