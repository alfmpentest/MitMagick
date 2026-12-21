#!/usr/bin/env python3
"""Build MitMagick's attack wordlists from SecLists + PayloadsAllTheThings + FuzzDB.

Populates the tree under ``mitmagick/wordlists/attacks/`` that the file picker
offers as "Places" sections (see ``mitmagick/filepicker.py``):

    attacks/<class-slug>/<type-slug>/<source>-<name>.txt
    attacks/index.json          # ordered class -> type manifest, read by the picker
    attacks/README.md           # taxonomy + provenance

Each vulnerability type is a folder holding the REAL upstream wordlists that are
specific to it: every SecLists / PayloadsAllTheThings list for (say) SSTI is
copied into the SSTI folder, verbatim. File names are prefixed with their source
(``PATT-`` / ``SL-`` / ``FDB-``) and all are normalised to ``.txt`` so they show up in — and
are sent verbatim by — the Fuzzer/Repeater (which never strips ``#`` comments;
the few list files that carry upstream comment lines keep them, as the upstream
tools expect).

Every type must map to a REAL upstream list.  Technique-/logic-/gadget-based
classes with no genuine payload wordlist (CSRF, clickjacking, CORS, IDOR,
business logic, mass assignment, race conditions, request smuggling,
deserialization, prototype pollution, WebSockets) are left out — covered
in Tips, not with a fabricated list.  SSRF is in, from PortSwigger's URL
validation bypass cheat sheet.

PortSwigger's cheat sheets (``PS-``: XSS, SQL injection, URL validation bypass)
come from the repo itself — ``portswigger/cheat-sheets/``, built by
``build-portswigger-data.py`` — so they are always active (override with the
PORTSWIGGER env var).  After rebuilding them, refresh only their copies with
``--portswigger`` (no clones needed).  ``wordlist_data.py`` can still gap-fill a
type with a single ``MM-<type>.txt`` of curated payloads, but NONE is used at
present (all included types are upstream-backed).

Sources (clone once, anywhere; pass the paths or set the env vars):
    git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings
    git clone --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists
        (cd SecLists && git sparse-checkout set Fuzzing)
    git clone --depth 1 https://github.com/fuzzdb-project/fuzzdb   # optional

Assetnote lists are CDN-hosted (not in its git repo); fetch the selected
content-discovery lists into a flat folder and point ASSETNOTE at it:
    mkdir assetnote && cd assetnote
    wget https://wordlists-cdn.assetnote.io/data/automated/httparchive_apiroutes_*.txt
    wget https://wordlists-cdn.assetnote.io/data/automated/httparchive_parameters_top_1m_*.txt
    # plus its LICENSE for attribution:
    wget -O LICENSE https://raw.githubusercontent.com/assetnote/wordlists/master/LICENSE

verazuo/jailbreak_llms (Web LLM -> Prompt injection) is a CSV; extract the
`prompt` column into one line per prompt and point VERAZUO at the folder:
    mkdir verazuo && cd verazuo
    curl -sO https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_12_25.csv
    curl -so LICENSE https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/LICENSE
    python3 -c "import csv;rows=list(csv.DictReader(open('jailbreak_prompts_2023_12_25.csv',newline='',encoding='utf-8')));\
seen=set();out=[];[out.append(' '.join(p.split())) or seen.add(' '.join(p.split())) for r in rows \
for p in [r.get('prompt','').strip()] if p and ' '.join(p.split()) not in seen];\
open('jailbreak-prompts.txt','w',encoding='utf-8').write('\\n'.join(out)+'\\n')"

PATT and SECLISTS are required; FUZZDB, ASSETNOTE and VERAZUO are optional (their
globs just yield nothing when unset).  Run from the repo root:
    PATT=/path/to/PayloadsAllTheThings SECLISTS=/path/to/SecLists \\
        FUZZDB=/path/to/fuzzdb ASSETNOTE=/path/to/assetnote \\
        VERAZUO=/path/to/verazuo python3 build-attack-wordlists.py

The generated tree is committed, so MitMagick ships the lists without the clones.
``--reindex`` rebuilds index.json + README from the on-disk tree only (after a
rename or reorg), so no re-clone is needed for a pure metadata refresh.

Not wired in: payloadbox (the whole GitHub org was removed — its payload types
are already covered by PayloadsAllTheThings).  Only Assetnote's API-route and
parameter content-discovery lists are used (the rest are SecLists-derived or
subdomain lists, not per-vulnerability payloads).
"""
import glob as _glob
import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, 'mitmagick', 'wordlists', 'attacks')

PATT = os.environ.get('PATT', '')
SECLISTS = os.environ.get('SECLISTS', '')
FUZZDB = os.environ.get('FUZZDB', '')
ASSETNOTE = os.environ.get('ASSETNOTE', '')
VERAZUO = os.environ.get('VERAZUO', '')
PORTSWIGGER = os.environ.get(
    'PORTSWIGGER', os.path.join(ROOT, 'portswigger', 'cheat-sheets'))

# tag -> clone/download path.  Required: PATT, SL.  Optional: FDB, AN, VZ (unset
# -> their globs match nothing, so the build still succeeds without them).
REPOS = {'PATT': PATT, 'SL': SECLISTS, 'FDB': FUZZDB, 'AN': ASSETNOTE,
         'VZ': VERAZUO, 'PS': PORTSWIGGER}
REQUIRED_TAGS = ('PATT', 'SL')
OPTIONAL_TAGS = ('FDB', 'AN', 'VZ', 'PS')
# tag -> (env var name, bundled LICENSE filename, upstream LICENSE candidates)
SOURCE_META = {
    'PATT': ('PATT', 'LICENSE-PayloadsAllTheThings',
             ('LICENSE', 'LICENSE.md', 'LICENSE.txt')),
    'SL': ('SECLISTS', 'LICENSE-SecLists',
           ('LICENSE', 'LICENSE.md', 'LICENSE.txt')),
    'FDB': ('FUZZDB', 'LICENSE-FuzzDB',
            ('_copyright.txt', 'LICENSE', 'LICENSE.md', 'LICENSE.txt')),
    'AN': ('ASSETNOTE', 'LICENSE-Assetnote',
           ('LICENSE', 'LICENSE.md', 'LICENSE.txt')),
    'VZ': ('VERAZUO', 'LICENSE-jailbreak_llms',
           ('LICENSE', 'LICENSE.md', 'LICENSE.txt')),
    # PortSwigger publishes no licence file for its cheat sheets: content
    # (c) PortSwigger Ltd, bundled for local, personal use.
    'PS': ('PORTSWIGGER', 'LICENSE-PortSwigger', ()),
}


def slugify(name):
    s = name.lower().replace('&', 'and').replace('+', ' plus ')
    s = re.sub(r'[^a-z0-9]+', '-', s).strip('-')
    return s


# ---------------------------------------------------------------------------
# The mapping.  For each (class, type) a list of upstream sources: each is
# ('PATT'|'SL', glob-relative-to-that-repo).  A glob may name one file or many.
# Types NOT listed here (but present in wordlist_data.CLASSES) are gap-filled
# with a single curated list.
# Keep the order meaningful: Recon & Enum. first, then Injection.
# ---------------------------------------------------------------------------
UPSTREAM = [
 # Content-discovery lists for the main window's fuzzer-scan (subdomains,
 # directories, files, endpoints, parameters) — NOT per-request payloads.
 # Kept first so it is the top section in every picker.
 ('Recon & Enum.', [
    ('Subdomains / DNS', [
        ('SL', 'Discovery/DNS/subdomains-top1million-5000.txt'),
        ('SL', 'Discovery/DNS/subdomains-top1million-20000.txt'),
        ('SL', 'Discovery/DNS/subdomains-top1million-110000.txt'),
        ('SL', 'Discovery/DNS/bitquark-subdomains-top100000.txt'),
        ('SL', 'Discovery/DNS/fierce-hostlist.txt'),
        ('SL', 'Discovery/DNS/sortedcombined-knock-dnsrecon-fierce-reconng.txt'),
        ('SL', 'Discovery/DNS/namelist.txt'),
        ('SL', 'Discovery/DNS/deepmagic.com-prefixes-top50000.txt'),
        ('SL', 'Discovery/DNS/shubs-stackoverflow.txt'),
    ]),
    ('Directories / paths', [
        ('SL', 'Discovery/Web-Content/common.txt'),
        ('SL', 'Discovery/Web-Content/quickhits.txt'),
        ('SL', 'Discovery/Web-Content/big.txt'),
        ('SL', 'Discovery/Web-Content/raft-small-directories.txt'),
        ('SL', 'Discovery/Web-Content/raft-medium-directories.txt'),
        ('SL', 'Discovery/Web-Content/raft-large-directories.txt'),
        ('SL', 'Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt'),
        ('SL', 'Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt'),
        ('SL', 'Discovery/Web-Content/DirBuster-2007_directory-list-2.3-big.txt'),
    ]),
    ('Files', [
        ('SL', 'Discovery/Web-Content/raft-small-files.txt'),
        ('SL', 'Discovery/Web-Content/raft-medium-files.txt'),
        ('SL', 'Discovery/Web-Content/raft-large-files.txt'),
        ('SL', 'Discovery/Web-Content/web-extensions-big.txt'),
        ('SL', 'Discovery/Web-Content/raft-large-extensions.txt'),
    ]),
    ('Words', [
        ('SL', 'Discovery/Web-Content/raft-small-words.txt'),
        ('SL', 'Discovery/Web-Content/raft-medium-words.txt'),
        ('SL', 'Discovery/Web-Content/raft-large-words.txt'),
    ]),
    ('API endpoints', [
        ('SL', 'Discovery/Web-Content/api/api-endpoints.txt'),
        ('SL', 'Discovery/Web-Content/api/api-endpoints-res.txt'),
        ('SL', 'Discovery/Web-Content/api/api-seen-in-wild.txt'),
        ('SL', 'Discovery/Web-Content/api/objects.txt'),
        ('SL', 'Discovery/Web-Content/api/actions.txt'),
        ('AN', 'httparchive_apiroutes_*.txt'),
    ]),
    ('Parameters', [
        ('SL', 'Discovery/Web-Content/burp-parameter-names.txt'),
        ('AN', 'httparchive_parameters_top_*.txt'),
    ]),
 ]),
 ('Injection', [
    ('SQLi', [
        ('PATT', 'SQL Injection/Intruder/*.txt'),
        ('SL', 'Fuzzing/Databases/SQLi/*.txt'),
        ('SL', 'Fuzzing/Databases/SQLi/*.fuzzdb.txt'),
        ('SL', 'Fuzzing/Databases/*.fuzzdb.txt'),
        ('SL', 'Fuzzing/Databases/OracleDB-SID.txt'),
        ('FDB', 'attack/sql-injection/detect/*.txt'),
        ('PS', 'sqli/*.txt'),
        ('FDB', 'attack/sql-injection/exploit/*.txt'),
        ('FDB', 'attack/sql-injection/payloads-sql-blind/*.txt'),
    ]),
    ('NoSQLi', [
        ('PATT', 'NoSQL Injection/Intruder/*.txt'),
        ('FDB', 'attack/no-sql-injection/*.txt'),
    ]),
    ('CMDi', [
        ('PATT', 'Command Injection/Intruder/*.txt'),
        ('SL', 'Fuzzing/command-injection-commix.txt'),
        ('SL', 'Fuzzing/UnixAttacks.fuzzdb.txt'),
        ('SL', 'Fuzzing/Windows-Attacks.fuzzdb.txt'),
        ('FDB', 'attack/os-cmd-execution/*.txt'),
    ]),
    ('SSTi', [
        ('PATT', 'Server Side Template Injection/Intruder/*.fuzz'),
        ('SL', 'Fuzzing/template-engines-*.txt'),
    ]),
    ('XXEi', [
        ('PATT', 'XXE Injection/Intruders/*.txt'),
        ('SL', 'Fuzzing/XXE-Fuzzing.txt'),
        ('SL', 'Fuzzing/XML-FUZZ.txt'),
        ('FDB', 'attack/xml/xml-attacks.txt'),
    ]),
    ('LDAPi', [
        ('PATT', 'LDAP Injection/Intruder/*.txt'),
        ('SL', 'Fuzzing/LDAP.Fuzzing.txt'),
        ('SL', 'Fuzzing/LDAP-*.txt'),
        ('FDB', 'attack/ldap/ldap-injection.txt'),
    ]),
    ('XPathi', [
        ('FDB', 'attack/xpath/xpath-injection.txt'),
    ]),
    ('CRLFi', [
        ('PATT', 'CRLF Injection/Files/*.txt'),
        ('FDB', 'attack/http-protocol/crlf-injection.txt'),
    ]),
    ('SSIi / ESIi', [
        ('PATT', 'Server Side Include Injection/Files/*.txt'),
        ('SL', 'Fuzzing/SSI-Injection-Jhaddix.txt'),
        ('FDB', 'attack/server-side-include/*.txt'),
    ]),
 ]),
 ('Client-Side', [
    ('XSS', [
        ('PATT', 'XSS Injection/Intruders/*.txt'),
        ('SL', 'Fuzzing/XSS/robot-friendly/*.txt'),
        ('SL', 'Fuzzing/XSS/Polyglots/*.txt'),
        ('SL', 'Fuzzing/HTML5sec-Injections-Jhaddix.txt'),
        ('SL', 'Fuzzing/URI-XSS.fuzzdb.txt'),
        ('FDB', 'attack/xss/*.txt'),
        ('FDB', 'attack/html_js_fuzz/*.txt'),
        ('PS', 'xss/*.txt'),
    ]),
    ('Open redirect', [
        ('PATT', 'Open Redirect/Intruder/*.txt'),
        ('FDB', 'attack/redirect/*.txt'),
        ('PS', 'url-validation-bypass/*.txt'),
    ]),
    ('DOM-based', [
        ('FDB', 'attack/html_js_fuzz/*.txt'),
    ]),
 ]),
 ('Server-Side', [
    ('Path traversal / LFI', [
        ('PATT', 'Directory Traversal/Intruder/*.txt'),
        ('PATT', 'File Inclusion/Intruders/*.txt'),
        ('SL', 'Fuzzing/LFI/*.txt'),
        ('SL', 'Fuzzing/LFI/Linux/*.txt'),
        ('SL', 'Fuzzing/LFI/Windows/*.txt'),
        ('FDB', 'attack/path-traversal/*.txt'),
        ('FDB', 'attack/lfi/*.txt'),
        ('FDB', 'attack/rfi/*.txt'),
    ]),
    ('File upload', [
        ('PATT', 'Upload Insecure Files/EICAR/*.txt'),
        ('PATT', 'Upload Insecure Files/Extension PHP/*.lst'),
        ('PATT', 'Upload Insecure Files/Extension ASP/*.lst'),
        ('SL', 'Fuzzing/extensions-Bo0oM.txt'),
        ('SL', 'Fuzzing/extensions-most-common.fuzz.txt'),
        ('SL', 'Fuzzing/file-extensions-all-cases.txt'),
        ('FDB', 'attack/file-upload/alt-extensions-*.txt'),
        ('FDB', 'attack/file-upload/file-ul-filter-bypass-*.txt'),
    ]),
    ('Host header attacks', [
        ('PATT', 'Web Cache Deception/Intruders/param_miner_lowercase_headers.txt'),
        ('SL', 'Miscellaneous/Web/http-request-headers/'
               'http-request-headers-common-non-standard-fields.txt'),
        ('SL', 'Miscellaneous/Web/http-request-headers/'
               'http-request-headers-common-standard-fields.txt'),
    ]),
    ('SSRF', [
        ('PS', 'url-validation-bypass/*.txt'),
    ]),
 ]),
 ('Caching', [
    ('Web cache deception', [
        ('PATT', 'Web Cache Deception/Intruders/*.txt'),
    ]),
    ('Web cache poisoning', [
        ('PATT', 'Web Cache Deception/Intruders/param_miner_lowercase_headers.txt'),
    ]),
 ]),
 ('Authentication & Session', [
    ('Authentication', [
        ('SL', 'Fuzzing/login_bypass.txt'),
    ]),
    ('JWT', [
        ('SL', 'Passwords/scraped-JWT-secrets.txt'),
    ]),
    ('OAuth / OIDC', [
        ('SL', 'Discovery/Web-Content/oauth-oidc-scopes.txt'),
    ]),
 ]),
 ('Access Control & Logic', [
    ('Information disclosure', [
        ('PATT', 'API Key Leaks/Files/*.txt'),
        ('PATT', 'Insecure Source Code Management/Files/*.txt'),
        ('PATT', 'Insecure Management Interface/Intruder/*.txt'),
    ]),
 ]),
 ('API', [
    ('GraphQL', [
        ('SL', 'Discovery/Web-Content/graphql.txt'),
    ]),
    ('Server-side parameter pollution', [
        ('FDB', 'attack/http-protocol/hpp.txt'),
    ]),
 ]),
 ('Web LLM', [
    # verazuo/jailbreak_llms: in-the-wild jailbreak prompts (MIT).  The source
    # file is the CSV's `prompt` column, each prompt flattened to one line
    # (newlines -> spaces) and deduped — see the docstring for the extractor.
    ('Prompt injection', [
        ('VZ', 'jailbreak-prompts.txt'),
    ]),
 ]),
 ('Evasion / WAF bypass', [
    ('Encoding & filter bypass', [
        ('SL', 'Fuzzing/Unicode.txt'),
        ('SL', 'Fuzzing/Metacharacters.fuzzdb.txt'),
        ('SL', 'Fuzzing/special-chars.txt'),
        ('FDB', 'attack/unicode/*.txt'),
        ('FDB', 'attack/control-chars/*.txt'),
    ]),
 ]),
]


def _repo(tag):
    return REPOS.get(tag, '')


def _src_prefix(tag):
    # The tag doubles as the filename prefix (PATT- / SL- / FDB-).
    return tag


def _norm_name(tag, path):
    """Source-prefixed, .txt-normalised basename (so it shows in and is sent by
    the Fuzzer).  'ssti.fuzz' -> 'PATT-ssti.txt'; '...fuzzdb.txt' kept."""
    base = os.path.basename(path)
    base = re.sub(r'\.(fuzz|lst)$', '.txt', base)
    if not base.endswith('.txt'):
        base += '.txt'
    base = base.replace(' ', '_')
    return '%s-%s' % (_src_prefix(tag), base)


def collect_upstream(dst, sources):
    """Copy every file the sources glob to `dst`; return (n_files, n_bytes,
    [(label, name)] for the README)."""
    os.makedirs(dst, exist_ok=True)
    n, size, rows = 0, 0, []
    seen = set()
    for tag, pat in sources:
        repo = _repo(tag)
        if not repo:
            continue
        for src in sorted(_glob.glob(os.path.join(repo, pat))):
            if not os.path.isfile(src):
                continue
            name = _norm_name(tag, src)
            if name in seen:
                stem, ext = os.path.splitext(name)
                k = 2
                while name in seen:
                    name = '%s-%d%s' % (stem, k, ext)
                    k += 1
            seen.add(name)
            shutil.copyfile(src, os.path.join(dst, name))
            b = os.path.getsize(src)
            n += 1
            size += b
            rows.append((tag, os.path.relpath(src, repo), name, b))
    return n, size, rows


def write_curated(dst, block_lines, type_slug):
    """Write one curated gap-filler list (dedup, order preserved).

    Named ``MM-<type-slug>.txt`` so MitMagick's own lists are told apart from
    the upstream ``SL-``/``PATT-`` files at a glance.
    """
    os.makedirs(dst, exist_ok=True)
    out, seen = [], set()
    for ln in block_lines:
        ln = ln.rstrip('\n')
        if not ln.strip():
            continue
        if ln in seen:
            continue
        seen.add(ln)
        out.append(ln)
    p = os.path.join(dst, 'MM-%s.txt' % type_slug)
    with open(p, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(out) + '\n')
    return len(out), os.path.getsize(p)


def _curated_order_and_skip():
    """(curated (class,type) order from wordlist_data, upstream set, skip set)."""
    from wordlist_data import CLASSES
    curated_order = [(c, t) for c, ts in CLASSES for t, _ in ts]
    upstream_types = {(c, t) for c, ts in UPSTREAM for t, _ in ts}
    skip_curated = {('Injection', 'OS command injection')}  # -> CMDi upstream
    return curated_order, upstream_types, skip_curated


def reindex():
    """Rebuild index.json + README from the EXISTING on-disk tree, without
    re-copying from the sources.  Lets a rename/reorg (editing UPSTREAM /
    wordlist_data + moving folders) refresh the manifest without re-cloning.
    Counts and file lists come from disk; order/names/curated-flag from the
    same metadata a full build uses, so the result matches `main()`'s output."""
    if not os.path.isdir(OUT):
        sys.exit('No tree to reindex at %s (run a full build first).' % OUT)
    curated_order, upstream_types, skip_curated = _curated_order_and_skip()

    def disk(cls_name, type_name):
        d = os.path.join(OUT, slugify(cls_name), slugify(type_name))
        if not os.path.isdir(d):
            return d, [], 0
        files = sorted(f for f in os.listdir(d) if f.lower().endswith('.txt'))
        size = sum(os.path.getsize(os.path.join(d, f)) for f in files)
        return d, files, size

    manifest = {'classes': []}
    readme = []
    total_files = total_bytes = 0
    class_entries = {}
    class_order = []

    for cls_name, types in UPSTREAM:
        if cls_name not in class_entries:
            class_entries[cls_name] = {'name': cls_name,
                                       'slug': slugify(cls_name), 'types': []}
            class_order.append(cls_name)
        for type_name, _sources in types:
            _d, files, size = disk(cls_name, type_name)
            total_files += len(files)
            total_bytes += size
            class_entries[cls_name]['types'].append(
                {'name': type_name, 'slug': '%s/%s' % (slugify(cls_name),
                                                       slugify(type_name)),
                 'files': len(files), 'curated': False})
            readme.append((cls_name, type_name, 'upstream',
                           [(None, None, f, 0) for f in files]))

    for cls_name, type_name in curated_order:
        if (cls_name, type_name) in upstream_types:
            continue
        if (cls_name, type_name) in skip_curated:
            continue
        d, files, size = disk(cls_name, type_name)
        if not files:
            continue
        if cls_name not in class_entries:
            class_entries[cls_name] = {'name': cls_name,
                                       'slug': slugify(cls_name), 'types': []}
            class_order.append(cls_name)
        cnt = 0
        for f in files:
            if f.startswith('MM-'):
                with open(os.path.join(d, f), encoding='utf-8',
                          errors='replace') as fh:
                    cnt = sum(1 for ln in fh if ln.strip())
        total_files += len(files)
        total_bytes += size
        class_entries[cls_name]['types'].append(
            {'name': type_name, 'slug': '%s/%s' % (slugify(cls_name),
                                                   slugify(type_name)),
             'files': len(files), 'curated': True})
        readme.append((cls_name, type_name, 'curated', cnt))

    for cls_name in class_order:
        manifest['classes'].append(class_entries[cls_name])
    with open(os.path.join(OUT, 'index.json'), 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, indent=2)
        fh.write('\n')
    _write_readme(readme, total_files, total_bytes)
    print('Reindexed %d files (%.1f MB) across %d types under %s'
          % (total_files, total_bytes / 1e6,
             sum(len(c['types']) for c in manifest['classes']), OUT))


def refresh_portswigger():
    """Replace only the PS- copies in every type that lists a PS source (from
    portswigger/cheat-sheets/), then reindex — no upstream clones needed."""
    if not os.path.isdir(PORTSWIGGER):
        sys.exit('PORTSWIGGER is not a directory: %s (run '
                 'build-portswigger-data.py first)' % PORTSWIGGER)
    n = 0
    for cls_name, types in UPSTREAM:
        for type_name, sources in types:
            ps = [(t, pat) for t, pat in sources if t == 'PS']
            if not ps:
                continue
            dst = os.path.join(OUT, slugify(cls_name), slugify(type_name))
            os.makedirs(dst, exist_ok=True)
            for old in os.listdir(dst):
                if old.startswith('PS-'):
                    os.remove(os.path.join(dst, old))
            n += collect_upstream(dst, ps)[0]
    print('Copied %d PortSwigger lists' % n)
    reindex()


def main():
    # Required sources must be present and valid directories.
    for tag in REQUIRED_TAGS:
        env = SOURCE_META[tag][0]
        path = REPOS[tag]
        if not path:
            sys.exit('Set %s (and the other required sources). See the module '
                     'docstring.' % env)
        if not os.path.isdir(path):
            sys.exit('%s is not a directory: %s' % (env, path))
    # Optional sources: validate when set, note which are active.
    active_opt = []
    for tag in OPTIONAL_TAGS:
        env = SOURCE_META[tag][0]
        path = REPOS[tag]
        if path and not os.path.isdir(path):
            sys.exit('%s is not a directory: %s' % (env, path))
        if path:
            active_opt.append(tag)
    print('Sources: %s required; optional active: %s'
          % (', '.join(REQUIRED_TAGS), ', '.join(active_opt) or 'none'))

    # Fresh tree.
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT)

    from wordlist_data import CLASSES  # curated corpus (gap-fill only)
    curated = {}  # (class, type) -> merged lines
    curated_order = []
    for cls_name, types in CLASSES:
        for type_name, phases in types:
            block = []
            for ph in ('recon', 'enumeration', 'exploit'):
                block += [l for l in (phases.get(ph, '') or '').splitlines()]
            curated[(cls_name, type_name)] = block
            curated_order.append((cls_name, type_name))

    upstream_types = {(c, t) for c, ts in UPSTREAM for t, _ in ts}
    # Curated types superseded by a differently-named upstream type (so they
    # don't gap-fill a second, duplicate folder).
    skip_curated = {('Injection', 'OS command injection')}  # -> Command injection (CMDi)

    manifest = {'classes': []}
    readme = []            # (class, type, kind, rows_or_count)
    total_files = total_bytes = 0

    # 1) Upstream-backed types, in the mapping's order.
    class_entries = {}     # class_name -> entry dict (to merge curated later)
    class_order = []
    for cls_name, types in UPSTREAM:
        if cls_name not in class_entries:
            class_entries[cls_name] = {'name': cls_name,
                                       'slug': slugify(cls_name), 'types': []}
            class_order.append(cls_name)
        for type_name, sources in types:
            d = os.path.join(OUT, slugify(cls_name), slugify(type_name))
            n, size, rows = collect_upstream(d, sources)
            total_files += n
            total_bytes += size
            class_entries[cls_name]['types'].append(
                {'name': type_name, 'slug': '%s/%s' % (slugify(cls_name),
                                                       slugify(type_name)),
                 'files': n, 'curated': False})
            readme.append((cls_name, type_name, 'upstream', rows))

    # 2) Gap-fill every remaining curated type with ONE list.
    for cls_name, type_name in curated_order:
        if (cls_name, type_name) in upstream_types:
            continue
        if (cls_name, type_name) in skip_curated:
            continue
        block = curated[(cls_name, type_name)]
        if not block:
            continue
        if cls_name not in class_entries:
            class_entries[cls_name] = {'name': cls_name,
                                       'slug': slugify(cls_name), 'types': []}
            class_order.append(cls_name)
        d = os.path.join(OUT, slugify(cls_name), slugify(type_name))
        cnt, size = write_curated(d, block, slugify(type_name))
        total_files += 1
        total_bytes += size
        class_entries[cls_name]['types'].append(
            {'name': type_name, 'slug': '%s/%s' % (slugify(cls_name),
                                                   slugify(type_name)),
             'files': 1, 'curated': True})
        readme.append((cls_name, type_name, 'curated', cnt))

    for cls_name in class_order:
        manifest['classes'].append(class_entries[cls_name])

    # Carry each active source's LICENSE alongside the copied lists (attribution).
    for tag, (_env, dest, cands) in SOURCE_META.items():
        repo = _repo(tag)
        if not repo:
            continue
        for cand in cands:
            src = os.path.join(repo, cand)
            if os.path.isfile(src):
                shutil.copyfile(src, os.path.join(OUT, dest))
                break

    with open(os.path.join(OUT, 'index.json'), 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, indent=2)
        fh.write('\n')

    _write_readme(readme, total_files, total_bytes)
    print('Wrote %d wordlist files (%.1f MB) across %d types under %s'
          % (total_files, total_bytes / 1e6,
             sum(len(c['types']) for c in manifest['classes']), OUT))


def _write_readme(readme, total_files, total_bytes):
    out = ['# MitMagick attack wordlists\n']
    out.append(
        "Curated collections of **real, upstream** wordlists, offered as "
        "**Places** sections in every file picker (left panel). The first "
        "section, **Recon & Enum.**, holds content-discovery lists (subdomains, "
        "directories, files, endpoints, parameters) for the main window's "
        "fuzzer-scan; the rest are per-vulnerability payload sections, one "
        "subsection (folder) per type, holding the actual SecLists / "
        "PayloadsAllTheThings / FuzzDB (and Assetnote, for recon) lists specific "
        "to that type — copied verbatim, every file prefixed with its source "
        "(`PATT-` / `SL-` / `FDB-` / `AN-` / `VZ-` / `PS-`) and normalised to `.txt` so the "
        "Fuzzer/Repeater/scan list and send them.\n")
    out.append('## Sources\n')
    out.append('- **PayloadsAllTheThings** (`PATT-`) — '
               'https://github.com/swisskyrepo/PayloadsAllTheThings\n'
               '- **SecLists** (`SL-`) — https://github.com/danielmiessler/SecLists\n'
               '- **FuzzDB** (`FDB-`) — https://github.com/fuzzdb-project/fuzzdb\n'
               '- **Assetnote** (`AN-`) — https://wordlists.assetnote.io/ '
               '(API-route & parameter lists, in Recon & Enum.)\n'
               '- **jailbreak_llms** (`VZ-`) — '
               'https://github.com/verazuo/jailbreak_llms '
               '(in-the-wild jailbreak prompts, in Web LLM)\n'
               '- **PortSwigger cheat sheets** (`PS-`) — XSS, SQL injection and '
               'URL validation bypass (SSRF / CORS / open redirect) payloads, '
               'built by `build-portswigger-data.py` into '
               '`portswigger/cheat-sheets/` (content (c) PortSwigger Ltd, '
               'for local, personal use)\n')
    out.append('Rebuild with `build-attack-wordlists.py` (see its docstring). '
               'Every type maps to a real upstream list; types with no genuine '
               'payload wordlist are left out (covered in Tips), not fabricated. '
               '`wordlist_data.py` can gap-fill a curated `MM-<type>.txt`, but '
               'none is used at present.\n')
    out.append('## Contents (%d files, %.1f MB)\n'
               % (total_files, total_bytes / 1e6))
    # Group by class (first-seen order) so each class gets ONE heading, even
    # when it has both upstream and curated types.
    order, groups = [], {}
    for cls, typ, kind, info in readme:
        if cls not in groups:
            groups[cls] = []
            order.append(cls)
        groups[cls].append((typ, kind, info))
    for cls in order:
        out.append('\n### %s\n' % cls)
        for typ, kind, info in groups[cls]:
            if kind == 'curated':
                out.append('- **%s** — _curated_ (%d payloads; no dedicated '
                           'upstream list)' % (typ, info))
            else:
                names = ', '.join('`%s`' % n for _t, _s, n, _b in info)
                out.append('- **%s** — %d file(s): %s'
                           % (typ, len(info), names or '_none found_'))
    out.append('')
    with open(os.path.join(OUT, 'README.md'), 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(out))


if __name__ == '__main__':
    if '--reindex' in sys.argv[1:]:
        reindex()
    elif '--portswigger' in sys.argv[1:]:
        refresh_portswigger()
    else:
        main()
