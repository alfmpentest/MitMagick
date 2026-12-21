#!/usr/bin/env python3
"""build-examples.py — build MitMagick's dedicated "Examples" Tips section.

The worked PortSwigger labs are already in the Tips data: each lab's solution is
embedded as an "Example: <lab>" section under the matching topic's theory pages,
already MitMagick-worded (Burp Intruder → the Fuzzer, Collaborator → Servitor, …)
with no third-party tool names and no external links. This script does NOT redo
that cleaning from the raw labs — it MOVES those cleaned sections into a single
browsable "Examples" category: one subcategory per topic, one page per lab.

CONSOLIDATED: the examples live in ONE place. This script lifts each "Example:"
section OUT of its theory page (leaving only the theory) and gathers them under
the "Examples" category, which the Tips reader pins right after "Cheat sheets"
(tips._pin_order). So a theory page shows just its theory, and every worked lab
is reached through "Examples" — no duplication.

Idempotent: a re-run after consolidation finds no embedded "Example:" sections
left and keeps the already-built "Examples" category untouched.

  python3 build-examples.py          # (re)build the Examples category
"""
import json
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
TIPS_FILE = os.path.join(ROOT, 'mitmagick_tips.json')
CATEGORY = 'Examples'
SKIP = {'Cheat sheets', CATEGORY}
MARK = 'Example:'


def _split_examples(blocks):
    """A theory page's blocks → [(title, body_blocks)], one per "Example:"
    section (the theory before the first example is dropped)."""
    out, cur_title, cur = [], None, []
    for b in blocks:
        if b.get('k') == 'h' and b.get('s', '').startswith(MARK):
            if cur_title is not None:
                out.append((cur_title, cur))
            cur_title = b['s'][len(MARK):].strip()
            cur = []
        elif cur_title is not None:
            cur.append(b)
    if cur_title is not None:
        out.append((cur_title, cur))
    return [(t, body) for t, body in out if body]


def _strip_examples(blocks):
    """A theory page's blocks with its "Example:" sections removed — only the
    theory before the first example kept (the inverse of _split_examples). The
    examples are appended after the theory, so breaking at the first Example
    heading drops them all."""
    out = []
    for b in blocks:
        if b.get('k') == 'h' and b.get('s', '').startswith(MARK):
            break
        out.append(b)
    return out


def consolidate(data):
    """Remove the embedded "Example:" sections from every theory page (the ones
    build_category lifts into the Examples category), so each lab lives in ONE
    place. A page is only shortened to its theory when that leaves something
    behind; a hypothetical all-example page is left intact. Returns the number of
    pages changed."""
    changed = 0
    for cat in data.get('categories', []):
        if cat.get('title') in SKIP:
            continue
        for sub in cat.get('subcategories', []):
            for it in sub.get('items', []):
                blocks = it.get('blocks', [])
                theory = _strip_examples(blocks)
                if theory and len(theory) < len(blocks):
                    it['blocks'] = theory
                    changed += 1
    return changed


def build_category(data):
    """The 'Examples' category, gathered from the embedded "Example:" sections
    across every topic's theory pages (one subcategory per topic)."""
    subs = []
    for cat in data.get('categories', []):
        if cat.get('title') in SKIP:
            continue
        items = []
        for sub in cat.get('subcategories', []):
            for it in sub.get('items', []):
                for title, body in _split_examples(it.get('blocks', [])):
                    items.append({'title': title, 'blocks': body})
        if items:
            subs.append({'title': cat['title'], 'items': items})
    return {'title': CATEGORY,
            'description': 'Worked lab walk-throughs for every topic, each step '
                           'written as a MitMagick operation.',
            'subcategories': subs}


def main():
    with open(TIPS_FILE, encoding='utf-8') as fh:
        data = json.load(fh)
    built = build_category(data)
    existing = next((c for c in data.get('categories', [])
                     if c.get('title') == CATEGORY), None)

    if built['subcategories']:
        # Found embedded examples: build the category from them and lift them out
        # of the theory pages (consolidate), so each lab lives in one place.
        cat = built
        moved = consolidate(data)
        print('Consolidated: moved examples out of %d theory pages' % moved)
    elif existing is not None:
        # Already consolidated on an earlier run — keep the built category.
        cat = existing
        print('Already consolidated: kept the existing Examples category')
    else:
        cat = built  # empty; nothing to do

    cats = [c for c in data.get('categories', []) if c.get('title') != CATEGORY]
    cats.append(cat)
    # Pin Cheat sheets first, Examples second, the rest alphabetical (the reader
    # also enforces this at load time; see tips._pin_order).
    cats.sort(key=lambda c: c.get('title', '').lower())
    pin = {'Cheat sheets': 0, CATEGORY: 1}
    cats.sort(key=lambda c: pin.get(c.get('title', ''), 2))
    data['categories'] = cats
    with open(TIPS_FILE, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
        fh.write('\n')

    labs = sum(len(s['items']) for s in cat['subcategories'])
    print('Examples: %d topics, %d labs' % (len(cat['subcategories']), labs))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
