"""The browser crawler must follow classic <frameset> sites: a frameset's
navigation lives in a child <frame> document that Selenium only sees after
switch_to.frame, so without descending into frames the crawl finds nothing but
the frameset shell (the bug seen on old sites like nomadland.com, where only a
stray image was discovered and none of the menu links)."""
import unittest

from _bootstrap import mitmagick as R

By = R.By


class _El:
    """A fake Selenium element: get_attribute returns stored attrs; a frame
    element also carries the id of the document it contains."""
    def __init__(self, tag, attrs, child=None):
        self.tag = tag
        self._attrs = attrs
        self.child = child

    def get_attribute(self, name):
        return self._attrs.get(name)


class _SwitchTo:
    def __init__(self, drv):
        self._drv = drv

    def frame(self, el):
        if el.child is None:
            raise RuntimeError('not a frame')
        self._drv.stack.append(el.child)

    def parent_frame(self):
        if len(self._drv.stack) > 1:
            self._drv.stack.pop()

    def default_content(self):
        self._drv.stack = ['top']


class _FakeDriver:
    """A tiny multi-document DOM. `docs[ctx]` = {'a': [...], 'area': [...],
    'frames': [(tag, src, child_ctx), ...]}; the driver tracks the current frame
    context as a stack. `page_source` is the raw HTML of the TOP document."""
    def __init__(self, docs, page_source=''):
        self.docs = docs
        self.stack = ['top']
        self.page_source = page_source
        self.switch_to = _SwitchTo(self)

    def _doc(self):
        return self.docs[self.stack[-1]]

    def _frame_els(self):
        return [_El(tag, {'src': src}, child=child)
                for (tag, src, child) in self._doc().get('frames', [])]

    def find_elements(self, by, value):
        doc = self._doc()
        if by == By.TAG_NAME:
            if value in ('a', 'area'):
                return [_El(value, {'href': h}) for h in doc.get(value, [])]
            if value in ('frame', 'iframe'):
                return [e for e in self._frame_els() if e.tag == value]
            return []
        if by == By.CSS_SELECTOR and value == 'frame, iframe':
            return self._frame_els()
        return []


def _make_scanner(driver, entry_host):
    """A `scan` instance wired just enough to exercise link collection, with the
    scope checks stubbed open and unsafe=True (so the destructive-link path, not
    under test here, is skipped)."""
    s = object.__new__(R.scan)
    s.driver = driver
    s._log = lambda *_a, **_k: None
    s._note_embedded_hosts = lambda *_a, **_k: None
    s._note_subdomain = lambda *_a, **_k: None
    s._host_in_scope = lambda *_a, **_k: False
    s._in_scope = lambda *_a, **_k: True
    s.sub_seeds = {}
    s._entry_host = entry_host
    s._unsafe_cb = None
    s._unsafe_static = True
    return s


class FramesetCrawl(unittest.TestCase):
    def _nomadland_docs(self):
        base = 'https://www.nomadland.com/'
        return {
            # The entry page is a pure frameset: no <a>, just two frames.
            'top': {'frames': [('frame', base + 'menu.html', 'menu'),
                               ('frame', base + 'main.html', 'main')]},
            # The whole navigation lives in the menu frame.
            'menu': {'a': [base + p for p in (
                'biography.html', 'discography.html', 'lyrics.html',
                'interviews.html', 'wallpaper.html', 'about.html')]},
            # The main frame holds content + one image link.
            'main': {'a': [base + 'Spiral.jpg']},
        }

    def test_frame_srcs_and_inner_links_are_found(self):
        drv = _FakeDriver(self._nomadland_docs())
        s = _make_scanner(drv, 'www.nomadland.com')
        links = s._collect_links('https://www.nomadland.com/', 'www.nomadland.com')
        base = 'https://www.nomadland.com/'
        # The frame documents themselves are discovered…
        self.assertIn(base + 'menu.html', links)
        self.assertIn(base + 'main.html', links)
        # …and so are the menu links inside the child frame (the real bug).
        for p in ('biography.html', 'discography.html', 'lyrics.html',
                  'interviews.html', 'wallpaper.html', 'about.html'):
            self.assertIn(base + p, links)
        self.assertIn(base + 'Spiral.jpg', links)

    def test_driver_is_left_on_the_top_document(self):
        drv = _FakeDriver(self._nomadland_docs())
        s = _make_scanner(drv, 'www.nomadland.com')
        s._collect_links('https://www.nomadland.com/', 'www.nomadland.com')
        self.assertEqual(drv.stack, ['top'])

    def test_area_imagemap_links_are_followed(self):
        # Old pages navigate through <area> image maps too.
        base = 'https://h.test/'
        drv = _FakeDriver({'top': {'area': [base + 'a.html', base + 'b.html'],
                                   'frames': []}})
        s = _make_scanner(drv, 'h.test')
        links = s._collect_links(base, 'h.test')
        self.assertEqual(links, {base + 'a.html', base + 'b.html'})

    def test_nested_frames_within_depth(self):
        base = 'https://h.test/'
        drv = _FakeDriver({
            'top': {'frames': [('iframe', base + 'outer.html', 'outer')]},
            'outer': {'a': [base + 'x.html'],
                      'frames': [('iframe', base + 'inner.html', 'inner')]},
            'inner': {'a': [base + 'deep.html']},
        })
        s = _make_scanner(drv, 'h.test')
        links = s._collect_links(base, 'h.test')
        self.assertIn(base + 'x.html', links)
        self.assertIn(base + 'deep.html', links)
        self.assertIn(base + 'outer.html', links)
        self.assertIn(base + 'inner.html', links)


class ReharvestAfterInteract(unittest.TestCase):
    """_reharvest_links_if_unmoved: a SECOND a[href] harvest after the
    interaction passes, to pick up conditionally-rendered links — but only when
    the browser has NOT navigated away, so another page's links are never
    mis-attributed to this node."""

    def test_reharvest_when_browser_stayed_on_page(self):
        # Interaction revealed a tab-panel link; current_url unchanged -> it IS
        # collected.
        base = 'https://h.test/'
        drv = _FakeDriver({'top': {'a': [base + 'tab2.html']}})
        drv.current_url = base
        s = _make_scanner(drv, 'h.test')
        before = s._norm(drv.current_url)
        got = s._reharvest_links_if_unmoved(base, 'h.test', before)
        self.assertIn(base + 'tab2.html', got)

    def test_reharvest_skipped_when_browser_navigated_away(self):
        # A click navigated the browser elsewhere. Even though the (new) DOM has
        # links, the re-harvest is SKIPPED -> no mis-attribution.
        base = 'https://h.test/'
        drv = _FakeDriver({'top': {'a': [base + 'other.html']}})
        drv.current_url = base
        s = _make_scanner(drv, 'h.test')
        before = s._norm(drv.current_url)
        drv.current_url = base + 'elsewhere.html'
        got = s._reharvest_links_if_unmoved(base, 'h.test', before)
        self.assertEqual(got, set())

    def test_trailing_slash_difference_is_not_treated_as_navigation(self):
        # Same page, only a trailing-slash difference; _norm folds it so the
        # re-harvest still runs (no false skip).
        base = 'https://h.test/'
        drv = _FakeDriver({'top': {'a': [base + 'p.html']}})
        drv.current_url = base
        s = _make_scanner(drv, 'h.test')
        before = s._norm(drv.current_url)
        drv.current_url = 'https://h.test'
        got = s._reharvest_links_if_unmoved(base, 'h.test', before)
        self.assertIn(base + 'p.html', got)

    def test_reharvest_skipped_on_query_change(self):
        # A pushState that changed the query is a different view -> skip.
        base = 'https://h.test/'
        drv = _FakeDriver({'top': {'a': [base + 'q.html']}})
        drv.current_url = base + 'list'
        s = _make_scanner(drv, 'h.test')
        before = s._norm(drv.current_url)
        drv.current_url = base + 'list?page=2'
        got = s._reharvest_links_if_unmoved(base, 'h.test', before)
        self.assertEqual(got, set())


class HtmlHints(unittest.TestCase):
    def test_meta_refresh_target_is_followed(self):
        # Classic splash page: a meta refresh is the only navigation.
        base = 'https://h.test/'
        html = ('<html><head><meta http-equiv="refresh" '
                'content="3; url=home.html"></head><body>redirecting…</body></html>')
        drv = _FakeDriver({'top': {}}, page_source=html)
        s = _make_scanner(drv, 'h.test')
        links = s._collect_links(base, 'h.test')
        self.assertIn(base + 'home.html', links)

    def test_inline_js_location_navigation_is_followed(self):
        base = 'https://h.test/'
        html = ('<html><body>'
                '<a href="javascript:void(0)" '
                "onclick=\"location.href='products.html'\">Products</a>"
                "<img onclick=\"window.location='catalog.html'\">"
                "<button onclick=\"window.open('deals.html')\">Deals</button>"
                '</body></html>')
        drv = _FakeDriver({'top': {}}, page_source=html)
        s = _make_scanner(drv, 'h.test')
        links = s._collect_links(base, 'h.test')
        for p in ('products.html', 'catalog.html', 'deals.html'):
            self.assertIn(base + p, links)


class HostScope(unittest.TestCase):
    def test_mixed_case_entry_host_keeps_lowercase_links(self):
        # Entry host 'Example.com'; the site's own links are lowercase.
        base = 'https://Example.com/'
        docs = {'top': {'a': ['https://example.com/a.html',
                              'https://example.com/b.html']}}
        drv = _FakeDriver(docs)
        s = _make_scanner(drv, 'example.com')
        # domain arg mirrors the raw entry netloc with its original case.
        links = s._collect_links(base, 'Example.com')
        self.assertIn('https://example.com/a.html', links)
        self.assertIn('https://example.com/b.html', links)

    def test_explicit_port_does_not_split_the_host(self):
        base = 'https://h.test/'
        docs = {'top': {'a': ['https://h.test:443/x.html']}}
        drv = _FakeDriver(docs)
        s = _make_scanner(drv, 'h.test')
        links = s._collect_links(base, 'h.test')
        self.assertIn('https://h.test:443/x.html', links)


class _ExtractDriver:
    def __init__(self, html):
        self.title = 'page'
        self.page_source = html


class FormExtraction(unittest.TestCase):
    def _forms(self, html):
        s = _make_scanner(_ExtractDriver(html), 'h.test')
        return s._extract('https://h.test/p', None).forms

    def test_get_form_method_preserved_and_button_and_orphans(self):
        html = """
        <form action="/search" method="get"><input name="q"></form>
        <form action="/save" method="post">
          <input name="id" type="hidden">
          <select name="cat"><option>a</option></select>
          <button name="op" value="delete">Delete</button>
        </form>
        <input name="lonely_token" type="hidden">
        <input name="lonely_search">
        """
        forms = self._forms(html)
        get = [f for f in forms if f['action'].endswith('/search')]
        self.assertTrue(get and get[0]['method'] == 'GET')
        self.assertIn('q', [i['name'] for i in get[0]['inputs']])
        post = [f for f in forms if f['action'].endswith('/save')]
        self.assertTrue(post)
        names = [i['name'] for i in post[0]['inputs']]
        self.assertIn('id', names)
        self.assertIn('cat', names)
        self.assertIn('op', names)           # <button name=op> is a real param
        orphan = [f for f in forms if f.get('orphan')]
        self.assertTrue(orphan, 'inputs outside any <form> must be surfaced')
        onames = [i['name'] for i in orphan[0]['inputs']]
        self.assertIn('lonely_token', onames)
        self.assertIn('lonely_search', onames)


if __name__ == '__main__':
    unittest.main()
