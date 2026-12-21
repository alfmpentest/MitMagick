# ── mitmagick/clickjacker.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, Btn, Text95, scroll_menu,
# divider, tools_rows, guidance_rows, remember_popup_geometry, ProgressPopup,
# webdriver, ChromeOptions, …) are already defined when this runs; this file is
# NOT meant to import standalone.
#
# Clickjacker — build a clickjacking (UI-redress) proof-of-concept from a node's
# captured page. The left half renders the page (headless browser screenshot of
# the stored response, with a <base href> so its CSS/images resolve) onto a
# Canvas; the user click-drags a rectangle over the control they want the victim
# to click. The right half shows the generated PoC HTML live: an invisible
# <iframe> of the live target overlaid under a decoy <div> positioned over the
# chosen control. Save result / Copy output sit bottom-left; an Options ▾ (the
# shared Tools/Guidance rows plus Re-render / Reset selection) sits top-right.
#
# Coordinate handling (the whole point): the selection is stored in PAGE CSS
# PIXELS, never in on-screen pixels. The screenshot is shown scaled to fit the
# (resizable) Canvas; a drag point is mapped back through that scale AND the
# screenshot's device-pixel-ratio to CSS pixels, so the generated top/left/
# width/height are what a real browser uses — independent of the popup size.

import os as _cj_os
import tempfile as _cj_tempfile
import threading as _cj_threading

# iframe `sandbox` tokens offered in the Clickjacker's Options ▾ ▸ Sandbox, in
# the order they are emitted. allow-forms / allow-scripts neutralise frame-buster
# scripts when allow-top-navigation is omitted (Web Security Academy — Frame
# busting scripts: the framed page can no longer check if it is the top window).
_CJ_SANDBOX_TOKENS = ('allow-forms', 'allow-scripts', 'allow-same-origin',
                      'allow-popups', 'allow-modals', 'allow-top-navigation')

# Per-decoy CSS class names for multistep clickjacking (firstClick, secondClick,
# … then clickN), matching the Web Security Academy Multistep clickjacking lab.
_CJ_ORDINALS = ('first', 'second', 'third', 'fourth', 'fifth', 'sixth',
                'seventh', 'eighth', 'ninth', 'tenth')


def _cj_step_class(i):
    """CSS class name for decoy step `i` (0-based)."""
    return '%sClick' % _CJ_ORDINALS[i] if i < len(_CJ_ORDINALS) \
        else 'click%d' % (i + 1)


def _cj_inject_base(html, base_url):
    """Return `html` with a `<base href="base_url">` so its relative CSS/image/
    script URLs resolve against the live origin when rendered from a local file.
    Inserted right after <head> (or <html>, or prepended) — case-insensitively,
    first match only."""
    if not base_url:
        return html
    tag = '<base href="%s">' % base_url.replace('"', '&quot;')
    low = html.lower()
    for anchor in ('<head>', '<head '):
        i = low.find(anchor)
        if i != -1:
            j = html.find('>', i) + 1
            return html[:j] + tag + html[j:]
    i = low.find('<html')
    if i != -1:
        j = html.find('>', i) + 1
        return html[:j] + '<head>' + tag + '</head>' + html[j:]
    return '<head>' + tag + '</head>' + html


def _cj_resolve_driver(browser):
    """Selenium-Manager-resolved driver path for `browser` ('chrome'/'firefox'),
    ignoring any stale driver on PATH, or None to let Selenium resolve it (same
    approach as the scanner's _resolve_driver)."""
    try:
        from selenium.webdriver.common.selenium_manager import SeleniumManager
        out = SeleniumManager().binary_paths(
            ['--browser', browser, '--skip-driver-in-path'])
        path = (out or {}).get('driver_path') or ''
        if path and _cj_os.path.isfile(path):
            return path
    except Exception:
        dbg_exc('driver resolve via selenium-manager failed', cat='clickjack',
                browser=browser)
    return None


# Cap the rendered page so a runaway-tall document can't produce a giant
# screenshot (memory) — the attacker only needs the visible region to aim.
_CJ_VIEW_W = 1280
_CJ_MAX_H = 6000


def _cj_render_png(html, base_url, log=None):
    """Render `html` (with a <base href=base_url>) in a headless browser and
    return (png_bytes, dpr): a screenshot of the WHOLE page (not just the
    viewport — the target control may be below the fold) and its device-pixel-
    ratio. Chrome first (CDP full-page capture), then Firefox. Raises
    RuntimeError when neither can start. Runs on a worker thread."""
    if not globals().get('SELENIUM_AVAILABLE'):
        dbg_warn('render skipped: selenium unavailable', cat='clickjack')
        raise RuntimeError('Selenium is not installed — cannot render the page.')
    dbg_info('render page: start', cat='clickjack', html_len=len(html or ''),
             has_base=bool(base_url))
    doc = _cj_inject_base(html or '', base_url)
    fd, path = _cj_tempfile.mkstemp(prefix='mitmagick-cj-', suffix='.html')
    try:
        with _cj_os.fdopen(fd, 'w', encoding='utf-8', errors='replace') as fh:
            fh.write(doc)
        file_url = 'file://' + path
        driver, is_chrome = _cj_start_driver(log)
        try:
            driver.set_window_size(_CJ_VIEW_W, 900)
            try:
                driver.get(file_url)
            except Exception as e:                 # load timeout — screenshot anyway
                dbg_warn('render: page load reported error, capturing anyway',
                         cat='clickjack', err=e)
                if log:
                    log('Page load reported: %s (capturing anyway)' % e, tag='warn')
            _cj_wait_ready(driver)
            if is_chrome:
                shot = _cj_capture_chrome(driver, log)
                if shot is not None:
                    dbg_ok('render: chrome cdp capture', cat='clickjack',
                           png_len=len(shot[0]), dpr=shot[1])
                    return shot
            png, dpr = _cj_capture_resize(driver, log)
            dbg_ok('render: resize capture', cat='clickjack', png_len=len(png),
                   dpr=dpr)
            return png, dpr
        finally:
            try:
                driver.quit()
            except Exception:
                dbg_exc('render: driver quit failed', cat='clickjack')
    finally:
        try:
            _cj_os.unlink(path)
        except OSError:
            dbg_exc('render: temp file cleanup failed', cat='clickjack')


def _cj_wait_ready(driver, timeout=4.0):
    """Best-effort wait for the document to finish loading and settle, so the
    full page height is measured after layout (and web fonts) have applied."""
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if driver.execute_script('return document.readyState') == 'complete':
                break
        except Exception:
            dbg_exc('render: readyState poll failed', cat='clickjack')
            break
        time.sleep(0.1)
    time.sleep(0.2)                               # a beat for late layout/fonts


def _cj_full_size(driver):
    """The page's full CSS size (width, height), clamped. Covers content laid out
    below the fold so the whole page — including a bottom-of-page button — is
    captured."""
    try:
        w = int(driver.execute_script(
            'return Math.max(document.documentElement.scrollWidth, '
            'document.body ? document.body.scrollWidth : 0, '
            'document.documentElement.clientWidth)') or _CJ_VIEW_W)
        h = int(driver.execute_script(
            'return Math.max(document.documentElement.scrollHeight, '
            'document.body ? document.body.scrollHeight : 0, '
            'document.documentElement.offsetHeight)') or 900)
    except Exception:
        dbg_warn('render: full page size probe failed; using defaults',
                 cat='clickjack')
        w, h = _CJ_VIEW_W, 900
    w = max(320, min(w, _CJ_VIEW_W * 2))
    h = max(200, min(h, _CJ_MAX_H))
    return w, h


def _cj_capture_chrome(driver, log=None):
    """Full-page screenshot via the DevTools Protocol (captureBeyondViewport), at
    device scale 1 so screenshot px == CSS px. Returns (png, 1.0) or None to fall
    back when CDP is unavailable."""
    import base64
    try:
        w, h = _cj_full_size(driver)
        try:
            m = driver.execute_cdp_cmd('Page.getLayoutMetrics', {})
            cs = m.get('cssContentSize') or m.get('contentSize') or {}
            w = int(cs.get('width') or w) or w
            h = int(cs.get('height') or h) or h
            w = max(320, min(w, _CJ_VIEW_W * 2))
            h = max(200, min(h, _CJ_MAX_H))
        except Exception:
            dbg_exc('render: cdp layout metrics failed; using probed size',
                    cat='clickjack')
        res = driver.execute_cdp_cmd('Page.captureScreenshot', {
            'format': 'png',
            'captureBeyondViewport': True,
            'clip': {'x': 0, 'y': 0, 'width': w, 'height': h, 'scale': 1},
        })
        data = (res or {}).get('data')
        if not data:
            return None
        if log:
            log('Captured full page (%d×%d)' % (w, h), tag='ok')
        return base64.b64decode(data), 1.0
    except Exception as e:
        dbg_warn('render: cdp capture unavailable; falling back', cat='clickjack',
                 err=e)
        if log:
            log('CDP capture unavailable (%s); using viewport capture' % e,
                tag='warn')
        return None


def _cj_capture_resize(driver, log=None):
    """Fallback full-page capture (Firefox / no CDP): grow the window to the full
    page height, then screenshot the viewport. Returns (png, dpr)."""
    try:
        dpr = float(driver.execute_script('return window.devicePixelRatio')
                    or 1) or 1.0
    except Exception:
        dbg_warn('render: devicePixelRatio probe failed; using 1.0', cat='clickjack')
        dpr = 1.0
    _w, full_h = _cj_full_size(driver)
    try:
        driver.set_window_size(_CJ_VIEW_W, full_h)
        _cj_wait_ready(driver, timeout=1.0)
    except Exception:
        dbg_exc('render: window resize for full-page capture failed',
                cat='clickjack')
    if log:
        log('Captured page (height %d)' % full_h, tag='ok')
    return driver.get_screenshot_as_png(), dpr


def _cj_start_driver(log=None):
    """Start a headless browser and return (driver, is_chrome): Chrome first
    (device-scale-factor pinned to 1 so screenshot px == CSS px), else Firefox.
    Raises RuntimeError if neither starts."""
    try:
        opts = ChromeOptions()
        opts.add_argument('--headless=new')
        opts.add_argument('--hide-scrollbars')
        opts.add_argument('--force-device-scale-factor=1')
        opts.add_argument('--high-dpi-support=1')
        opts.add_argument('--no-sandbox')
        opts.add_argument('--disable-dev-shm-usage')
        opts.add_argument('--ignore-certificate-errors')
        opts.add_argument('--mute-audio')
        opts.add_argument('--window-size=%d,900' % _CJ_VIEW_W)
        opts.set_capability('acceptInsecureCerts', True)
        drv = _cj_resolve_driver('chrome')
        service = ChromeService(executable_path=drv) if drv else None
        d = webdriver.Chrome(options=opts, service=service)
        d.set_page_load_timeout(20)
        dbg_ok('headless chrome ready', cat='clickjack')
        if log:
            log('Chrome headless ready', tag='ok')
        return d, True
    except Exception as e:
        dbg_warn('headless chrome unavailable; trying firefox', cat='clickjack',
                 err=e)
        if log:
            log('Chrome unavailable: %s' % e, tag='warn')
    try:
        opts = FirefoxOptions()
        opts.add_argument('-headless')
        opts.set_capability('acceptInsecureCerts', True)
        opts.set_preference('layout.css.devicePixelRatio', '1.0')
        opts.set_preference('media.volume_scale', '0.0')
        drv = _cj_resolve_driver('firefox')
        service = FirefoxService(executable_path=drv) if drv else None
        d = webdriver.Firefox(options=opts, service=service)
        d.set_page_load_timeout(20)
        dbg_ok('headless firefox ready', cat='clickjack')
        if log:
            log('Firefox headless ready', tag='ok')
        return d, False
    except Exception as e:
        dbg_exc('no headless browser available', cat='clickjack')
        raise RuntimeError('No headless browser available: %s' % e)


class ClickjackerDialog(tk.Toplevel):
    """Clickjacking (UI-redress) PoC builder for one node. Left: the page
    rendered to a scaled screenshot — click-drag selects the control to frame.
    Right: the generated PoC HTML, updated live. The selection is kept in page
    CSS pixels, so resizing the popup never changes the generated coordinates."""

    # Mirror the Proxy History popup exactly (owner's ask: "same dimensions"):
    # its 1080x600 default and its quarter-of-the-monitor minimum.
    _QUARTER_OVERHEAD = (16, 64)

    def __init__(self, parent, node, on_save=None, nodes=None):
        super().__init__(parent, bg=C['bg'])
        self.node = node
        self._on_save = on_save                 # unused (no node produced); kept uniform
        self.title('Clickjacker')
        self.configure(bg=C['bg'])
        # Same size as the Proxy History popup (owner's ask).
        self.geometry('1080x600')
        remember_popup_geometry(self, 'ClickjackerDialog')
        track_monitor_minsize(self, self._min_size)

        # Pages the rendered pane can show — one per selected node/row. A
        # multistep attack frames one page whose iframe navigates itself (e.g.
        # account → confirmation), so each later click lands on a DIFFERENT page:
        # the user switches page to align each decoy. Each page is rendered on
        # demand and cached. target_url / primary dims come from the first page.
        self._pages = [self._page_of(nd) for nd in (nodes or [node]) if nd is not None]
        if not self._pages:
            self._pages = [self._page_of(node)]
        self._page_cur = 0
        self.target_url = self._pages[0]['url']

        # Render state (a cache of the CURRENTLY shown page; filled from the page
        # dict by _show_page / _apply_png).
        self._pil = None            # native PIL.Image of the screenshot
        self._photo = None          # the scaled ImageTk.PhotoImage currently shown
        self._img_px = (0, 0)       # native screenshot size (px)
        self._dpr = 1.0             # screenshot devicePixelRatio
        self._css = (0, 0)          # page size in CSS px (img_px / dpr)
        self._k = 1.0               # CSS px → canvas px factor (display_scale * dpr)
        self._ox = self._oy = 0     # centring offset of the shown image on the canvas
        self._drag0 = None          # drag anchor in canvas coords
        self._msg = None            # placeholder text when there is no image
        self._fit_job = None
        self._zoom = 1.0            # user zoom on top of the fit-to-canvas scale

        # Decoy steps — one per click the victim is tricked into making (multistep
        # clickjacking). Each: {'rect': (l, t, w, h) in CSS px or None, 'text': …}.
        # One step → the simple single-decoy template; 2+ → per-class decoys.
        self._steps = [{'rect': None, 'text': 'Test me', 'page': 0}]
        self._cur = 0               # the step being edited (drag / decoy text)

        # PoC knobs.
        self._opacity = tk.DoubleVar(value=0.1)
        self._src = tk.StringVar(value=self.target_url)     # editable iframe src
        self._decoy = tk.StringVar(value='Test me')
        self._decoy.trace_add('write', self._on_decoy_write)
        self._pretty = tk.BooleanVar(value=True)            # View ▸ Pretty-print output
        # iframe sandbox tokens (Options ▸ Sandbox). With allow-forms / allow-
        # scripts selected and allow-top-navigation omitted, a frame-buster script
        # can't check whether it is the top window, so the frame is not busted
        # (Web Security Academy — Frame busting scripts). None selected = no
        # sandbox attribute, so the default output matches the base template.
        self._sandbox = {tok: tk.BooleanVar(value=False)
                         for tok in _CJ_SANDBOX_TOKENS}

        self._build()
        self.bind('<Escape>', self._on_escape)
        self.after_idle(lambda: self._show_page(0))

    def _on_escape(self, _e=None):
        """Esc deselects a focused text field (clears its selection and drops
        focus) instead of closing the dialog; with no field focused it closes."""
        w = None
        try:
            w = self.focus_get()
        except Exception:
            dbg_exc('escape: focus_get failed', cat='clickjack')
            w = None
        if isinstance(w, (tk.Entry, tk.Spinbox, tk.Text)):
            try:
                w.selection_clear()
            except Exception:
                dbg_exc('escape: selection_clear failed', cat='clickjack')
            try:
                w.tag_remove('sel', '1.0', 'end')     # Text widgets
            except Exception:
                dbg_exc('escape: tag_remove failed', cat='clickjack')
            self.focus_set()                          # drop focus off the field
            return 'break'
        self.destroy()

    def _min_size(self, monitor=None):
        _x, _y, mw, mh = monitor or window_monitor(self)
        return (mw // 2 - self._QUARTER_OVERHEAD[0],
                mh // 2 - self._QUARTER_OVERHEAD[1])

    # ── pages ─────────────────────────────────────────────────────────────────
    @staticmethod
    def _page_of(node):
        """A render-state dict for one node/row's page."""
        return {
            'url': (getattr(node, 'wire_url', '') or getattr(node, 'req_url', '')
                    or getattr(node, 'url', '') or ''),
            'html': (getattr(node, 'resp_body', '') or getattr(node, 'raw_html', '')
                     or getattr(node, 'text_content', '') or ''),
            'pil': None, 'img_px': (0, 0), 'dpr': 1.0, 'css': (0, 0),
            'rendered': False, 'error': None,
        }

    def _page_nav(self, delta):
        """Switch which page the rendered pane shows (wraps)."""
        if len(self._pages) <= 1:
            return
        self._show_page((self._page_cur + delta) % len(self._pages))

    def _update_page_label(self):
        lbl = getattr(self, '_page_lbl', None)
        if lbl is not None and lbl.winfo_exists():
            lbl.config(text='%d / %d' % (self._page_cur + 1, len(self._pages)))
        url = getattr(self, '_page_url_lbl', None)
        if url is not None and url.winfo_exists():
            u = self._pages[self._page_cur]['url'] or '(no URL)'
            url.config(text=u if len(u) <= 60 else '…' + u[-59:])

    def _iframe_dims(self):
        """Width/height for the iframe: the largest rendered page (the frame must
        fit every page its navigation reaches), or the current display size."""
        sizes = [p['css'] for p in self._pages if p['css'] != (0, 0)]
        if sizes:
            return (max(w for w, _h in sizes), max(h for _w, h in sizes))
        return self._css if self._css != (0, 0) else (500, 700)

    # ── decoy steps ───────────────────────────────────────────────────────────
    @property
    def _sel(self):
        """The current step's selection rectangle (CSS px) or None."""
        return self._steps[self._cur]['rect']

    @_sel.setter
    def _sel(self, value):
        self._steps[self._cur]['rect'] = value

    def _on_decoy_write(self, *_a):
        """The Decoy text field edits the CURRENT step's text."""
        if getattr(self, '_steps', None):
            self._steps[self._cur]['text'] = self._decoy.get()
            self._refresh_out()

    def _sync_decoy_field(self):
        """Load the current step's text into the Decoy text field, and update the
        'N / M' step label."""
        self._decoy.set(self._steps[self._cur]['text'])
        lbl = getattr(self, '_step_lbl', None)
        if lbl is not None and lbl.winfo_exists():
            lbl.config(text='%d / %d' % (self._cur + 1, len(self._steps)))

    def _add_step(self):
        """Append a new decoy step on the current page and make it current — the
        next drag positions it (multistep clickjacking)."""
        self._steps.append({'rect': None, 'text': 'Test me', 'page': self._page_cur})
        self._cur = len(self._steps) - 1
        self._sync_decoy_field()
        self._draw_selection()
        self._refresh_out()

    def _remove_step(self):
        """Remove the current decoy step (never the last remaining one)."""
        if len(self._steps) <= 1:
            self._steps[0] = {'rect': None, 'text': 'Test me', 'page': self._page_cur}
        else:
            del self._steps[self._cur]
            self._cur = min(self._cur, len(self._steps) - 1)
        self._sync_decoy_field()
        self._draw_selection()
        self._refresh_out()

    def _step_nav(self, delta):
        """Switch which decoy step is current (wraps) and show that step's page."""
        n = len(self._steps)
        self._cur = (self._cur + delta) % n
        self._sync_decoy_field()
        page = self._steps[self._cur].get('page', self._page_cur)
        if page != self._page_cur:
            self._show_page(page)       # _show_page redraws (and the decoys)
        else:
            self._draw_selection()

    # ── layout ──────────────────────────────────────────────────────────────
    def _build(self):
        # Top bar: title label (left) + Options ▾ (far right).
        top = tk.Frame(self, bg=C['bg'])
        top.pack(fill='x', padx=6, pady=(6, 0))
        self._opt_btn = scroll_menu(top, 'Options', self._options_items, width=10)
        self._opt_btn.pack(side='right', padx=(8, 0))
        self._title_lbl = tk.Label(top, text='Rendered page', bg=C['bg'],
                                   font=C['font_b'])
        self._title_lbl.pack(side='left')
        # Page selector — switch which selected node/row the pane renders. Shown
        # only when more than one page was sent (multistep attacks span pages).
        self._page_prev = Btn(top, text='◀', width=2, padx=2,
                              command=lambda: self._page_nav(-1))
        self._page_lbl = tk.Label(top, text='1 / 1', bg=C['bg'], font=C['font'],
                                  width=7)
        self._page_next = Btn(top, text='▶', width=2, padx=2,
                              command=lambda: self._page_nav(1))
        self._page_url_lbl = tk.Label(top, text='', bg=C['bg'], font=C['font'],
                                      anchor='w')
        if len(self._pages) > 1:
            tk.Label(top, text='   Page:', bg=C['bg'],
                     font=C['font']).pack(side='left')
            self._page_prev.pack(side='left', padx=(2, 0))
            self._page_lbl.pack(side='left')
            self._page_next.pack(side='left', padx=(0, 6))
            self._page_url_lbl.pack(side='left', fill='x', expand=True)
        self._update_page_label()

        # Fixed 50 / 50 split (no sash): a two-column grid, each column weight 1
        # in one uniform group, so the rendered page and the PoC box are always
        # half the popup and resize with it.
        mid = tk.Frame(self, bg=C['bg'])
        mid.pack(fill='both', expand=True, padx=6, pady=6)
        mid.rowconfigure(0, weight=1)
        mid.columnconfigure(0, weight=1, uniform='half')
        mid.columnconfigure(1, weight=1, uniform='half')

        # Left: the rendered page on a scrollable canvas (zoom may exceed it).
        self._lwell = lwell = tk.Frame(mid, bg=C['window'], relief='sunken', bd=2)
        lwell.grid(row=0, column=0, sticky='nsew', padx=(0, 3))
        lwell.rowconfigure(0, weight=1)
        lwell.columnconfigure(0, weight=1)
        self._cv = tk.Canvas(lwell, bg=C['window'], highlightthickness=0,
                             cursor='crosshair')
        vsb = tk.Scrollbar(lwell, orient='vertical', command=self._cv.yview)
        hsb = tk.Scrollbar(lwell, orient='horizontal')
        hscroll_link(self._cv, hsb)
        self._cv.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self._cv.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        self._cv.bind('<Configure>', lambda _e: self._schedule_fit())
        self._cv.bind('<ButtonPress-1>', self._on_press)
        self._cv.bind('<B1-Motion>', self._on_motion)
        self._cv.bind('<ButtonRelease-1>', self._on_release)
        # Mouse wheel scrolls the rendered page (Shift+wheel → horizontal).
        self._bind_wheel(self._cv)
        # Right-click the render (as well as the box) opens the same Options menu.
        bind_rightclick_menu(self._cv, self._opt_btn.open_menu)

        # Right: the PoC knobs over the generated-HTML box.
        self._right = right = tk.Frame(mid, bg=C['bg'])
        right.grid(row=0, column=1, sticky='nsew', padx=(3, 0))

        # Line 0: decoy-step controls (multistep clickjacking). Each step is a
        # decoy over one control the victim is tricked into clicking in order.
        strow = tk.Frame(right, bg=C['bg'])
        strow.pack(fill='x', padx=2, pady=(0, 3))
        tk.Label(strow, text='Decoy step:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        Btn(strow, text='◀', width=2, padx=2,
            command=lambda: self._step_nav(-1)).pack(side='left', padx=(2, 0))
        self._step_lbl = tk.Label(strow, text='1 / 1', bg=C['bg'], font=C['font'],
                                  width=7)
        self._step_lbl.pack(side='left')
        Btn(strow, text='▶', width=2, padx=2,
            command=lambda: self._step_nav(1)).pack(side='left', padx=(0, 8))
        Btn(strow, text='＋ Add', padx=4,
            command=self._add_step).pack(side='left')
        Btn(strow, text='－ Remove', padx=4,
            command=self._remove_step).pack(side='left', padx=(6, 0))
        attach_tooltip(self._step_lbl, 'Each decoy step covers one control the '
                       'victim clicks, in order. Add a step, then drag over the '
                       'next control. ◀ ▶ switch which step the drag and Decoy '
                       'text edit.')

        # Line 1: iframe opacity (spinbox, fixed width) + decoy text (fills rest).
        orow = tk.Frame(right, bg=C['bg'])
        orow.pack(fill='x', padx=2, pady=(0, 3))
        tk.Label(orow, text='iframe opacity:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        sp = tk.Spinbox(orow, from_=0.0, to=1.0, increment=0.05, width=6,
                        format='%.2f', textvariable=self._opacity,
                        font=C['font'], relief='sunken', bd=2,
                        bg=C['window'], highlightthickness=0,
                        command=self._refresh_out)
        sp.pack(side='left', padx=(2, 12))
        sp.bind('<KeyRelease>', lambda _e: self._refresh_out())
        attach_tooltip(sp, 'Opacity of the framed target (0 = invisible for a real '
                           'attack; ~0.1 while you line the decoy up).')
        tk.Label(orow, text='Decoy text:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        de = tk.Entry(orow, textvariable=self._decoy, font=C['font'],
                      relief='sunken', bd=2, bg=C['window'], highlightthickness=0)
        de.pack(side='left', fill='x', expand=True, padx=(2, 0))
        de.bind('<KeyRelease>', lambda _e: self._refresh_out())

        # Line 2: iframe src (target URL) — fills the whole line.
        srow = tk.Frame(right, bg=C['bg'])
        srow.pack(fill='x', padx=2, pady=(0, 4))
        tk.Label(srow, text='iframe src (target URL):', bg=C['bg'],
                 font=C['font']).pack(side='left')
        se = tk.Entry(srow, textvariable=self._src, font=C['font'],
                      relief='sunken', bd=2, bg=C['window'], highlightthickness=0)
        se.pack(side='left', fill='x', expand=True, padx=(2, 0))
        se.bind('<KeyRelease>', lambda _e: self._refresh_out())
        attach_tooltip(se, 'The URL the hidden iframe loads — the page whose control '
                           'the victim unknowingly clicks.')

        obox = tk.Frame(right, bg=C['window'])
        obox.pack(fill='both', expand=True)
        self.out = dual_scrollbars(Text95(obox, width=40, height=10, wrap='none'))
        attach_syntax(self.out)          # colour-schema the generated HTML
        bind_rightclick_menu(self.out, self._opt_btn.open_menu)

        # Bottom-left: Save result + Copy output.
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=6, pady=(0, 6))
        Btn(bar, text='Save result', padx=6,
            command=self._save_result).pack(side='left')
        Btn(bar, text='Copy output', padx=6,
            command=self._copy_output).pack(side='left', padx=(6, 0))
        self._refresh_out()

    # ── rendering (per page) ──────────────────────────────────────────────────
    def _start_render(self):
        """Render the current page (Options ▸ Re-render page re-renders it)."""
        self._render_page(self._page_cur, force=True)

    def _show_page(self, i):
        """Switch the rendered pane to page `i`: show its cached render, or kick
        off a render if it hasn't been rendered yet."""
        if not (0 <= i < len(self._pages)):
            return
        self._page_cur = i
        self._update_page_label()
        p = self._pages[i]
        if p['rendered'] or p['error']:
            self._load_page_state(i)
        elif not (p['html'] or '').strip():
            p['error'] = ('This page has no stored response body to render.\n'
                          'The PoC still works — align what you can and save it.')
            self._load_page_state(i)
        else:
            self._msg = 'Rendering %s …' % (p['url'] or 'page')
            self._pil = self._photo = None
            self._fit()
            self._render_page(i)

    def _load_page_state(self, i):
        """Copy page `i`'s cached render into the live display state and redraw."""
        p = self._pages[i]
        self._pil = p['pil']
        self._img_px = p['img_px']
        self._dpr = p['dpr']
        self._css = p['css']
        self._msg = p['error']
        self._fit()
        self._refresh_out()

    def _render_page(self, i, force=False):
        """Render page `i` off the UI thread, behind a progress popup, caching the
        result on the page. If it is still the shown page when done, display it."""
        if not self.winfo_exists() or not (0 <= i < len(self._pages)):
            return
        p = self._pages[i]
        if p['rendered'] and not force:
            if i == self._page_cur:
                self._load_page_state(i)
            return
        if not (p['html'] or '').strip():
            p['error'] = ('This page has no stored response body to render.\n'
                          'The PoC still works — align what you can and save it.')
            if i == self._page_cur:
                self._load_page_state(i)
            return
        pp = ProgressPopup(self, title='Clickjacker — rendering page',
                           expected_steps=3)
        pp.log('Rendering %s …' % (p['url'] or 'page'))

        def ui(fn):
            try:
                self.after(0, fn)
            except Exception:
                dbg_exc('render: ui dispatch failed (dialog closed?)',
                        cat='clickjack')

        def work():
            try:
                png, dpr = _cj_render_png(
                    p['html'], p['url'],
                    log=lambda m, tag=None: ui(lambda: pp.log(m, tag=tag)))
            except Exception as e:
                dbg_exc('render page failed', cat='clickjack', page=i)
                ui(lambda: pp.fail(e))
                ui(lambda: self._store_render(i, None, 1.0,
                    'Could not render the page:\n%s\n\n'
                    'The PoC below still works — set the iframe size and decoy '
                    'position by hand, then save.' % e))
                return
            dbg_ok('render page complete', cat='clickjack', page=i)
            ui(lambda: (self._store_render(i, png, dpr, None),
                        pp.finish(ok=True, msg='Done.')))

        _cj_threading.Thread(target=work, daemon=True).start()

    def _store_render(self, i, png, dpr, error):
        """Cache a finished render on page `i`; display it if it is current."""
        if not self.winfo_exists() or not (0 <= i < len(self._pages)):
            return
        p = self._pages[i]
        p['rendered'] = True
        p['error'] = error
        if png is not None:
            try:
                from PIL import Image
                import io
                p['pil'] = Image.open(io.BytesIO(png)).convert('RGB')
                iw, ih = p['pil'].size
                p['img_px'] = (iw, ih)
                p['dpr'] = dpr or 1.0
                p['css'] = (int(round(iw / p['dpr'])), int(round(ih / p['dpr'])))
            except Exception as e:
                dbg_exc('render: screenshot decode failed', cat='clickjack', page=i)
                p['pil'] = None
                p['error'] = 'Screenshot decode failed: %s' % e
        if i == self._page_cur:
            self._load_page_state(i)

    # ── fit / draw ──────────────────────────────────────────────────────────
    def _schedule_fit(self):
        if self._fit_job is not None:
            try:
                self.after_cancel(self._fit_job)
            except Exception:
                dbg_exc('fit: after_cancel failed', cat='clickjack')
        self._fit_job = self.after(60, self._fit)

    def _fit(self):
        """Re-fit the screenshot into the current canvas (times the user zoom) and
        redraw the selection. Recomputes the CSS-px → canvas-px factor so the
        stored selection lines up at any popup size or zoom, and sets the scroll
        region so a zoomed-in page can be scrolled."""
        self._fit_job = None
        cv = self._cv
        if not cv.winfo_exists():
            return
        cv.delete('all')
        cw, ch = max(1, cv.winfo_width()), max(1, cv.winfo_height())
        if self._pil is None:
            cv.config(scrollregion=(0, 0, cw, ch))
            if self._msg:
                cv.create_text(cw // 2, ch // 2, text=self._msg, width=cw - 40,
                               fill=C['black'], font=C['font'], justify='center')
            return
        iw, ih = self._img_px
        fit = min(cw / iw, ch / ih)             # uniform fit, letterboxed
        fit = min(fit, 1.0) if fit > 0 else 1.0
        disp = max(0.01, fit * self._zoom)      # user zoom on top of the fit
        sw, sh = max(1, int(iw * disp)), max(1, int(ih * disp))
        # Centre when smaller than the canvas; anchor at 0 when it overflows (the
        # scrollbars then pan it).
        self._ox = (cw - sw) // 2 if sw < cw else 0
        self._oy = (ch - sh) // 2 if sh < ch else 0
        # CSS px → canvas px: css * dpr = image px, * disp = canvas px.
        self._k = disp * self._dpr
        try:
            from PIL import Image, ImageTk
            self._photo = ImageTk.PhotoImage(
                self._pil.resize((sw, sh), Image.LANCZOS), master=cv)
        except Exception:
            dbg_warn('fit: screenshot scale/render failed', cat='clickjack')
            self._photo = None
        if self._photo is not None:
            cv.create_image(self._ox, self._oy, anchor='nw', image=self._photo)
        cv.config(scrollregion=(0, 0, max(cw, self._ox + sw),
                                max(ch, self._oy + sh)))
        self._draw_selection()

    def _draw_selection(self):
        """Draw the decoy steps that belong to the CURRENTLY shown page; the
        current step is highlighted (solid magenta + fill), the others are dimmer
        outlines. A small numbered badge marks each. Decoys for other pages are
        not drawn — each aligns against its own page."""
        cv = self._cv
        cv.delete('sel')
        for i, step in enumerate(self._steps):
            rect = step['rect']
            if rect is None or step.get('page', 0) != self._page_cur:
                continue
            l, t, w, h = rect
            x0 = self._ox + l * self._k
            y0 = self._oy + t * self._k
            x1 = self._ox + (l + w) * self._k
            y1 = self._oy + (t + h) * self._k
            cur = (i == self._cur)
            colour = '#d33682' if cur else '#6c8cd5'
            cv.create_rectangle(x0, y0, x1, y1, outline=colour,
                                width=2 if cur else 1,
                                dash=() if cur else (4, 3), tags='sel')
            if cur:
                cv.create_rectangle(x0, y0, x1, y1, outline='', width=0,
                                    fill=colour, stipple='gray12', tags='sel')
            if len(self._steps) > 1:
                cv.create_text(x0 + 2, y0 + 2, anchor='nw', text=str(i + 1),
                               fill=colour, font=C['font_b'], tags='sel')

    # ── drag → CSS-px selection ──────────────────────────────────────────────
    def _canvas_to_css(self, cx, cy):
        """Map a canvas point to page CSS px, clamped to the page, undoing both
        the display scale and the devicePixelRatio."""
        cw, ch = self._css
        if self._k <= 0:
            return 0.0, 0.0
        x = (cx - self._ox) / self._k
        y = (cy - self._oy) / self._k
        return (min(max(0.0, x), cw), min(max(0.0, y), ch))

    def _bind_wheel(self, w):
        """Mouse wheel scrolls the rendered page vertically; Shift+wheel scrolls
        it horizontally. Covers X11 (Button-4/5) and Windows/macOS (MouseWheel)."""
        cv = self._cv

        def vscroll(d):
            cv.yview_scroll(d, 'units')
            return 'break'

        def hscroll(d):
            cv.xview_scroll(d, 'units')
            return 'break'

        w.bind('<MouseWheel>',
               lambda e: vscroll(-1 if e.delta > 0 else 1), add='+')
        w.bind('<Shift-MouseWheel>',
               lambda e: hscroll(-1 if e.delta > 0 else 1), add='+')
        w.bind('<Button-4>', lambda e: vscroll(-1), add='+')
        w.bind('<Button-5>', lambda e: vscroll(1), add='+')
        w.bind('<Shift-Button-4>', lambda e: hscroll(-1), add='+')
        w.bind('<Shift-Button-5>', lambda e: hscroll(1), add='+')

    def _ev_xy(self, e):
        """Event point in canvas coordinates (accounts for any scroll offset)."""
        return self._cv.canvasx(e.x), self._cv.canvasy(e.y)

    def _on_press(self, e):
        if self._pil is None:
            return
        self._drag0 = self._ev_xy(e)

    def _on_motion(self, e):
        if self._drag0 is None:
            return
        x0, y0 = self._drag0
        cx, cy = self._ev_xy(e)
        self._set_sel_from_canvas(x0, y0, cx, cy)

    def _on_release(self, e):
        if self._drag0 is None:
            return
        x0, y0 = self._drag0
        self._drag0 = None
        cx, cy = self._ev_xy(e)
        self._set_sel_from_canvas(x0, y0, cx, cy)

    def _set_sel_from_canvas(self, x0, y0, x1, y1):
        l0, t0 = self._canvas_to_css(x0, y0)
        l1, t1 = self._canvas_to_css(x1, y1)
        left, top = min(l0, l1), min(t0, t1)
        w, h = abs(l1 - l0), abs(t1 - t0)
        if w < 1 or h < 1:                      # a click, not a drag — ignore
            return
        self._sel = (round(left), round(top), round(w), round(h))
        self._steps[self._cur]['page'] = self._page_cur  # this decoy's own page
        self._draw_selection()
        self._refresh_out()

    def _reset_selection(self):
        """Clear every decoy step back to a single empty one."""
        self._steps = [{'rect': None, 'text': 'Test me', 'page': self._page_cur}]
        self._cur = 0
        self._sync_decoy_field()
        self._draw_selection()
        self._refresh_out()

    # ── PoC output ────────────────────────────────────────────────────────────
    def _result_html(self):
        """The clickjacking PoC HTML for the current decoy steps / knobs. One step
        → the simple single-decoy template; 2+ → per-class decoys (multistep
        clickjacking). Pretty-printed by default; minified when View ▸ Pretty-
        print output is off."""
        try:
            op = float(self._opacity.get())
        except Exception:
            dbg('poc: opacity unparseable; using 0.1', cat='clickjack')
            op = 0.1
        op = min(max(op, 0.0), 1.0)
        op_s = ('%.4f' % op).rstrip('0').rstrip('.') or '0'
        fw, fh = self._iframe_dims()
        url = _cj_attr_escape(self._src.get().strip() or 'https://YOUR-TARGET/path')
        sb = self._sandbox_value()
        sb_attr = ' sandbox="%s"' % sb if sb is not None else ''
        iframe = '<iframe src="%s"%s></iframe>' % (url, sb_attr)
        pretty = self._pretty.get()
        if len(self._steps) > 1:
            return self._multi_html(fw, fh, op_s, iframe, pretty)
        step = self._steps[0]
        left, top = (step['rect'][0], step['rect'][1]) if step['rect'] else (0, 0)
        decoy = _cj_html_escape(step['text'] or 'Test me')
        if pretty:
            return (
                '<style>\n'
                '    iframe {\n'
                '        position:relative;\n'
                '        width:%dpx;\n'
                '        height:%dpx;\n'
                '        opacity:%s;\n'
                '        z-index:2;\n'
                '    }\n'
                '    div {\n'
                '        position:absolute;\n'
                '        top:%dpx;\n'
                '        left:%dpx;\n'
                '        z-index:1;\n'
                '    }\n'
                '</style>\n'
                '<div>%s</div>\n'
                '%s\n'
                % (fw, fh, op_s, int(top), int(left), decoy, iframe))
        # Minified: no indentation / newlines inside the style block.
        return (
            '<style>iframe{position:relative;width:%dpx;height:%dpx;opacity:%s;'
            'z-index:2;}div{position:absolute;top:%dpx;left:%dpx;z-index:1;}'
            '</style><div>%s</div>%s'
            % (fw, fh, op_s, int(top), int(left), decoy, iframe))

    def _multi_html(self, fw, fh, op_s, iframe, pretty):
        """The multistep template: each decoy step is its own positioned class
        (.firstClick, .secondClick, …) with a decoy <div>."""
        classes = [_cj_step_class(i) for i in range(len(self._steps))]
        sel = ', '.join('.' + c for c in classes)
        pos = []            # (class, left, top)
        divs = []           # (class, text)
        for c, step in zip(classes, self._steps):
            l, t = (step['rect'][0], step['rect'][1]) if step['rect'] else (0, 0)
            pos.append((c, int(l), int(t)))
            divs.append((c, _cj_html_escape(step['text'] or 'Test me')))
        if pretty:
            blocks = '\n'.join(
                '    .%s {\n        top:%dpx;\n        left:%dpx;\n    }'
                % (c, t, l) for c, l, t in pos)
            divs_s = '\n'.join('<div class="%s">%s</div>' % (c, txt)
                               for c, txt in divs)
            return (
                '<style>\n'
                '    iframe {\n'
                '        position:relative;\n'
                '        width:%dpx;\n'
                '        height:%dpx;\n'
                '        opacity:%s;\n'
                '        z-index:2;\n'
                '    }\n'
                '    %s {\n'
                '        position:absolute;\n'
                '        z-index:1;\n'
                '    }\n'
                '%s\n'
                '</style>\n'
                '%s\n'
                '%s\n'
                % (fw, fh, op_s, sel, blocks, divs_s, iframe))
        blocks = ''.join('.%s{top:%dpx;left:%dpx;}' % (c, t, l)
                         for c, l, t in pos)
        divs_s = ''.join('<div class="%s">%s</div>' % (c, txt)
                         for c, txt in divs)
        return (
            '<style>iframe{position:relative;width:%dpx;height:%dpx;opacity:%s;'
            'z-index:2;}%s{position:absolute;z-index:1;}%s</style>%s%s'
            % (fw, fh, op_s, sel, blocks, divs_s, iframe))

    def _sandbox_value(self):
        """The space-separated sandbox token string for the selected tokens (in
        canonical order), or None when none are selected (no sandbox attribute)."""
        on = [tok for tok in _CJ_SANDBOX_TOKENS if self._sandbox[tok].get()]
        return ' '.join(on) if on else None

    def _refresh_out(self):
        if getattr(self, 'out', None) is not None and self.out.winfo_exists():
            self.out.set_content(self._result_html())

    # ── Options ▾ ───────────────────────────────────────────────────────────
    def _options_items(self):
        reopen = lambda: _reopen_menu(self._opt_btn)
        # Sandbox: iframe sandbox tokens (checkboxes). allow-forms / allow-scripts
        # without allow-top-navigation defeat frame-buster scripts.
        items = [(divider('Sandbox'), None)]
        items += mark_rows([(tok, tok) for tok in _CJ_SANDBOX_TOKENS],
                           lambda tok: self._sandbox[tok].get(),
                           lambda tok: self._toggle_sandbox(tok, reopen))
        items += tools_rows(lambda: [self.out], self)
        # View: Re-render / Reset selection / Pretty-print output / Zoom.
        items.append((divider('View'), None))
        items.append(('Re-render page', self._start_render))
        items.append(('Reset selection', self._reset_selection))
        items += mark_rows([('pretty', 'Pretty-print output')],
                           lambda _v: self._pretty.get(),
                           lambda _v: self._toggle_pretty(reopen))
        items.append(('Zoom in', lambda: self._zoom_by(1.25, reopen)))
        items.append(('Zoom out', lambda: self._zoom_by(1 / 1.25, reopen)))
        items += guidance_rows()
        return items

    def _toggle_pretty(self, reopen=None):
        self._pretty.set(not self._pretty.get())
        self._refresh_out()
        if reopen:
            reopen()

    def _toggle_sandbox(self, tok, reopen=None):
        v = self._sandbox[tok]
        v.set(not v.get())
        self._refresh_out()
        if reopen:
            reopen()

    def _zoom_by(self, factor, reopen=None):
        """Zoom the rendered page in/out (clamped); the selection, kept in page
        pixels, is unaffected and is redrawn at the new scale."""
        self._zoom = min(8.0, max(0.1, self._zoom * factor))
        self._fit()
        if reopen:
            reopen()

    # ── save / copy ───────────────────────────────────────────────────────────
    def _save_result(self):
        path = filedialog.asksaveasfilename(
            parent=self, title='Save clickjacking PoC',
            defaultextension='.html',
            initialfile='clickjack-poc.html',
            filetypes=[('HTML', '*.html'), ('All files', '*.*')])
        if not path:
            return
        html = self._result_html()
        dbg_info('save poc', cat='clickjack', path=path, poc_len=len(html),
                 steps=len(self._steps))
        try:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(html)
        except OSError as e:
            dbg_exc('save poc failed', cat='clickjack', path=path)
            warn_unavailable(self, 'Save result', 'Could not write the file:\n%s' % e)
            return
        dbg_ok('poc saved', cat='clickjack', path=path, poc_len=len(html))

    def _copy_output(self):
        html = self._result_html()
        self.clipboard_clear()
        self.clipboard_append(html)
        dbg_ok('poc copied to clipboard', cat='clickjack', poc_len=len(html),
               steps=len(self._steps))


def _cj_html_escape(s):
    return (str(s).replace('&', '&amp;').replace('<', '&lt;')
            .replace('>', '&gt;'))


def _cj_attr_escape(s):
    return _cj_html_escape(s).replace('"', '&quot;')
