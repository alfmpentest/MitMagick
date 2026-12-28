# ── mitmagick/panels.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Panel 1 – Graph
# ─────────────────────────────────────────────

def _reopen_menu(btn):
    """Reopen a scroll_menu where it last opened (the right-click point, or under
    its button); a stand-in without reopen_menu just gets open_menu()."""
    getattr(btn, 'reopen_menu', btn.open_menu)()


class GraphPanel(tk.Frame):
    """The Site Structure panel: a collapsible tree (ttk.Treeview) of the
    discovered SiteNodes for the active host. Each row shows an expand/collapse
    arrow (only when it has children), a per-type icon and the node's name.

    Holds one independent model per discovered host (subdomain) and aliases the
    active host's nodes onto self.nodes so the app / JSON-IO surface is unchanged.
    Callbacks (on_select, on_clear, on_delete, …) report user actions back to the
    application. Replaces the former Matplotlib node-and-edge graph (no images,
    zooming or PNG export)."""

    _ICON_PX = 16
    # The tree panel's own (narrow) Subdomains-button width, so the control row
    # fits snugly with symmetric margins (the Tech Scan popup keeps the wider
    # global SUBDOMAIN_BTN_W). A selected host is truncated to fit.
    _SUB_BTN_W = 13

    def __init__(self, parent, on_select=None, on_clear=None, on_save_json=None,
                 on_delete=None, on_deselect=None, on_save_json_all=None,
                 on_load_json=None, scope_var=None, on_open_console=None,
                 on_deleted=None, **kw):
        """Wire the action callbacks, initialise the multi-host model and build
        the panel (top menus, tree, bottom search row)."""
        super().__init__(parent, bg=C['bg'], relief='ridge', bd=2, **kw)
        self.on_select = on_select
        self.on_clear = on_clear
        self.on_save_json = on_save_json
        self.on_save_json_all = on_save_json_all
        self.on_load_json = on_load_json
        self.on_delete = on_delete
        self.on_deselect = on_deselect
        self.on_open_console = on_open_console
        # Fired after any delete / undo so the app can refresh the node count.
        self.on_deleted = on_deleted
        # Undo stack: each entry is a batch of (host, url, SiteNode) removed by
        # one delete, re-inserted by Undo (newest first, all the way back).
        self._undo_stack: list = []
        # Set by the app so the right-click node menu can drive the inspector.
        self.info_panel = None
        self._node_menu = None
        self._ctx_menu = None
        self._menu_dismiss_after = None
        # Multi-host model: one independent model per discovered host. The active
        # model's node dict is aliased onto self.nodes.
        self.graphs: dict[str, dict] = {}
        self.active_host: str | None = None
        self.nodes: dict[str, SiteNode] = {}
        self.selected: str | None = None
        # The Domain dropdown is radio buttons: ONE host tree is shown at a time,
        # the active host. `_visible_hosts` (empty = follow the active host) is
        # only filled when undo restores several deleted domains at once (the
        # render code still supports a forest, each tree rooted at its own first
        # node). `_rnodes` is the union of the rendered hosts' nodes, used for
        # lookups while a forest is shown; `self.nodes` stays the ACTIVE host.
        self._visible_hosts: set[str] = set()
        self._rnodes: dict[str, SiteNode] = {}
        # Scope is owned by the toolbar; the panel only exposes it for the app /
        # scanner via scope_text()/set_scope().
        self._scope_var = scope_var if scope_var is not None else tk.StringVar(value='')
        self._scanning = False
        self._build_id = None
        self._settle_id = None
        # Per-type visibility toggles (Filter menu).
        self.type_vars: dict[str, tk.BooleanVar] = {}
        # Options ▸ Show duplicates (off → each duplicate group shows as one row,
        # its LAST repeat). Per-graph like the type filters.
        self.show_dups_var = tk.BooleanVar(value=True)
        # Options ▸ Show 404: rows for anything that answered 404. Per-graph too. Off
        # by default like ffuf, as a sweep is mostly 404s (and each shown row slows
        # every rebuild of the tree).
        self.show_404_var = tk.BooleanVar(value=False)
        # Options ▸ Filter ▸ By status code: one toggle per status class; '404'
        # IS show_404_var (above), the rest start shown. Per-graph too.
        self.status_vars: dict[str, tk.BooleanVar] = {
            k: (self.show_404_var if k == '404' else tk.BooleanVar(value=True))
            for k, _l in self._STATUS_FILTERS}
        # Options ▸ Structure: how proxy-browsed pages nest. 'links' = real site
        # structure (under the first page that links to them); 'navigation' =
        # the click path (Referer). Panel-wide; persisted in settings.
        try:
            self.structure_mode = load_settings().get('graph_structure', 'links')
        except Exception:
            self.structure_mode = 'links'
        if self.structure_mode not in ('links', 'navigation'):
            self.structure_mode = 'navigation'
        # Hidden group member → the visible row standing in for it (hide mode).
        self._row_alias: dict = {}
        self._width_id = None
        # Search state: matching iids (tree order) + cursor.
        # Icon cache (PhotoImage per node type; refs held so Tk can't GC them).
        self._icons: dict = {}
        self._build()

    # ── icons ─────────────────────────────────────────────────────────
    def _load_icons(self):
        """Load the per-type PNG sprites resized to a small tree icon (PIL).
        Silently leaves icons empty if PIL or the files are unavailable."""
        try:
            from PIL import Image, ImageTk
        except Exception:
            return
        mapping = {'page': 'page', 'file': 'file', 'redirect': 'redirect',
                   'script': 'script', 'endpoint': 'api', 'shell': 'shell',
                   'dir': 'page'}
        for ntype, fname in mapping.items():
            path = os.path.join(_node_icon_dir(), f'{fname}.png')
            try:
                img = Image.open(path).convert('RGBA').resize(
                    (self._ICON_PX, self._ICON_PX), Image.LANCZOS)
                self._icons[ntype] = ImageTk.PhotoImage(img)
            except Exception:
                pass

    def _icon_for(self, node):
        """The PhotoImage for `node`'s type (falls back to the page icon / None)."""
        nt = (node.node_type if node else 'page') or 'page'
        return self._icons.get(nt) or self._icons.get('page')

    # ── build ─────────────────────────────────────────────────────────
    def _build(self):
        """Build the panel: title bar, the top control row (Subdomains / Options /
        Filter dropdowns), the tree, and the bottom Search row."""
        _titlebar(self, 'Site Structure').pack(fill='x')
        self._load_icons()

        ctrl = tk.Frame(self, bg=C['bg'])
        ctrl.pack(fill='x', padx=4, pady=2)
        self._ctrl = ctrl
        # Subdomain selector (static label) — empty/disabled until a host is added.
        self._subdomain_var = tk.StringVar(value='')
        self._subdomain_hosts = []
        # It sits in a pixel-sized holder: the main window (gui._align_tech_scan)
        # stretches it until its gap to Options equals the toolbar's Report ↔
        # Settings gap. Until then it has its natural width.
        self._domain_holder = tk.Frame(ctrl, bg=C['bg'])
        self._domain_holder.pack(side='left', padx=2)
        self._domain_holder.pack_propagate(False)
        self.subdomain_btn = scroll_menu(self._domain_holder, 'Domain',
                                         self._subdomain_items,
                                         width=self._SUB_BTN_W)
        self.subdomain_btn.config(state='disabled')
        self.subdomain_btn.pack(fill='both', expand=True)
        self._domain_holder.config(width=self.subdomain_btn.winfo_reqwidth(),
                                   height=self.subdomain_btn.winfo_reqheight())
        dd_fill(self.subdomain_btn)
        # Per-type visibility filters (one toggle per node type, shown in Options).
        for label in ('page', 'file', 'redirect', 'script', 'endpoint', 'shell'):
            self.type_vars[label] = tk.BooleanVar(value=True)
        # Options dropdown (static label, scroll_menu) — top-right of the bar.
        self._options_btn = scroll_menu(ctrl, 'Options', self._options_items,
                                        width=10)
        self._options_btn.pack(side='right', padx=2)

        # The tree itself (single column; the implicit tree column shows the
        # arrow + icon + name).
        twrap = tk.Frame(self, bg=C['bg'])
        twrap.pack(fill='both', expand=True, padx=2, pady=2)
        twrap.rowconfigure(0, weight=1)
        twrap.columnconfigure(0, weight=1)
        # Sunken frame around the tree: the ttk field border is removed app-wide
        # (to kill the click/focus ring), so the recessed look comes from here.
        _tbox = tk.Frame(twrap, relief='sunken', bd=2, bg=C['window'])
        _tbox.grid(row=0, column=0, sticky='nsew')
        _tbox.rowconfigure(0, weight=1)
        _tbox.columnconfigure(0, weight=1)
        # 'extended' so two nodes can be picked (Ctrl-click) for Compare, like
        # the History popup's table.
        self.tree = ttk.Treeview(_tbox, show='tree', selectmode='extended')
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb = tk.Scrollbar(twrap, orient='vertical', command=self.tree.yview)
        vsb.grid(row=0, column=1, sticky='ns')
        hsb = tk.Scrollbar(twrap, orient='horizontal', command=self.tree.xview)
        hsb.grid(row=1, column=0, sticky='ew')
        self.tree.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.bind('<<TreeviewSelect>>', self._on_tree_select)
        self.tree.bind('<Button-1>', self._on_tree_click, add='+')
        self.tree.bind('<Double-Button-1>', self._on_tree_double)
        self.tree.bind('<Button-3>', self._on_right_click)
        self.tree.bind('<Escape>', self._deselect)
        # The tree column never stretches: its width tracks the widest visible
        # label (see _fit_column) so the horizontal scrollbar reaches the end.
        self.tree.column('#0', stretch=False, minwidth=20)
        self.tree.bind('<<TreeviewOpen>>', self._schedule_fit, add='+')
        self.tree.bind('<<TreeviewClose>>', self._schedule_fit, add='+')
        self.tree.bind('<Configure>', self._schedule_fit, add='+')

        # Options ▾ ▸ Search: Search looks inside the selected node(s), Search
        # all inside every node — URL, title, request and response. Each hit
        # selects its node and is highlighted in the Node Inspector (which
        # shows it), raising the inspector's Request / Response tab.
        self.search_hub = SearchHub(
            self, default=self.tree,
            tables={self.tree: tree_rows_spec(
                self.tree, nested=True, text=self._node_search_text,
                select=self._select_and_center,
                text_ctl=TextSearchController(self._inspector_boxes,
                                              reveal=self._inspector_reveal))})

    # ── tree helpers ──────────────────────────────────────────────────
    def _iter_iids(self, parent=''):
        """All item ids under `parent` (depth-first, document order)."""
        out = []
        for iid in self.tree.get_children(parent):
            out.append(iid)
            out.extend(self._iter_iids(iid))
        return out

    @staticmethod
    def _node_label(node):
        """The display name for a node: the host for a bare site root, otherwise
        the node's short label (last path segment). A non-GET proxied node is
        keyed 'url [METHOD]'; it shows as 'METHOD <label of req_url>' instead.
        A repeat visit (a duplicate sibling, `dup_index` set) is always labelled
        from its req_method + req_url WITHOUT the query (members of one group
        may differ only by query), suffixed ' (N)' — e.g. 'POST login (2)'.
        A name the user gave the node (Edit ▸ Rename) wins over all of that."""
        custom = getattr(node, 'custom_name', '') or ''
        if custom:
            return custom
        method = (getattr(node, 'req_method', '') or '').upper()
        req_url = getattr(node, 'req_url', '') or ''
        dup = getattr(node, 'dup_index', None)
        suffix = f' ({dup})' if dup else ''
        prefix = ''
        url = node.url
        if req_url and (dup or (method and method != 'GET'
                                and node.url != req_url)):
            url = req_url
            if method and method != 'GET':
                prefix = method + ' '
        try:
            p = urlparse(url)
            if dup and url is req_url and p.query:
                p = p._replace(query='')
                url = p.geturl()
        except Exception:
            return prefix + url + suffix
        if not p.path.strip('/') and not p.query and not p.fragment:
            # Cap the host like SiteNode.label() caps a path (32 chars), keeping
            # its distinctive start; the ' (N)' suffix stays outside the cap.
            host = p.netloc or url
            if len(host) > 32:
                host = host[:31] + '…'
            return prefix + host + suffix
        if url is node.url:
            lbl = node.label()
            return (lbl.split('?', 1)[0] or lbl if dup else lbl) + suffix
        return prefix + SiteNode(url).label() + suffix

    # ── multi-host render set ─────────────────────────────────────────
    def _render_hosts(self) -> list:
        """The hosts whose trees are shown, in graph (discovery) order: just the
        active host (picked in the Domain dropdown), or the explicit
        `_visible_hosts` set when one is pinned. An unknown host is ignored."""
        vis = set(self._visible_hosts)
        if not vis and self.active_host:
            vis = {self.active_host}
        return [h for h in self.graphs if h in vis]

    def _rmap(self) -> dict:
        """The node dict to resolve tree rows against: the rendered-host union
        while a forest is shown, else the active host's nodes."""
        return self._rnodes if self._rnodes else self.nodes

    # ── duplicate groups (repeat visits of one request) ──────────────
    def _group_head(self, url):
        """The first node of `url`'s duplicate group (its `dup_of`), or `url`
        itself when it isn't a duplicate (or its first node is gone)."""
        nodes = self._rmap()
        n = nodes.get(url)
        head = getattr(n, 'dup_of', None) if n is not None else None
        return head if head and head != url and head in nodes else url

    def _dup_members(self, head):
        """The duplicates of `head` (not head itself), in dup_index order."""
        nodes = self._rmap()
        dups = [u for u, n in nodes.items()
                if u != head and getattr(n, 'dup_of', None) == head]
        return sorted(dups, key=lambda u: getattr(nodes[u], 'dup_index',
                                                   0) or 0)

    def _in_group(self, url):
        """True when `url` belongs to a duplicate group (head or duplicate)."""
        head = self._group_head(url)
        return head != url or bool(self._dup_members(head))

    def _group_child_holder(self, iid):
        """The row a duplicate group's children hang off — its LAST variant (or
        the head when it has no duplicates)."""
        head = self._group_head(iid)
        members = self._dup_members(head)
        return members[-1] if members else head

    def _toggle_group(self, iid):
        """Expand/collapse a duplicate group: its children all hang off the
        group's LAST variant, so toggle that row."""
        holder = self._group_child_holder(iid)
        if self.tree.exists(holder):
            self.tree.item(holder, open=not self.tree.item(holder, 'open'))

    def _empty(self):
        """Clear every row from the tree (empty state)."""
        try:
            for iid in self.tree.get_children(''):
                self.tree.delete(iid)
        except Exception:
            pass

    def _expand_all(self):
        """Open every node in the tree."""
        for iid in self._iter_iids():
            self.tree.item(iid, open=True)

    def _collapse_all(self):
        """Collapse every node in the tree."""
        for iid in self._iter_iids():
            self.tree.item(iid, open=False)

    def _open_console(self):
        """Open the Console seeded with the selected node's address (if any)."""
        if not self.on_open_console:
            return
        url = None
        sel = self.selected
        if sel:
            node = self.nodes.get(sel) or self._rnodes.get(sel)
            url = (getattr(node, 'req_url', '') or getattr(node, 'url', '')
                   or sel) if node else sel
        self.on_open_console(url)

    # ── Per-host graph models ─────────────────────────────────────
    @staticmethod
    def _host_of(url: str) -> str:
        """Host (no port) for a node URL; '' falls back to a single bucket."""
        try:
            return _host_only(urlparse(url).netloc) or '(local)'
        except Exception:
            return '(local)'

    # Options ▸ Filter ▸ By status code rows: (key, label). '4xx' is every 4xx
    # but 404 (its own row); 'none' = no response / no valid status.
    _STATUS_FILTERS = (('1xx', '1xx Informational'), ('2xx', '2xx Success'),
                       ('3xx', '3xx Redirection'), ('404', '404 Not Found'),
                       ('4xx', '4xx Client error (other)'),
                       ('5xx', '5xx Server error'), ('none', 'No response'))

    @staticmethod
    def _status_key(status) -> str:
        """The By-status-code filter key for a response status."""
        try:
            st = int(status)
        except (TypeError, ValueError):
            return 'none'
        if st == 404:
            return '404'
        if 100 <= st <= 599:
            return '%dxx' % (st // 100)
        return 'none'

    def _default_config(self) -> dict:
        """Per-graph control state at its defaults (each subdomain starts here)."""
        return {'types': {k: True for k in ('page', 'file', 'redirect', 'script',
                                            'endpoint', 'shell')},
                'show_dups': True, 'show_404': False,
                'status': {k: True for k, _l in self._STATUS_FILTERS
                           if k != '404'}}

    def _new_model(self, host: str) -> dict:
        """Build a fresh, empty per-host model for `host`."""
        return {'host': host, 'nodes': {}, 'selected': None,
                'dirty': True, 'config': self._default_config()}

    def _read_config(self) -> dict:
        """Snapshot the shared filter widgets into a plain dict (per-graph save)."""
        return {'types': {k: v.get() for k, v in self.type_vars.items()},
                'show_dups': self.show_dups_var.get(),
                'show_404': self.show_404_var.get(),
                'status': {k: v.get() for k, v in self.status_vars.items()
                           if k != '404'}}

    def _apply_config(self, cfg: dict):
        """Push a saved per-graph config back into the shared filter widgets."""
        for k, v in cfg.get('types', {}).items():
            if k in self.type_vars:
                self.type_vars[k].set(v)
        self.show_dups_var.set(bool(cfg.get('show_dups', True)))
        self.show_404_var.set(bool(cfg.get('show_404', False)))
        status = cfg.get('status', {})
        for k, v in self.status_vars.items():
            if k != '404':
                v.set(bool(status.get(k, True)))

    def _save_active(self):
        """Persist the active graph's working set into its model."""
        if self.active_host is None or self.active_host not in self.graphs:
            return
        m = self.graphs[self.active_host]
        m['nodes'] = self.nodes
        m['selected'] = self.selected
        m['config'] = self._read_config()

    def _ensure_graph(self, host: str) -> dict:
        """Return the model for `host`, creating it (and its Subdomains entry) on
        first sight. The first host seen becomes the active/primary graph."""
        m = self.graphs.get(host)
        if m is None:
            m = self.graphs[host] = self._new_model(host)
            self._add_subdomain_entry(host)
            if self.active_host is None:
                self._activate(host)
        return m

    def _activate(self, host: str):
        """Switch the displayed tree to `host`: save the current one, rebind the
        node dict to the target model, restore its filters and rebuild the tree."""
        if host not in self.graphs or host == self.active_host:
            return
        self._save_active()
        m = self.graphs[host]
        self.active_host = host
        hub = getattr(self, 'search_hub', None)
        if hub is not None:
            hub.close()                  # its rows belong to the other site
        self.nodes = m['nodes']
        self.selected = m['selected']
        self._apply_config(m['config'])
        self._set_subdomain_label(host)
        m['dirty'] = False
        self._rebuild_tree()

    def add_node(self, node: SiteNode):
        """Add (or replace) `node` in its host's model. Schedules a (debounced)
        tree rebuild when the node's host is currently rendered (the active host,
        or any ticked domain in a multi-domain forest), else marks that host's
        model dirty."""
        host = self._host_of(node.url)
        m = self._ensure_graph(host)
        shown = host in self._render_hosts()
        if self._fold_locale_variant(m, node):
            if shown:
                self._schedule_build()
            else:
                m['dirty'] = True
            return
        m['nodes'][node.url] = node
        if shown:
            self._schedule_build()
        else:
            m['dirty'] = True

    def _fold_locale_variant(self, m, node: SiteNode) -> bool:
        """Collapse per-locale variants of one endpoint into a single node to cut
        map noise (…/en/auth, …/pt/auth → one node carrying the others in
        locale_variants). Returns True when `node` was folded into an existing
        representative and should NOT be added as its own row.

        Only runs during a live scan — loading a saved graph or adding an
        edited/Repeater node reproduces nodes verbatim."""
        if not self._scanning or node.edited or getattr(node, 'dup_of', None):
            return False
        canon, loc = _canonical_locale_url(node.url)
        if canon is None:
            return False
        reps = m.setdefault('locale_rep', {})
        rep_url = reps.get(canon)
        if rep_url is None or rep_url == node.url or rep_url not in m['nodes']:
            reps[canon] = node.url
            if loc and loc not in node.locale_variants:
                node.locale_variants = [loc] + [
                    l for l in node.locale_variants if l != loc]
            return False
        rep = m['nodes'][rep_url]
        if loc and loc not in rep.locale_variants:
            rep.locale_variants.append(loc)
        return True

    # ── rebuild (debounced during scans) ──────────────────────────────
    def _schedule_build(self):
        """Coalesce the burst of add_node() calls during a scan into a few tree
        rebuilds (the debounce grows with the node count)."""
        if self._build_id is None:
            cap = 2000 if self._scanning else 400
            delay = int(min(cap, 100 + 0.5 * len(self.nodes)))
            # A slow rebuild waits three times its length, so the UI stays usable
            # however many rows are shown.
            delay = max(delay, int(getattr(self, '_build_secs', 0) * 3000))
            self._build_id = self.after(delay, self._do_build)

    def _do_build(self):
        """Rebuild the active host's tree (deferred entry point used by the
        debounce timer and a few direct callers)."""
        self._build_id = None
        started = time.monotonic()
        self._rebuild_tree()
        self._build_secs = time.monotonic() - started

    def node_count(self) -> int:
        """The active graph's nodes, not counting 404 probes: the 'Nodes:' figure is
        what was found, not how many guesses a sweep made."""
        return sum(not getattr(n, 'probe_miss', False) for n in self.nodes.values())

    def _redraw(self, *_):
        """Rebuild the tree now (filter change / immediate refresh)."""
        self._rebuild_tree()

    def _rebuild_tree(self):
        """Rebuild the whole tree from every rendered host's nodes + parent links,
        honouring the type filters and preserving expansion + selection. Several
        hosts show at once (a forest): each host's roots land at top level, its
        tree contiguous, so every ticked domain appears as its own first node."""
        tree = self.tree
        prev_expanded = {iid for iid in self._iter_iids()
                         if tree.item(iid, 'open')}
        had_any = bool(prev_expanded or tree.get_children(''))
        sel = self.selected
        self._empty()
        # Union of the rendered hosts' nodes (graph order → each host contiguous).
        render = {}
        for h in self._render_hosts():
            render.update(self.graphs.get(h, {}).get('nodes', {}))
        self._rnodes = render
        if not render:
            return
        enabled = {t for t, v in self.type_vars.items() if v.get()}
        statuses = {k for k, v in self.status_vars.items() if v.get()}
        visible = {url: n for url, n in render.items()
                   if (n.node_type or 'page') in enabled
                   and self._status_key(n.resp_status) in statuses}
        if not visible:
            return

        # Duplicate groups: each first node → its visible duplicates (in
        # dup_index order). Duplicates are inserted right after their first node,
        # as its siblings; everything below a duplicate hangs off the first node.
        groups = {}
        for url in visible:
            head = self._group_head(url)
            if head != url and head in visible:
                groups.setdefault(head, []).append(url)
        for head, dups in groups.items():
            dups.sort(key=lambda u: getattr(render[u], 'dup_index', 0) or 0)
        # alias: group member → the row that stands in for it (used for row
        # selection / dedup). Hidden (Options ▸ Show duplicates off): every member
        # → the group's LAST duplicate, the only row drawn for the group.
        # child_rep: group member → the row a CHILD of that member hangs off. The
        # cluster's children hang off its LAST variant so they render at the
        # BOTTOM of the group (below every variant row), not wedged under the
        # first one.
        if self.show_dups_var.get():
            alias = {}
            child_rep = {m: dups[-1]
                         for head, dups in groups.items()
                         for m in [head] + dups}
        else:
            alias = {}
            child_rep = {}
            for head, dups in groups.items():
                last = dups[-1]
                for m in [head] + dups[:-1]:
                    alias[m] = last
                    visible.pop(m, None)
                alias[last] = last
            groups = {}
        self._row_alias = {m: r for m, r in alias.items() if m != r}
        dup_set = {u for dups in groups.values() for u in dups}

        def visible_parent(url):
            """The nearest visible ancestor's iid for `url`, or '' for a root.
            A group member's parent link is read from the group's first node; an
            ancestor that is a group member resolves to the row its children hang
            off (the group's last variant when shown, its only row when hidden)."""
            if url in alias:
                url = self._group_head(url)
            p = render[url].parent_url if url in render else None
            seen = set()
            while p and p not in seen:
                seen.add(p)
                p = child_rep.get(p, alias.get(p, p))
                if p in visible:
                    return p
                q = self._group_head(p) if (p in alias or p in child_rep) else p
                p = render[q].parent_url if q in render else None
            return ''

        inserted = set()
        pending = set()

        def insert(url):
            """Insert `url` (after its visible parent), recursing parents first.
            A parent cycle (a node reached again while its own ancestors are
            still being inserted) is broken by making that node a root."""
            if url in inserted or url in pending:
                return
            # `pending` holds only the active recursion path (ancestors still
            # being inserted), so an already-inserted parent is never a cycle.
            pending.add(url)
            try:
                parent_iid = visible_parent(url)
                if parent_iid in pending:
                    parent_iid = ''
                if parent_iid and parent_iid not in inserted:
                    # A variant row is inserted via its head (which lays down the
                    # whole group); recurse through the head so the holder exists.
                    anchor = (self._group_head(parent_iid)
                              if parent_iid in dup_set else parent_iid)
                    insert(anchor)
                    if parent_iid not in inserted:
                        parent_iid = ''
                node = visible[url]
                kw = {'text': ' ' + self._node_label(node)}
                img = self._icon_for(node)
                if img is not None:
                    kw['image'] = img
                try:
                    tree.insert(parent_iid, 'end', iid=url, **kw)
                    inserted.add(url)
                except tk.TclError:
                    pass
                # Keep the group adjacent: its duplicates follow right after.
                for dup in groups.get(url, ()):
                    insert_dup(dup, parent_iid if url in inserted else '')
            finally:
                pending.discard(url)

        def insert_dup(url, parent_iid):
            """Insert duplicate `url` as the next sibling (under `parent_iid`)."""
            if url in inserted:
                return
            node = visible[url]
            kw = {'text': ' ' + self._node_label(node)}
            img = self._icon_for(node)
            if img is not None:
                kw['image'] = img
            try:
                tree.insert(parent_iid, 'end', iid=url, **kw)
                inserted.add(url)
            except tk.TclError:
                pass

        for url in visible:  # dict order = arrival order (roots and siblings alike)
            if url not in dup_set:
                insert(url)
        # Restore expansion: keep what was open (a hidden group's row inherits
        # its members' state); on the first populated build open everything so
        # the freshly-revealed structure is visible.
        opened = prev_expanded | {alias[i] for i in prev_expanded if i in alias}
        for iid in inserted:
            tree.item(iid, open=(iid in opened or not had_any))
        sel = self._row_alias.get(sel, sel)
        if sel in inserted:
            tree.selection_set(sel)
            tree.see(sel)
        self._fit_column()

    # ── tree column width (keeps the horizontal scrollbar honest) ────
    def _schedule_fit(self, *_):
        """Refit the tree column after an expand/collapse/resize settles."""
        if self._width_id is None:
            self._width_id = self.after_idle(self._fit_column)

    def _fit_column(self):
        """Size the tree column to its widest visible row — indent × depth +
        expand indicator + icon + label text — and never below the viewport, so
        xview can scroll to the end of every label."""
        self._width_id = None
        tree = self.tree
        try:
            from tkinter import font as _tkfont
            style = ttk.Style(tree)
            fnt = _tkfont.Font(font=style.lookup('Treeview', 'font')
                               or C['font'])
            indent = int(style.lookup('Treeview', 'indent') or 20)
        except Exception:
            return
        pad = 15 + self._ICON_PX + 12     # indicator + icon + text padding
        widest = 0
        stack = [(iid, 0) for iid in tree.get_children('')]
        while stack:
            iid, depth = stack.pop()
            w = depth * indent + pad + fnt.measure(tree.item(iid, 'text'))
            widest = max(widest, w)
            if tree.item(iid, 'open'):
                stack.extend((c, depth + 1) for c in tree.get_children(iid))
        try:
            widest = max(widest, tree.winfo_width() - 4)
            if int(tree.column('#0', 'width')) != widest:
                tree.column('#0', width=widest)
        except tk.TclError:
            pass

    def delete_node(self, url: str) -> bool:
        """Remove `url` from its own host's model (it may be a non-active host in
        a multi-domain forest) and rebuild. Returns False if the URL isn't
        tracked. The caller handles UI side effects (count/status)."""
        nodes = self.graphs.get(self._host_of(url), {}).get('nodes')
        if not nodes or url not in nodes:
            if url not in self.nodes:
                return False
            nodes = self.nodes
        nodes.pop(url, None)
        if self.selected == url:
            self.selected = None
        self._rebuild_tree()
        return True

    # ── delete (any node) + undo ─────────────────────────────────────
    def _nodes_for(self, url):
        """The host model dict that holds `url` (active host's or another host's
        in a forest), or None when the URL isn't tracked."""
        nodes = self.graphs.get(self._host_of(url), {}).get('nodes')
        if nodes and url in nodes:
            return nodes
        return self.nodes if url in self.nodes else None

    def _descendants(self, url, nodes):
        """`url` plus every node transitively parented under it within `nodes`
        (so deleting a node takes its whole subtree)."""
        out = {url}
        changed = True
        while changed:
            changed = False
            for u, n in nodes.items():
                if u not in out and getattr(n, 'parent_url', None) in out:
                    out.add(u)
                    changed = True
        return out & set(nodes)

    def _delete_urls(self, urls):
        """Delete each url in `urls` with its whole subtree, across hosts. The
        removed (host, url, node) triples are pushed as ONE undo batch. Returns
        the number of nodes removed."""
        batch, seen = [], set()
        for url in urls:
            nodes = self._nodes_for(url)
            if nodes is None:
                continue
            host = self._host_of(url)
            for u in self._descendants(url, nodes):
                if (host, u) in seen:
                    continue
                seen.add((host, u))
                node = nodes.pop(u, None)
                if node is not None:
                    batch.append((host, u, node))
        if not batch:
            return 0
        self._undo_stack.append(batch)
        self._after_delete()
        return len(batch)

    def delete_selected(self):
        """Delete every selected node (and its subtree). Returns the count."""
        return self._delete_urls(list(self.tree.selection()))

    def delete_all_nodes(self):
        """Delete all: the SHOWN domain (the one picked in the Domain dropdown, or
        every one of a forest restored by undo) loses all its nodes AND is removed
        from the dropdown — like the old Clear, but limited to what is on screen.
        Hidden domains are kept untouched. One undo batch restores the
        domains and their nodes. Returns the number of nodes removed."""
        hosts = self._render_hosts()
        if not hosts:
            return 0
        batch = []
        for host in hosts:
            # The domain itself, with how it was shown (restored by undo).
            batch.append((host, None, {'active': host == self.active_host,
                                       'ticked': host in self._visible_hosts}))
            m = self.graphs.get(host) or {}
            nodes = self.nodes if host == self.active_host else m.get('nodes', {})
            for u, node in list(nodes.items()):
                batch.append((host, u, node))
            nodes.clear()
        self._drop_hosts(hosts)
        self._undo_stack.append(batch)
        self._after_delete()
        return sum(1 for _h, u, _n in batch if u is not None)

    def delete_all_domains(self):
        """Delete EVERY domain (shown or hidden) and all of its nodes, as one
        undo batch. Like `delete_all_nodes` but across all domains in the panel,
        not just the ones on screen. Returns the number of nodes removed."""
        hosts = list(self.graphs)
        if not hosts:
            return 0
        batch = []
        for host in hosts:
            batch.append((host, None, {'active': host == self.active_host,
                                       'ticked': host in self._visible_hosts}))
            m = self.graphs.get(host) or {}
            nodes = self.nodes if host == self.active_host else m.get('nodes', {})
            for u, node in list(nodes.items()):
                batch.append((host, u, node))
            nodes.clear()
        self._drop_hosts(hosts)
        self._undo_stack.append(batch)
        self._after_delete()
        return sum(1 for _h, u, _n in batch if u is not None)

    def _drop_hosts(self, hosts):
        """Remove `hosts`' models and Domains-dropdown entries. When the active
        host goes, the first remaining domain becomes active; with none left the
        panel is back to its empty state (dropdown disabled, default filters)."""
        for h in hosts:
            self.graphs.pop(h, None)
            if h in getattr(self, '_subdomain_hosts', []):
                self._subdomain_hosts.remove(h)
            self._visible_hosts.discard(h)
        self._rnodes = {}
        if self.active_host in hosts:
            self.active_host = None
            self.nodes = {}
            self.selected = None
            if self.graphs:
                self._activate(next(iter(self.graphs)))
            else:
                self._apply_config(self._default_config())
                if hasattr(self, '_subdomain_var'):
                    self._subdomain_var.set('')
        if not getattr(self, '_subdomain_hosts', None) \
                and hasattr(self, 'subdomain_btn'):
            self.subdomain_btn.config(state='disabled')

    def can_undo(self) -> bool:
        return bool(self._undo_stack)

    def undo_delete(self):
        """Re-insert the most recently deleted batch. Returns the count, or 0."""
        if not self._undo_stack:
            return 0
        batch = self._undo_stack.pop()
        reactivate = None
        for host, url, node in batch:
            # Re-creates a domain removed by Delete all (model + dropdown entry).
            m = self._ensure_graph(host)
            if url is None:                     # the domain marker: how it showed
                if node.get('ticked'):
                    self._visible_hosts.add(host)
                if node.get('active'):
                    reactivate = host
                continue
            m['nodes'][url] = node
            if host == self.active_host:
                self.nodes[url] = node
        if reactivate is not None and reactivate != self.active_host:
            self._activate(reactivate)
        self._after_delete()
        return sum(1 for _h, u, _n in batch if u is not None)

    def _after_delete(self):
        """Rebuild the tree and drop any stale selection / inspector node."""
        self._rebuild_tree()
        if self.selected is not None and not self.tree.exists(self.selected):
            self.selected = None
        ip = self.info_panel
        if (ip is not None and getattr(ip, 'node', None) is not None
                and ip.node.url not in self._rmap()):
            ip.clear()
        if self.on_deleted:
            self.on_deleted()

    def clear(self):
        """Drop every per-host model and reset to an empty active tree."""
        self.graphs = {}
        self.active_host = None
        self._reset_subdomain_menu()
        self.nodes = {}
        self.selected = None
        # Clearing the tree deselects the node, so reset the Node Inspector too.
        info = getattr(self, 'info_panel', None)
        if info is not None:
            try:
                info.clear()
            except Exception:
                pass
        self._apply_config(self._default_config())
        for attr in ('_build_id', '_settle_id', '_width_id'):
            tid = getattr(self, attr, None)
            if tid is not None:
                try:
                    self.after_cancel(tid)
                except Exception:
                    pass
                setattr(self, attr, None)
        self._empty()

    def set_scanning(self, scanning: bool):
        """Mark whether a scan is streaming (loosens the rebuild debounce). On the
        scan finishing, force one final rebuild so the tree settles."""
        self._scanning = bool(scanning)
        if not scanning:
            self._schedule_build()

    # ── Options + Subdomain dropdown items ────────────────────────────
    def _selected_nodes(self):
        """The SiteNodes for the currently-selected tree rows (0, 1 or 2+), in
        selection order. Used by Compare."""
        rmap = self._rmap()
        return [rmap[u] for u in self.tree.selection() if u in rmap]

    def _compare_nodes(self, which):
        """Diff the two selected nodes' requests or responses in the same diff
        dialog the History popup uses."""
        nodes = self._selected_nodes()
        if len(nodes) != 2:
            warn_unavailable(self, 'Compare',
                             'Select exactly two nodes to compare '
                             '(Ctrl-click the second).\n'
                             'Currently selected: %d.' % len(nodes))
            return
        recs = [make_diff_record(n.req_url or n.url or '?',
                                 InfoPanel._fmt_request(n),
                                 InfoPanel._fmt_response(n),
                                 n.req_url or n.url or '') for n in nodes]
        HistoryDiffDialog(self.winfo_toplevel(), recs[0], recs[1], which)

    def _options_items(self):
        """Items for the Options dropdown — view/export commands plus the per-type
        Filter toggles (✓ when shown; clicking one toggles it and reopens)."""
        reopen = lambda: _reopen_menu(self._options_btn)
        items = [(divider('View'), None),
                 ('Expand all', self._expand_all),
                 ('Collapse all', self._collapse_all)]
        items += self._dups_rows(reopen)
        # The body-view checkboxes (shared settings — they re-render the Node
        # Inspector's and every other open request/response box).
        items += media_toggle_rows(crlf=False)
        # View ▸ Structure: which parent each proxied node nests under (last in
        # View, so the next section's divider closes the sub-section).
        items.append((subdivider('Structure'), None))
        items += mark_rows(
            [('links', 'Real'),
             ('navigation', 'By navigation')],
            lambda v: self.structure_mode == v, self._set_structure,
            on='●', off='○')
        # Compare (same as the History popup): select two nodes (Ctrl-click the
        # second), then diff their requests or responses.
        # Always shown (even with nothing selected); a click with 0 or 2+ nodes
        # selected warns instead of acting.
        items.append((divider('Send'), None))
        items.append(('Send to Repeater', self._send_to_repeater))
        items.append(('Send to Fuzzer', self._send_to_fuzzer))
        items.append(('Send to Deobfuscator', self._send_to_deobfuscator))
        items.append(('Send to Disassembler', self._send_to_disassembler))
        items.append(('Send to Clickjacker', self._send_to_clickjacker))
        items.append(('Send to Proto-polluter', self._send_to_protopolluter))
        items.append(('Send to CSRFer', self._send_to_csrfer))
        if self.on_open_console:
            items.append(('Send to Console', self._open_console))
        items.append((divider('Compare'), None))
        items.append(('Compare Requests', lambda: self._compare_nodes('request')))
        items.append(('Compare Responses', lambda: self._compare_nodes('response')))
        # Edit: Rename (one node selected) + Delete (subtree-cascading) + Undo.
        items.append((divider('Edit'), None))
        items += self._edit_rows()
        exports = []
        if self.on_save_json:
            exports.append(('Export current site', self.on_save_json))
        if self.on_save_json_all:
            exports.append(('Export all sites', self.on_save_json_all))
        if self.on_load_json:
            exports.append(('Import site(s)', self.on_load_json))
        if exports:
            items.append((divider('Export / Import'), None))
            items += exports
        items += self._filter_rows(reopen)
        # Tools — the graph has no text box, so the tools open empty.
        items += tools_rows([], self)
        items += guidance_rows()             # Guidance (Tips + AI-Helper) sits last
        items += self.search_hub.rows()
        return items

    def _dups_rows(self, reopen):
        """View ▸ Show duplicates (shared with the Node Inspector's Options ▾);
        a tick reopens the menu it came from via `reopen()`."""
        return mark_rows([('dups', 'Show duplicates')],
                         lambda _v: self.show_dups_var.get(),
                         lambda _v: self._toggle_dups(reopen=reopen))

    def _filter_rows(self, reopen):
        """The Filter section — 'By type' and 'By status code' sub-menus of
        ☑/☐ toggles (shared with the Node Inspector's Options ▾, so with the
        right-click too). A tick reopens the menu it came from via `reopen()`,
        back inside the same sub-menu, so several can be toggled."""
        rows = [(divider('Filter'), None), (subdivider('By type'), None)]
        rows += mark_rows(
            [(t, t) for t in ('page', 'file', 'redirect', 'script',
                              'endpoint', 'shell')],
            lambda v: self.type_vars[v].get(),
            lambda v: self._toggle_filter(v, reopen=reopen))
        rows.append((subdivider('By status code'), None))
        rows += mark_rows(
            self._STATUS_FILTERS, lambda v: self.status_vars[v].get(),
            lambda v: self._toggle_status(v, reopen=reopen))
        return rows

    def _send_single(self, label, opener):
        """Open `opener(toplevel, node, on_save=…)` on the one selected node; with
        0 or 2+ nodes selected, warn instead (the Send actions stay clickable with
        nothing selected)."""
        nodes = self._selected_nodes()
        if len(nodes) != 1:
            warn_unavailable(self, label,
                             'Select exactly one node first.\n'
                             'Currently selected: %d.' % len(nodes))
            return
        info = getattr(self, 'info_panel', None)
        opener(self.winfo_toplevel(), nodes[0],
               on_save=info.on_new_node if info else None)

    def _send_to_repeater(self):
        """Open the Repeater seeded with the one selected node's request."""
        self._send_single('Send to Repeater', inspector.repeater)

    def _send_to_fuzzer(self):
        """Open the Fuzzer seeded with the one selected node's request."""
        self._send_single('Send to Fuzzer', inspector.fuzzer)

    def _send_to_deobfuscator(self):
        """Open the Deobfuscator on the one selected node's response."""
        self._send_single('Send to Deobfuscator', inspector.deobfuscator)

    def _send_to_disassembler(self):
        """Open the WebAssembly Disassembler on the one selected node's response."""
        self._send_single('Send to Disassembler', inspector.disassembler)

    def _send_to_clickjacker(self):
        """Open the Clickjacker on the selected node(s). Several selected nodes
        become several render pages (multistep attacks span pages)."""
        nodes = self._selected_nodes()
        if not nodes:
            warn_unavailable(self, 'Send to Clickjacker',
                             'Select at least one node first.')
            return
        info = getattr(self, 'info_panel', None)
        inspector.clickjacker(self.winfo_toplevel(), nodes[0],
                              on_save=info.on_new_node if info else None,
                              nodes=nodes)

    def _send_to_protopolluter(self):
        """Open the Proto-polluter seeded with the one selected node's URL."""
        self._send_single('Send to Proto-polluter', inspector.protopolluter)

    def _send_to_csrfer(self):
        """Open CSRFer seeded from the one selected node's request (a CSRF PoC is
        built from a single transaction)."""
        self._send_single('Send to CSRFer', inspector.csrfer)

    def _edit_rows(self):
        """The Edit section's rows, shared with the Node Inspector's Options ▾:
        Rename (always shown; a click with 0 or 2+ nodes selected warns, like
        Send to Fuzzer), then the Delete rows."""
        return [('Rename', self._menu_rename)] + self._delete_rows()

    def _menu_rename(self):
        """Edit ▸ Rename: give the one selected node a new NAME — what the Site
        Structure and the inspector's Name field show. Its URL never changes.
        An empty name restores the default (URL-derived) one."""
        nodes = self._selected_nodes()
        if len(nodes) != 1:
            warn_unavailable(self, 'Rename', 'Select exactly one node first.\n'
                             'Currently selected: %d.' % len(nodes))
            return
        node = nodes[0]
        name = ask_text('Rename node', 'Name:', initial=self._node_label(node),
                        parent=self.winfo_toplevel())
        if name is None:
            return
        self.rename_node(node, name)

    def rename_node(self, node, name):
        """Set `node`'s display name ('' or its default name = no custom name),
        then redraw the tree and the inspector showing it."""
        name = (name or '').strip()
        node.custom_name = ''
        if name == self._node_label(node):
            name = ''
        node.custom_name = name
        self._redraw()
        info = getattr(self, 'info_panel', None)
        if info is not None and getattr(info, 'node', None) is node:
            info.show(node)
        # The app's nodes-changed hook: an open Wizard re-labels the node in its
        # Test Scheduler (its tests stay linked by node_id).
        if self.on_deleted:
            try:
                self.on_deleted()
            except Exception:
                dbg_exc('nodes-changed hook after rename', cat='graph')

    def _delete_rows(self):
        """The Delete selected / Delete all / Undo delete menu rows, shared with
        the Node Inspector's Options ▾. Always clickable: a click with nothing to
        act on warns instead."""
        return [('Delete selected', self._menu_delete_selected),
                ('Delete all', self._menu_delete_all),
                ('Delete all domains', self._menu_delete_all_domains),
                ('Undo delete', self._menu_undo_delete)]

    def _menu_delete_selected(self):
        if not self.tree.selection():
            warn_unavailable(self, 'Delete selected',
                             'No node is selected. Select a node first.')
            return
        self.delete_selected()

    def _menu_delete_all(self):
        hosts = self._render_hosts()
        if not hosts:
            warn_unavailable(self, 'Delete all', 'There are no nodes to delete.')
            return
        n = len(hosts)
        detail = ('the shown domain' if n == 1
                  else 'the %d shown domains' % n)
        if not messagebox.askyesno(
                'Delete all nodes',
                'Delete all nodes from %s? (This can be undone with '
                'Undo delete.)' % detail,
                parent=self):
            return
        self.delete_all_nodes()

    def _menu_delete_all_domains(self):
        hosts = list(self.graphs)
        if not hosts:
            warn_unavailable(self, 'Delete all domains',
                             'There are no domains to delete.')
            return
        n = len(hosts)
        detail = 'the domain' if n == 1 else 'all %d domains' % n
        if not messagebox.askyesno(
                'Delete all domains',
                'Delete %s and every node in them? (This can be undone with '
                'Undo delete.)' % detail,
                parent=self):
            return
        self.delete_all_domains()

    def _menu_undo_delete(self):
        if not self.can_undo():
            warn_unavailable(self, 'Undo delete', 'There is no delete to undo.')
            return
        self.undo_delete()

    def _toggle_var(self, var, reopen=None):
        """Flip a filter/view toggle, redraw, and reopen the menu it was picked
        from (default: this panel's Options ▾) so several can be toggled."""
        var.set(not var.get())
        self._redraw()
        (reopen or (lambda: _reopen_menu(self._options_btn)))()

    def _toggle_filter(self, t, reopen=None):
        """Options ▸ Filter ▸ By type: show/hide nodes of type `t`."""
        self._toggle_var(self.type_vars[t], reopen)

    def _toggle_status(self, k, reopen=None):
        """Options ▸ Filter ▸ By status code: show/hide the `k` status class
        ('404' = anything that answered 404; off by default)."""
        self._toggle_var(self.status_vars[k], reopen)

    def _toggle_404(self, _v=None, reopen=None):
        """Filter ▸ By status code ▸ 404: rows for anything that answered 404."""
        self._toggle_status('404', reopen)

    def _toggle_dups(self, _v=None, reopen=None):
        """View ▸ Show duplicates: off collapses each duplicate group to its
        last repeat's row."""
        self._toggle_var(self.show_dups_var, reopen)

    def _set_structure(self, mode):
        """Options ▸ Structure: re-parent every proxy-browsed node to the chosen
        layout — 'links' (real site structure, under the first page that links to
        it) or 'navigation' (the Referer click path) — then rebuild. Crawler /
        manual nodes (no nav_parent/link_parent) are left untouched. Duplicate
        groups are unaffected (grouping is by dup_of, not parent_url)."""
        if mode not in ('links', 'navigation') or mode == self.structure_mode:
            if hasattr(self, '_options_btn'):
                self._options_btn.open_menu()
            return
        self.structure_mode = mode
        try:
            s = load_settings()
            s['graph_structure'] = mode
            save_settings(s)
        except Exception:
            pass
        self._reparent_all()
        self._redraw()
        if hasattr(self, '_options_btn'):
            self._options_btn.open_menu()

    def _reparent_all(self):
        """Point every proxy node's parent_url at the candidate for the active
        structure mode, across all per-host graphs (and the live `self.nodes`)."""
        mode = self.structure_mode
        seen = []
        for m in self.graphs.values():
            seen.append(m.get('nodes', {}))
        if self.nodes not in seen:
            seen.append(self.nodes)
        for nodes in seen:
            for n in nodes.values():
                nav = getattr(n, 'nav_parent', None)
                link = getattr(n, 'link_parent', None)
                if nav is None and link is None:
                    continue              # crawler / manual node — leave as is
                n.parent_url = (link if (mode == 'links' and link is not None)
                                else nav)

    def _subdomain_items(self):
        """Rows for the Domain dropdown — a ●/○ RADIO per host: exactly one
        domain's tree is shown at a time (the one picked)."""
        hosts = getattr(self, '_subdomain_hosts', [])
        shown = set(self._render_hosts())
        return mark_rows([(h, h) for h in hosts], lambda h: h in shown,
                         self._pick_subdomain, on='●', off='○')

    def show_host(self, host):
        """Make `host`'s tree the active (and only shown) one — a new scan of it
        must be visible."""
        self._visible_hosts = set()
        if host == self.active_host:
            self._rebuild_tree()
        self._activate(host)

    def _pick_subdomain(self, host):
        """Domain ▸ <host>: show only `host`'s tree. Reopens the menu so the
        marks refresh."""
        if host in self.graphs:
            self.show_host(host)
        self.subdomain_btn.open_menu()

    # ── Subdomains dropdown ───────────────────────────────────────────
    def _add_subdomain_entry(self, host: str):
        """Add a host to the Domain dropdown (idempotent) and enable it. It isn't
        shown until picked (or a scan of it shows it)."""
        if not hasattr(self, '_subdomain_hosts'):
            return
        if host and host not in self._subdomain_hosts:
            self._subdomain_hosts.append(host)
            self.subdomain_btn.config(state='normal')

    def _set_subdomain_label(self, host: str):
        """Track the selected `host` (the button always shows a static 'Subdomain
        ▾' — the chosen subdomain is not displayed)."""
        self._subdomain_var.set(host)

    def _reset_subdomain_menu(self):
        """Clear and disable the Domains dropdown (no hosts discovered yet)."""
        self._subdomain_hosts = []
        self._visible_hosts = set()
        self._rnodes = {}
        if hasattr(self, 'subdomain_btn'):
            self.subdomain_btn.config(state='disabled')
        if hasattr(self, '_subdomain_var'):
            self._subdomain_var.set('')

    def ensure_graph(self, host: str):
        """Public hook so the app can pre-create a subdomain's model (and its
        dropdown entry) on the UI thread before its scan streams nodes in."""
        if host:
            self._ensure_graph(self._host_of('https://' + host
                                             if '://' not in host else host))

    # ── scope (owned by the toolbar) ──────────────────────────────────
    def scope_text(self) -> str:
        """Current scope text (used by the app to constrain crawl + proxy)."""
        return self._scope_var.get().strip()

    def set_scope(self, text: str):
        """Set the scope field text."""
        self._scope_var.set(text or '')

    # ── search (Options ▾ ▸ Search) ───────────────────────────────────
    def _node_search_text(self, iid):
        """Everything Search looks at for a tree node: URL, title, request
        (line, headers, body) and response (status, headers, body)."""
        node = self._rmap().get(iid)
        if node is None:
            return iid
        parts = [iid, getattr(node, 'title', '') or '',
                 getattr(node, 'req_method', '') or '',
                 getattr(node, 'req_url', '') or '']
        for attr in ('req_headers', 'resp_headers'):
            h = getattr(node, attr, None) or {}
            if isinstance(h, dict):
                parts += ['%s: %s' % kv for kv in h.items()]
        for attr in ('req_body', 'resp_body', 'resp_status', 'resp_reason'):
            v = getattr(node, attr, None)
            if isinstance(v, bytes):
                v = v.decode('utf-8', 'replace')
            if v is not None:
                parts.append(str(v))
        return '\n'.join(parts)

    def _inspector_boxes(self):
        ip = getattr(self, 'info_panel', None)
        if ip is None:
            return []
        return [getattr(ip, n, None) for n in
                ('req_txt', 'req_body_txt', 'resp_txt', 'resp_body_txt')]

    def _inspector_reveal(self, box):
        ip = getattr(self, 'info_panel', None)
        nb = getattr(ip, '_nb', None)
        if nb is not None:
            notebook_revealer(nb)(box)

    # ── selection ─────────────────────────────────────────────────────
    def _on_tree_select(self, _evt=None):
        """Tree-selection handler → drive the inspector via on_select."""
        sel = self.tree.selection()
        if not sel:
            return
        url = sel[0]
        self.selected = url
        rmap = self._rmap()
        if self.on_select and url in rmap:
            self.on_select(rmap[url])

    def _select_and_center(self, url: str):
        """Select `url`, open its ancestors and scroll it into view."""
        if url not in self._rmap():
            return
        if not self.tree.exists(url):
            self._rebuild_tree()
        if not self.tree.exists(url):
            url = self._row_alias.get(url, url)     # hidden duplicate → its row
        if not self.tree.exists(url):
            return
        p = self.tree.parent(url)
        while p:
            self.tree.item(p, open=True)
            p = self.tree.parent(p)
        self.selected = url
        self.tree.selection_set(url)
        self.tree.see(url)
        rmap = self._rmap()
        if self.on_select and url in rmap:
            self.on_select(rmap[url])

    def _on_tree_click(self, ev):
        """Single left-click SELECTS only — never expands/collapses. Clicking
        empty space clears the selection; clicking the disclosure triangle selects
        the row instead of toggling it (expand/collapse is on double-click now, so
        one click can't both select and toggle). Other row clicks fall through to
        the native single-click selection."""
        row = self.tree.identify_row(ev.y)
        if not row:
            self._deselect()
            return
        if 'indicator' in str(self.tree.identify_element(ev.x, ev.y)):
            self.tree.selection_set(row)
            self.tree.focus(row)
            return 'break'      # suppress the native single-click toggle

    def _on_tree_double(self, ev):
        """Double left-click expands/collapses. For a duplicate group every row
        toggles the group (its children hang off the first node); for a normal
        node it toggles that row. Returns 'break' so the native double-click
        toggle doesn't also fire (which would cancel ours out)."""
        row = self.tree.identify_row(ev.y)
        if not row:
            return 'break'
        if self.show_dups_var.get() and self._in_group(row):
            self._toggle_group(row)
        else:
            self.tree.item(row, open=not self.tree.item(row, 'open'))
        return 'break'

    def _deselect(self, *_):
        """Clear the current selection and notify the app."""
        sel = self.tree.selection()
        if sel:
            self.tree.selection_remove(sel)
        if self.selected is not None:
            self.selected = None
            if self.on_deselect:
                self.on_deselect()

    # ── right-click context menus ─────────────────────────────────────
    def _on_right_click(self, ev):
        """Post the per-node tool menu when right-clicking a row, else open the
        Options dropdown at the cursor."""
        set_rc_clip_widget(None)      # the tree isn't a text box — no Copy/Paste
        iid = self.tree.identify_row(ev.y)
        if not iid:
            self._options_btn.open_menu(ev.x_root, ev.y_root)
            return
        # Keep an existing multi-selection untouched so right-click never
        # deselects; only (re)point at the clicked row when 0 or 1 was selected.
        if len(self.tree.selection()) < 2:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.tree.focus(iid)
            self.selected = iid
            rmap = self._rmap()
            if self.on_select and iid in rmap:
                self.on_select(rmap[iid])
        # Show the SAME menu as the Node Inspector's Options ▾ for this node — the
        # on_select above has already pointed the inspector at it, so its items
        # (Open Shell on shell nodes, the Encode/Decode·Sign·Crack toolkit, …) are
        # exactly those of the inspector.
        if self.info_panel is not None:
            self.info_panel._opt_btn.open_menu(ev.x_root, ev.y_root)

    def _build_node_menu(self, url):
        """A context menu of the inspector's per-node tools for the node at `url`,
        delegating to the InfoPanel (which targets the selected node). Open Shell
        is disabled unless the node is a shell; Delete Node unless user-created."""
        info = self.info_panel
        if info is None:
            return None
        node = self._rmap().get(url)
        is_shell = bool(node and node.node_type == 'shell')
        deletable = bool(node and getattr(node, 'edited', False))
        m = tk.Menu(self, tearoff=0, bg=C['btn'], fg=C['black'],
                    activebackground=C['sel_bg'], activeforeground=C['sel_fg'],
                    font=C['font'])
        m.add_command(label='Open in Browser', command=info._open_in_browser)
        m.add_separator()
        m.add_command(label='Send to Repeater', command=info._open_repeater)
        m.add_command(label='Send to Fuzzer', command=info._open_fuzzer)
        m.add_separator()
        m.add_command(label='Sheller', command=info._set_shell)
        m.add_command(label='Open Shell', command=info._open_shell,
                      state=('normal' if is_shell else 'disabled'))
        if self.on_delete:
            m.add_separator()
            m.add_command(label='Delete Node', command=self.on_delete,
                          state=('normal' if deletable else 'disabled'))
        self._arm_ctx_dismiss(m)
        self._node_menu = m
        return m

    def _arm_ctx_dismiss(self, menu):
        """Give `menu` (a right-click context menu or the Options dropdown) the same
        hover-driven open/close behaviour as every other menu: suboptions open on
        hover, stepping back to a parent closes its submenus, and the tree closes
        once the pointer is outside every box."""
        arm_menu_autoclose(menu, self)

    def _schedule_menu_dismiss(self):
        """Arm the deferred dismiss of the current context menu."""
        self._cancel_menu_dismiss()
        if self._ctx_menu is None:
            return
        self._menu_dismiss_after = self.after(140, self._do_ctx_dismiss)

    def _cancel_menu_dismiss(self):
        """Cancel any pending context-menu dismiss timer."""
        if getattr(self, '_menu_dismiss_after', None) is not None:
            try:
                self.after_cancel(self._menu_dismiss_after)
            except Exception:
                pass
            self._menu_dismiss_after = None

    def _do_ctx_dismiss(self):
        """Close the current context menu — the timer fired without re-entry."""
        self._menu_dismiss_after = None
        m, self._ctx_menu = self._ctx_menu, None
        if m is not None:
            self._dismiss_menu(m)

    def _dismiss_menu(self, menu):
        """Unpost a context menu and drop its grab (best effort)."""
        try:
            menu.unpost()
        except tk.TclError:
            pass
        try:
            menu.grab_release()
        except tk.TclError:
            pass

    def all_graphs(self) -> dict:
        """{host: [SiteNode, ...]} for every discovered model (incl. the active
        one). Used by the app's 'Export all sites'."""
        return {h: list(m['nodes'].values()) for h, m in self.graphs.items()}


# ─────────────────────────────────────────────
# Data In / Data Out — a node's parameters reframed as a dataflow:
#   • Data In  : the GET/POST data that was used to *fetch* this node
#                (the data entering the node).
#   • Data Out : every sendable parameter the node *exposes* — form fields
#                (with their method/action) and parameterized outbound links
#                (the data the node can send onward / the Repeater can insert).
# ─────────────────────────────────────────────






# ─────────────────────────────────────────────
# Panel 2 – Node Inspector
# ─────────────────────────────────────────────
_SURFACE_HELP = (
    'The inputs on the selected request and response that are worth testing — '
    'parameters, headers, cookies and other injection points MitMagick found, '
    'the most promising first. Each row is a lead to probe, not a confirmed '
    'vulnerability; its colour marks severity.')


class InfoPanel(tk.Frame):
    """The node-inspector panel: shows the selected SiteNode's URL, metadata,
    parameters and request/response, and hosts the Repeater and Fuzzer actions.
    (AI analysis lives in the Wizard's "Analyze Node".) `on_new_node` reports
    nodes the Repeater/Fuzzer create back to the application."""
    def __init__(self, parent, ai: "ollama", on_new_node=None,
                 on_open_browser=None, on_open_console=None, **kw):
        """Store the AI client and callbacks, then build the widgets.
        `on_new_node(node)` reports a node the tools create back to the app (also
        Sheller's Save in Site Structure). `on_open_browser(node)` opens the
        node's URL in a proxied browser."""
        super().__init__(parent, bg=C['bg'], relief='ridge', bd=2, **kw)
        self.ai = ai
        self.on_new_node = on_new_node
        self.on_open_browser = on_open_browser
        self.on_open_console = on_open_console
        self.node: SiteNode | None = None
        # Set by the app so single-node actions can warn when several nodes are
        # selected in the Site Structure tree.
        self.graph_panel = None
        self._build()

    def _single_only(self, what: str) -> bool:
        """True when a single-node action may proceed. When two or more nodes are
        selected in the Site Structure tree, warn and return False — these actions
        operate on one node at a time."""
        gp = getattr(self, 'graph_panel', None)
        if gp is not None and len(gp.tree.selection()) > 1:
            messagebox.showinfo(
                'Single node only',
                f'"{what}" works on one node at a time.\n'
                'Select a single node first.')
            return False
        return True

    def _build(self):
        """Build the inspector layout: title bar, scrollable detail fields, the
        request/response views and the action buttons."""
        tb = _titlebar(self, 'Node Inspector')
        tb.pack(fill='x')

        # Notebook lives in a container so the action buttons can sit on the
        # same level as the tabs (top-right, over the empty tab strip).
        container = tk.Frame(self, bg=C['bg'])
        container.pack(fill='both', expand=True)
        nb = ttk.Notebook(container)
        nb.pack(fill='both', expand=True, padx=2, pady=2)
        self.nb = nb
        btns = tk.Frame(container, bg=C['bg'])
        # Position the Options button at the top-right, over the empty tab-strip
        # band, with a small even margin to the panel edge (matching the site
        # structure / proxy panels).
        btns.place(relx=1.0, rely=0.0, anchor='ne', x=-6, y=2)
        # Per-node actions in a single static-labelled "Options ▾" dropdown
        # (scroll_menu — same look/animation and natural size as every other
        # panel's Options dropdown).
        self._opt_btn = scroll_menu(btns, 'Options', self._opt_items, width=10)
        self._opt_btn.pack(side='left')

        # Tab: Overview
        t0 = tk.Frame(nb, bg=C['bg'])
        nb.add(t0, text='Overview')
        self.ov_vars = {}
        self._ov_t0 = t0
        self._ov_top_gap = 0
        # Two pairs per row, every field the same width:
        #   Name | Length,  Status | Time,  Content-Type | URL
        for lbl, key, r, c in [
            ('Name',         'name',   1, 0),
            ('Length',       'length', 1, 2),
            ('Status',       'status', 2, 0),
            ('Time',         'time',   2, 2),
            ('Content-Type', 'ctype',  3, 0),
            ('URL',          'url',    3, 2),
        ]:
            tk.Label(t0, text=lbl + ':', bg=C['bg'], font=C['font_b'],
                     anchor='w').grid(row=r, column=c, sticky='w', padx=6, pady=1)
            v = tk.StringVar(value='')
            self.ov_vars[key] = v
            e = Entry95(t0, textvariable=v, width=24, state='readonly',
                        readonlybackground=C['window'])
            self._ov_no_highlight(e)
            e.grid(row=r, column=c + 1, sticky='ew', padx=6, pady=1)

        # A spacer row above the fields: align_fields_to() sets its height, which
        # moves the fields down — and, as the attack-surface list takes the rest,
        # shortens it by the same amount.
        t0.rowconfigure(0, minsize=0)
        # Both field columns share one size group: every field is the same width.
        t0.columnconfigure(1, weight=1, uniform='ov_field')
        t0.columnconfigure(3, weight=1, uniform='ov_field')

        # Possible Attack Surface: passive leads worked out from the node's
        # request/response (surface.py) — one row per finding, most likely first.
        tk.Label(t0, text='Possible Attack Surface:', bg=C['bg'],
                 font=C['font_b']).grid(
            row=5, column=0, columnspan=4, sticky='w', padx=6, pady=(6, 1))
        lf = tk.Frame(t0, bg=C['bg'])
        lf.grid(row=6, column=0, columnspan=4, sticky='nsew', padx=6, pady=2)
        t0.rowconfigure(6, weight=1)
        lf.rowconfigure(0, weight=1)
        lf.columnconfigure(0, weight=1)
        self.surface_lb = tk.Listbox(lf, bg=C['window'], fg=C['black'],
                                   font=C['mono'], selectbackground=C['sel_bg'],
                                   selectforeground=C['sel_fg'], relief='sunken',
                                   bd=2, activestyle='none', highlightthickness=0)
        sb = tk.Scrollbar(lf, orient='vertical', command=self.surface_lb.yview)
        # A row never wraps, so a long finding runs off the right edge: a
        # horizontal scrollbar lets it be read without widening the inspector.
        hsb = tk.Scrollbar(lf, orient='horizontal')
        hscroll_link(self.surface_lb, hsb)
        self.surface_lb.config(yscrollcommand=sb.set, xscrollcommand=hsb.set)
        self.surface_lb.grid(row=0, column=0, sticky='nsew')
        sb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        bind_listbox_escape_deselect(self.surface_lb)   # Esc clears the selection
        # Hover text describes the list as a whole, not the row under the pointer.
        attach_tooltip(self.surface_lb, _SURFACE_HELP)
        # Rows are coloured by severity; a live style switch repaints them.
        self.surface_lb._on_style = self._recolor_surface

        # Tabs: Request and Response, each on its OWN tab. The Headers|Body labels
        # sit in a row ABOVE the panes (labels_above), so the vertical sash spans
        # only the textboxes' height, not the label row — while still resizing both
        # labels with their panes as it is dragged.
        treq = tk.Frame(nb, bg=C['bg'])
        nb.add(treq, text='Request')
        rqc, self.req_txt, self.req_body_txt = _build_hdr_body_split(
            treq, 'Headers', 'Body', editable=False, labels_above=True)
        rqc.pack(fill='both', expand=True, padx=4, pady=4)

        tresp = tk.Frame(nb, bg=C['bg'])
        nb.add(tresp, text='Response')
        rsc, self.resp_txt, self.resp_body_txt = _build_hdr_body_split(
            tresp, 'Headers', 'Body', editable=False, media=True,
            labels_above=True)
        rsc.pack(fill='both', expand=True, padx=4, pady=4)
        # Options ▾ ▸ Reset view re-centres both tabs' Headers|Body splits.
        self._view_conts = [rqc, rsc]

        # Options ▾ ▸ Search, on the clicked widget: a box (Search) or all four
        # Request / Response boxes (Search all, raising the tab of a match);
        # the Possible Attack Surface list: its selected rows / every row.
        # Confined to the inspector.
        self._nb = nb
        self.search_bar = SearchHub(
            self, reveal=notebook_revealer(nb),
            groups=[lambda: [self.req_txt, self.req_body_txt,
                             self.resp_txt, self.resp_body_txt]])
        # Right-click anywhere in the inspector opens the same Options menu.
        bind_rightclick_menu(self, self._opt_btn.open_menu)

    def _opt_items(self):
        """Items for the inspector's Options dropdown — node actions plus the
        View toggles. Sheller sits in Tools; Open Shell appears only on a shell
        node (its lone row is shown without the Shell divider)."""
        items = [(divider('Open'), None),
                 ('Open in Browser', self._open_in_browser)]
        items += [(divider('Send'), None),
                 ('Send to Repeater', self._open_repeater),
                 ('Send to Fuzzer', self._open_fuzzer),
                 ('Send to Deobfuscator', self._open_deobfuscator),
                 ('Send to Disassembler', self._open_disassembler),
                 ('Send to Clickjacker', self._open_clickjacker),
                 ('Send to Proto-polluter', self._open_protopolluter),
                 ('Send to CSRFer', self._open_csrfer)]
        if self.on_open_console:
            items.append(('Send to Console', self._open_console))
        if self.node is not None and getattr(self.node, 'node_type', '') == 'shell':
            items += [(divider('Shell'), None), ('Open Shell', self._open_shell)]
        # Edit: Rename + Delete (subtree-cascading) + Undo — reaches into the
        # graph, which owns the selection, so the same rows as the structure
        # Options ▾.
        gp = getattr(self, 'graph_panel', None)
        if gp is not None:
            items.append((divider('Edit'), None))
            items += gp._edit_rows()
            # Compare (same rows as the structure Options ▾): pick two nodes
            # (Ctrl-click the second), then diff their requests or responses.
            items.append((divider('Compare'), None))
            items.append(('Compare Requests',
                          lambda: gp._compare_nodes('request')))
            items.append(('Compare Responses',
                          lambda: gp._compare_nodes('response')))
        reopen = lambda: _reopen_menu(self._opt_btn)
        if gp is not None:
            # Filter (By type / By status code) — same rows as the structure
            # Options ▾, so the right-click (this menu) has them too.
            items += gp._filter_rows(reopen)
        # Sheller now rides in the shared Tools section (send_tools_rows), so the
        # inspector no longer passes it as an `extra` — that would double it.
        items += tools_rows(lambda: [self.req_txt, self.req_body_txt,
                                     self.resp_txt, self.resp_body_txt], self)
        items += [(divider('View'), None), ('Reset view', self._reset_view)]
        if gp is not None:
            items += gp._dups_rows(reopen)
        return items + media_toggle_rows(crlf=False) + \
            self.search_bar.rows() + guidance_rows()

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the Request/Response tab splits."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def align_fields_to(self, widget):
        """Move the Overview fields down by `widget`'s distance from the top
        border of its window (the main window's Scope field), and keep following
        it as styles/fonts change; the attack-surface list loses the same height."""
        def update(_e=None):
            try:
                gap = widget.winfo_rooty() - widget.winfo_toplevel().winfo_rooty()
            except tk.TclError:
                return
            self.set_fields_top_gap(gap)
        widget.bind('<Configure>', update, add='+')
        widget.winfo_toplevel().bind('<Map>', update, add='+')
        self.after_idle(update)

    def set_fields_top_gap(self, gap):
        """Space (px) above the Overview fields; the attack-surface list shrinks
        by the same."""
        gap = max(0, int(gap))
        if gap != self._ov_top_gap:
            self._ov_top_gap = gap
            try:
                self._ov_t0.rowconfigure(0, minsize=gap)
            except tk.TclError:
                pass

    @staticmethod
    def _ov_no_highlight(entry):
        """Stop a read-only Overview field (URL, …) from showing its text selected
        when the Overview tab is raised: don't take keyboard focus, and clear any
        selection should it ever be focused (a manual drag-select still works)."""
        entry.config(takefocus=0)
        entry.bind('<FocusIn>', lambda e: e.widget.selection_clear(), add='+')

    @staticmethod
    def _overview_length(node) -> str:
        """The Overview 'Length' field: request- and response-BODY byte sizes in
        the form 'req. length: N ; resp. length: N'. Each side uses the wire bytes
        when kept (req_raw / resp_raw / media resp_bytes), else the text body's
        UTF-8 size; the response side is 0 when no response was captured. Measured
        the same way as the History / Fuzzer Req. Size / Resp. Size columns."""
        if node is None:
            return ''
        if node.req_raw is not None:
            rq = len(node.req_raw)
        else:
            rq = len((node.req_body or '').encode('utf-8', 'replace'))
        if node.resp_status is None:
            rs = 0
        elif node.resp_raw is not None:
            rs = len(node.resp_raw)
        elif node.resp_bytes is not None:
            rs = len(node.resp_bytes)
        else:
            rs = len((node.resp_body or '').encode('utf-8', 'replace'))
        return f'req. length: {rq} ; resp. length: {rs}'

    @staticmethod
    def _resp_time(node) -> str:
        """Upstream response latency for the Overview 'Time' field, in whole ms
        (blank when the node was never timed — a scan/loaded/manual node)."""
        if node is None:
            return ''
        ms = fmt_ms(getattr(node, 'time_ms', None))
        return (ms + ' ms') if ms else ''

    def _search_refresh(self):
        """The boxes were (re)loaded: re-run an open Search popup of this
        inspector, and repaint the hits of a Site Structure search that is
        showing its matches here."""
        sb = getattr(self, 'search_bar', None)
        if sb is not None:
            sb.refresh()
        gp = getattr(self, 'graph_panel', None)
        hub = getattr(gp, 'search_hub', None)
        if hub is not None:
            hub.rehighlight()

    def show(self, node: SiteNode):
        """Populate the inspector from `node`: overview fields, possible attack
        surface,
        request/response and the AI-insight state."""
        self.node = node
        self.ov_vars['name'].set(GraphPanel._node_label(node))
        self.ov_vars['url'].set(node.req_url or node.url)
        self.ov_vars['length'].set(self._overview_length(node))
        self.ov_vars['status'].set(node_status_label(node))
        self.ov_vars['time'].set(self._resp_time(node))
        self.ov_vars['ctype'].set(node.content_type or '')
        # (Open Shell shows in the Options dropdown only for a shell-type node.)
        self._show_surface(node)

        _set_split(self.req_txt, self.req_body_txt, self._fmt_request(node))
        _set_split(self.resp_txt, self.resp_body_txt, self._fmt_response(node))
        # Bodies byte-faithfully from the node's exact bytes (Options ▸ View:
        # Decompress / Pretty-print bodies apply here too).
        for side, box, has in (('req', self.req_body_txt, node.req_method),
                               ('resp', self.resp_body_txt,
                                node.resp_status is not None)):
            raw, hdrs, text = node_body(node, side)
            if has and raw is not None:
                fill_body(box, raw, hdrs, text=text)
        self._search_refresh()

    # ── Possible Attack Surface ─────────────────────────────────────
    SURFACE_BUSY = 'Analysing request / response…'
    SURFACE_NONE = 'Nothing obvious from this request/response.'

    def _show_surface(self, node):
        """Fill the Possible Attack Surface list for `node`: from the per-node
        cache when its request/response is unchanged, else analysed on a worker
        thread (a big page can take a second) and shown when done — unless
        another node was selected meanwhile."""
        lb = self.surface_lb
        lb.delete(0, 'end')
        self._surface_findings = []
        cache = self.__dict__.setdefault('_surface_cache',
                                         weakref.WeakKeyDictionary())
        try:
            sig = surface_signature(node)
        except Exception:
            sig = None
        hit = cache.get(node) if sig is not None else None
        if hit is not None and hit[0] == sig:
            self._render_surface(node, hit[1])
            return
        lb.insert('end', self.SURFACE_BUSY)
        self._recolor_surface()
        token = self._surface_token = object()
        inbox = UiInbox.of(self)

        def work():
            try:
                found = attack_surface(node)
            except Exception as exc:          # a heuristic must never break the view
                found = [{'sev': 'Info', 'cat': 'Analysis error', 'where': 'node',
                          'why': str(exc)[:120], 'wstg': (), 'src': ''}]

            def done():
                if sig is not None:
                    try:
                        cache[node] = (sig, found)
                    except TypeError:
                        pass
                if getattr(self, '_surface_token', None) is token and \
                        self.node is node:
                    self._render_surface(node, found)
            inbox.post(done)

        threading.Thread(target=work, daemon=True).start()

    def _render_surface(self, node, findings):
        lb = self.surface_lb
        try:
            lb.delete(0, 'end')
        except tk.TclError:
            return
        self._surface_findings = list(findings)
        for f in findings:
            lb.insert('end', surface_row(f))
        if not findings and node.req_method:
            lb.insert('end', self.SURFACE_NONE)
        self._recolor_surface()
        self._search_refresh()

    def _recolor_surface(self):
        """Colour each row by its severity (SURFACE_SEV_COLOR, kept readable
        on the list's background); status rows (Analysing… / Nothing obvious)
        in the muted colour. Also the list's _on_style hook, so a live style
        switch repaints the rows."""
        lb = self.surface_lb
        try:
            bg = lb.cget('background')
            found = getattr(self, '_surface_findings', [])
            for i in range(lb.size()):
                sev = found[i]['sev'] if i < len(found) else 'Info'
                lb.itemconfigure(i, foreground=surface_color(sev, C, bg),
                                 selectforeground=C['sel_fg'])
        except tk.TclError:
            pass

    def clear(self):
        """Reset the inspector to its empty state (no node selected)."""
        self._surface_token = None
        self._surface_findings = []
        self.node = None
        for k in self.ov_vars:
            self.ov_vars[k].set('')
        self.surface_lb.delete(0, 'end')
        for txt in (self.req_txt, self.req_body_txt,
                    self.resp_txt, self.resp_body_txt):
            txt.set_content('')
        self._search_refresh()

    @staticmethod
    def _pretty_body(body: str) -> str:
        """Pretty-print a JSON request/response body (indented, multi-line).
        Non-JSON bodies are returned unchanged."""
        s = (body or '').strip()
        if not s or s[0] not in '{[':
            return body
        try:
            return json.dumps(json.loads(s), indent=2, ensure_ascii=False)
        except Exception:
            return body

    @staticmethod
    def _fmt_request(node: SiteNode) -> str:
        """Format the node's captured request as a raw HTTP request string."""
        if not node.req_method:
            return ''
        p = urlparse(node.req_url)
        path = (p.path or '/') + (('?' + p.query) if p.query else '')
        lines = [f'{node.req_method} {path} HTTP/1.1',
                 f'Host: {p.netloc}']
        lines += [f'{k}: {v}' for k, v in node.req_headers.items()
                  if k.lower() != 'host']
        if node.req_body:
            lines += ['', InfoPanel._pretty_body(node.req_body)]
        return '\n'.join(lines)

    @staticmethod
    def _fmt_response(node: SiteNode) -> str:
        """Format the node's captured response as a raw HTTP response string."""
        if node.resp_status is None:
            state = getattr(node, 'probe_state', 'ok')
            if state == 'unsent':
                return node.resp_body or ''
            return ''
        lines = [f'HTTP/1.1 {node.resp_status} {node.resp_reason}']
        lines += [f'{k}: {v}' for k, v in node.resp_headers.items()]
        lines.append('')
        if node.resp_body:
            lines.append(InfoPanel._pretty_body(node.resp_body))
        return '\n'.join(lines)

    def _open_in_browser(self):
        """Open the selected node's URL in a proxied browser so the user can see
        how its response is generated live."""
        if not self._single_only('Open in Browser'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        if self.on_open_browser:
            self.on_open_browser(self.node)

    def _open_console(self):
        """Open the Console seeded with the current node's address (editable)."""
        if not self._single_only('Send to Console'):
            return
        if not self.on_open_console:
            return
        url = None
        if self.node is not None:
            url = (getattr(self.node, 'req_url', '')
                   or getattr(self.node, 'url', '')) or None
        self.on_open_console(url)

    def _open_repeater(self):
        """Open the Repeater dialog seeded with the selected node's request."""
        if not self._single_only('Send to Repeater'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.repeater(self.winfo_toplevel(), self.node,
                           on_save=self.on_new_node)

    def _open_fuzzer(self):
        """Open the Fuzzer dialog seeded with the selected node's request."""
        if not self._single_only('Send to Fuzzer'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.fuzzer(self.winfo_toplevel(), self.node, on_save=self.on_new_node)

    def _open_deobfuscator(self):
        """Open the Deobfuscator on the selected node's response."""
        if not self._single_only('Send to Deobfuscator'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.deobfuscator(self.winfo_toplevel(), self.node,
                               on_save=self.on_new_node)

    def _open_disassembler(self):
        """Open the WebAssembly Disassembler on the selected node's response."""
        if not self._single_only('Send to Disassembler'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.disassembler(self.winfo_toplevel(), self.node,
                               on_save=self.on_new_node)

    def _open_clickjacker(self):
        """Open the Clickjacker on this node — or, when the graph has several
        nodes selected, on all of them (multistep attacks span pages)."""
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        gp = getattr(self, 'graph_panel', None)
        nodes = gp._selected_nodes() if gp is not None else []
        if len(nodes) < 2:
            nodes = [self.node]
        inspector.clickjacker(self.winfo_toplevel(), nodes[0],
                              on_save=self.on_new_node, nodes=nodes)

    def _open_protopolluter(self):
        """Open the Proto-polluter seeded with the selected node's URL."""
        if not self._single_only('Send to Proto-polluter'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.protopolluter(self.winfo_toplevel(), self.node,
                                on_save=self.on_new_node)

    def _open_csrfer(self):
        """Open CSRFer seeded from the selected node's request."""
        if not self._single_only('Send to CSRFer'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.csrfer(self.winfo_toplevel(), self.node,
                         on_save=self.on_new_node)

    def _set_shell(self):
        """Open the merged Sheller terminal seeded from the selected node. A shell
        node drops straight into the command prompt; any other node seeds the URL
        and asks for the command parameter / method in-line. Save in Site
        Structure (bottom-left) persists the session's interactions as nodes."""
        if not self._single_only('Sheller'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        inspector.shell(self.winfo_toplevel(), self.node,
                        on_save=self.on_new_node)

    def _open_shell(self):
        """Open the Sheller terminal for the selected shell node."""
        if not self._single_only('Open Shell'):
            return
        if not self.node:
            messagebox.showinfo('No Node', 'Select a node in the graph first.')
            return
        if self.node.node_type != 'shell':
            messagebox.showinfo(
                'Not a Shell',
                'This node is not a shell. Use "Sheller" first to point the '
                'terminal at an uploaded shell.')
            return
        inspector.shell(self.winfo_toplevel(), self.node,
                        on_save=self.on_new_node)



