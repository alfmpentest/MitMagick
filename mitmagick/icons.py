# ── mitmagick/icons.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Node icons (drawn as matplotlib vector shapes)
# ─────────────────────────────────────────────
def _gear_verts(cx, cy, r_out, r_in, teeth=8):
    """Vertices of a gear/cog outline centred at (cx, cy), alternating between
    the outer and inner radius to form `teeth` teeth."""
    pts = []
    for i in range(teeth * 2):
        ang = math.pi * i / teeth
        r = r_out if i % 2 == 0 else r_in
        pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    return pts


def _icon_gear(ax, cx, cy, r, z, face='#808080'):
    """Chicago-95 gear icon: a toothed silver cog with a black outline and a
    hollow hub."""
    ax.add_patch(mpatches.Polygon(_gear_verts(cx, cy, r, r * 0.70, 8),
                 closed=True, facecolor=face, edgecolor='#000000',
                 linewidth=1.0, zorder=z))
    # Highlight ring + hollow hub for a bit of Win95 bevel.
    ax.add_patch(mpatches.Circle((cx, cy), r * 0.50, facecolor='#c0c0c0',
                 edgecolor='#000000', linewidth=0.6, zorder=z + 0.1))
    ax.add_patch(mpatches.Circle((cx, cy), r * 0.24, facecolor='#ffffff',
                 edgecolor='#000000', linewidth=0.6, zorder=z + 0.2))


def _icon_doc(ax, x, y, s, face, z, lines=3, line_color='#1f63d3', text=''):
    """Chicago-95 document icon: a page with a folded top-right corner and a
    thin black outline. Shows either horizontal text lines (`line_color`) or a
    centred bold label (`text`, e.g. a script's extension)."""
    w, h = s * 1.45, s * 1.95
    left, bottom = x - w / 2, y - h / 2
    fold = s * 0.55
    # Page body.
    ax.add_patch(mpatches.Polygon([
        (left, bottom), (left, bottom + h),
        (left + w - fold, bottom + h), (left + w, bottom + h - fold),
        (left + w, bottom)],
        closed=True, facecolor=face, edgecolor='#000000', linewidth=1.0, zorder=z))
    # Folded top-right corner (lighter, with its own outline).
    ax.add_patch(mpatches.Polygon([
        (left + w - fold, bottom + h),
        (left + w - fold, bottom + h - fold),
        (left + w, bottom + h - fold)],
        closed=True, facecolor='#d0d0d0', edgecolor='#000000',
        linewidth=0.7, zorder=z + 0.1))
    top = bottom + h - fold
    if text:
        # Size the label with the icon (s), so it stays legible in the large
        # rasterized sprite instead of a fixed tiny point size.
        ax.text(x, y, text, ha='center', va='center',
                zorder=z + 0.3, fontsize=max(4.0, s * 40.0), fontweight='bold',
                color=line_color, family='monospace')
    else:
        for i in range(lines):
            ly = top - (i + 1) * (h * 0.18)
            ax.plot([left + w * 0.18, left + w * 0.80], [ly, ly],
                    color=line_color, linewidth=max(1.0, s * 7.0), zorder=z + 0.2)


def _icon_folder(ax, x, y, s, face, z):
    """Draw a folder glyph of size `s` at (x, y) on Matplotlib axes `ax`."""
    w, h = s * 1.9, s * 1.4
    left, bottom = x - w / 2, y - h / 2
    tabw, tabh = w * 0.42, h * 0.24
    ax.add_patch(mpatches.Polygon([
        (left, bottom + h), (left, bottom + h + tabh),
        (left + tabw, bottom + h + tabh), (left + tabw + tabh, bottom + h)],
        closed=True, facecolor=face, edgecolor='#202020', linewidth=0.8, zorder=z))
    ax.add_patch(mpatches.Rectangle((left, bottom), w, h, facecolor=face,
                 edgecolor='#202020', linewidth=1.0, zorder=z + 0.1))
    ax.add_patch(mpatches.Rectangle((left, bottom + h * 0.62), w, h * 0.1,
                 facecolor='#ffffff', edgecolor='none', alpha=0.5, zorder=z + 0.2))


def _icon_script(ax, x, y, s, face, z, text=''):
    """Script node: a Chicago-95 document icon tinted orange (the script type
    colour) and labelled with the language extension (.js, .php …)."""
    _icon_doc(ax, x, y, s, face, z, lines=2,
              line_color='#202020', text=text or '</>')


def _icon_api(ax, x, y, s, face, z):
    """API endpoint: a Chicago-95 gear icon."""
    _icon_gear(ax, x, y, s * 0.95, z)


def _win95_window(ax, x, y, s, face, z):
    """Draw a Chicago / Windows-95 style window — a raised silver frame with a
    coloured title bar carrying minimize / maximize / close buttons — and return
    the white client area as (left, bottom, w, h) for the caller to fill. The
    title bar takes the node's type colour (`face`)."""
    w, h = s * 1.95, s * 1.65
    left, bottom = x - w / 2, y - h / 2
    # Raised silver frame with a 3D bevel (white top-left, grey bottom-right).
    ax.add_patch(mpatches.Rectangle((left, bottom), w, h, facecolor='#c0c0c0',
                 edgecolor='#000000', linewidth=1.0, zorder=z))
    ax.plot([left, left, left + w], [bottom, bottom + h, bottom + h],
            color='#ffffff', linewidth=1.0, zorder=z + 0.05)
    ax.plot([left, left + w, left + w], [bottom, bottom, bottom + h],
            color='#808080', linewidth=1.0, zorder=z + 0.05)

    b = s * 0.14
    inner_left, inner_right = left + b, left + w - b
    inner_w   = w - 2 * b
    inner_top = bottom + h - b
    bar_h     = h * 0.28
    bar_bottom = inner_top - bar_h
    # Title bar in the type colour.
    ax.add_patch(mpatches.Rectangle((inner_left, bar_bottom), inner_w, bar_h,
                 facecolor=face, edgecolor='#000000', linewidth=0.5, zorder=z + 0.1))
    bar_cy = bar_bottom + bar_h / 2
    # Minimize / maximize / close buttons (silver squares with glyphs), right.
    bs, gap = bar_h * 0.66, s * 0.05
    by = bar_cy - bs / 2
    bx = inner_right - s * 0.05 - bs
    for g in ('close', 'max', 'min'):
        ax.add_patch(mpatches.Rectangle((bx, by), bs, bs, facecolor='#c0c0c0',
                     edgecolor='#000000', linewidth=0.4, zorder=z + 0.25))
        gcx, gcy = bx + bs / 2, by + bs / 2
        if g == 'close':
            d = bs * 0.26
            ax.plot([gcx - d, gcx + d], [gcy - d, gcy + d],
                    color='#000000', linewidth=0.6, zorder=z + 0.4)
            ax.plot([gcx - d, gcx + d], [gcy + d, gcy - d],
                    color='#000000', linewidth=0.6, zorder=z + 0.4)
        elif g == 'min':
            ax.plot([gcx - bs * 0.26, gcx + bs * 0.26],
                    [by + bs * 0.22, by + bs * 0.22],
                    color='#000000', linewidth=0.7, zorder=z + 0.4)
        else:
            ax.add_patch(mpatches.Rectangle((gcx - bs * 0.26, gcy - bs * 0.24),
                         bs * 0.52, bs * 0.48, fill=False, edgecolor='#000000',
                         linewidth=0.5, zorder=z + 0.4))
        bx -= (bs + gap)
    # White client area below the title bar.
    cl, cb = inner_left, bottom + b
    cw, ch = inner_w, bar_bottom - cb - s * 0.04
    if ch > 0:
        ax.add_patch(mpatches.Rectangle((cl, cb), cw, ch, facecolor='#ffffff',
                     edgecolor='#808080', linewidth=0.5, zorder=z + 0.1))
    return cl, cb, cw, ch


def _icon_window(ax, x, y, s, face, z, text=''):
    """Webpage node: a Chicago-95 window. Shows the page's file extension
    (html, php, …) in the client area when known, else a couple of text lines."""
    cl, cb, cw, ch = _win95_window(ax, x, y, s, face, z)
    if ch <= 0:
        return
    if text:
        ax.text(cl + cw / 2, cb + ch / 2, text, ha='center', va='center',
                zorder=z + 0.3, fontsize=7, fontweight='bold',
                color='#202020', family='monospace')
    else:
        for i in range(2):
            ly = cb + ch * (0.68 - i * 0.34)
            ax.plot([cl + cw * 0.12, cl + cw * 0.88], [ly, ly],
                    color='#888888', linewidth=max(1.0, s * 7.0), zorder=z + 0.2)


def _icon_redirect_window(ax, x, y, s, face, z):
    """Redirect node: a Chicago-95 window (red title bar via `face`) with a red
    arrow across the client area."""
    cl, cb, cw, ch = _win95_window(ax, x, y, s, face, z)
    if ch <= 0:
        return
    RED = '#b71c1c'
    ay = cb + ch * 0.5
    xl, xr = cl + cw * 0.14, cl + cw * 0.86
    head_w, head_h = cw * 0.26, ch * 0.62
    # Shaft thickness scales with the icon (s) so it isn't a hairline in the
    # large rasterized sprite.
    ax.plot([xl, xr - head_w * 0.55], [ay, ay], color=RED,
            linewidth=max(1.6, s * 18.0), zorder=z + 0.4, solid_capstyle='butt')
    ax.add_patch(mpatches.Polygon(
        [(xr, ay), (xr - head_w, ay + head_h / 2), (xr - head_w, ay - head_h / 2)],
        closed=True, facecolor=RED, edgecolor=RED, zorder=z + 0.5))


def _icon_file_blank(ax, x, y, s, _face, z):
    """File node: a Chicago-95 document icon — a white page with a folded
    top-right corner and blue text lines (ignores the gold type swatch)."""
    _icon_doc(ax, x, y, s, '#ffffff', z, lines=3, line_color='#1f63d3')


def _icon_shell(ax, x, y, s, face, z):
    """Shell node: a Chicago-95 window like a page, but the client area is a
    black terminal — a green '>' prompt line, a cyan "server response" line in
    the middle, and a green line below — the look of an interactive web shell."""
    cl, cb, cw, ch = _win95_window(ax, x, y, s, face, z)
    if ch <= 0:
        return
    # Bright terminal green-on-black (exempt from the app-wide green
    # unification) so the icon's prompt reads like the real Web Shell terminal.
    GREEN = '#00ff00'
    CYAN  = '#00ffff'
    # Black terminal screen filling the client area.
    ax.add_patch(mpatches.Rectangle((cl, cb), cw, ch, facecolor='#000000',
                 edgecolor='#000000', linewidth=0.5, zorder=z + 0.15))
    # Output lines; the top line is a short '>' prompt with a blinking-style
    # caret, the rest are full-width "command output" lines. The middle line is
    # cyan to echo the cyan server-response colour in the Web Shell terminal.
    rows = 3
    lw = max(1.0, s * 6.0)
    for i in range(rows):
        ly = cb + ch * (0.74 - i * 0.24)
        if i == 0:
            # Prompt caret: a short bar at the far left.
            ax.plot([cl + cw * 0.10, cl + cw * 0.16], [ly, ly],
                    color=GREEN, linewidth=lw, zorder=z + 0.25)
            ax.plot([cl + cw * 0.20, cl + cw * 0.62], [ly, ly],
                    color=GREEN, linewidth=lw, zorder=z + 0.25)
        else:
            ax.plot([cl + cw * 0.10, cl + cw * (0.90 - 0.12 * i)], [ly, ly],
                    color=(CYAN if i == 1 else GREEN), linewidth=lw,
                    zorder=z + 0.25)


def _draw_node_icon(ax, ntype, x, y, s, face, z=3, text=''):
    """Draw the icon matching a node's type (`ntype`) at (x, y) on `ax`,
    dispatching to the per-type glyph helper."""
    if ntype == 'redirect':
        _icon_redirect_window(ax, x, y, s, face, z)
    elif ntype == 'script':
        _icon_script(ax, x, y, s, face, z, text)
    elif ntype in ('api', 'endpoint'):
        _icon_api(ax, x, y, s, face, z)
    elif ntype == 'file':
        _icon_file_blank(ax, x, y, s, face, z)
    elif ntype == 'shell':
        _icon_shell(ax, x, y, s, face, z)
    else:
        _icon_window(ax, x, y, s, face, z, text)


# ── Node-icon sprites (saved PNG assets) ──────────────────────────────
# Drawing each node as ~8 vector patches is the dominant cost of a detailed
# render (≈2.9s for 400 nodes). Each icon type is instead rasterized ONCE to a
# PNG saved next to the script (mitmagick-icons/, same convention as the app
# icon) and blitted per node (one artist each), cutting the detailed render ~4×.
# The app ONLY loads these PNGs — it never rasterizes an icon at runtime. The
# files are produced as a build step (`python mitmagick.py --gen-icons`) and
# shipped/installed; if one is missing the node falls back to a plain dot.
# Sprites are scaled to data units at draw time so they still grow/shrink with
# the zoom (no size "pop").
_NODE_ICON_TYPES   = ('page', 'file', 'redirect', 'script', 'api', 'shell')
_ICON_SPRITE_PX    = 256
_ICON_SPRITE_AXIS  = 1.3
_ICON_SPRITE_SCALE = 1.0
_ICON_TYPE_COLORS  = {}
# ntype -> (RGBA float array, opaque footprint in px) or None. The footprint is
# the icon's real drawn size, so the renderer can scale a sprite to exactly the
# data size the vector icon would have occupied — self-calibrating, no magic K.
_ICON_SPRITES: dict = {}

# User-selectable graph-icon resolution (Settings ▸ Interface). The master PNG is
# 256px; Medium/Low downsample it so icons render blurrier but lighter/faster.
# Only affects the graph's node icons. 'High' uses the master untouched.
_ICON_RES_PX = {'High': 256, 'Medium': 128, 'Low': 64}
_ICON_RESOLUTION = 'Low'


def set_icon_resolution(level):
    """Set the graph node-icon resolution ('High'/'Medium'/'Low') and drop the
    sprite cache so the next render reloads icons at the new resolution."""
    global _ICON_RESOLUTION
    level = level if level in _ICON_RES_PX else 'Low'
    if level != _ICON_RESOLUTION:
        _ICON_RESOLUTION = level
        _ICON_SPRITES.clear()


def _resample_rgba(arr, px):
    """Resize a float RGBA array (HxWx4, values 0..1) to px×px. Prefers Pillow's
    LANCZOS (clean), falling back to nearest-neighbour via numpy indexing."""
    h, w = arr.shape[0], arr.shape[1]
    if px == w and px == h:
        return arr
    try:
        from PIL import Image
        im = Image.fromarray((np.clip(arr, 0, 1) * 255).astype('uint8'), 'RGBA')
        im = im.resize((px, px), Image.LANCZOS)
        return np.asarray(im).astype(float) / 255.0
    except Exception:
        ys = np.linspace(0, h - 1, px).astype(int)
        xs = np.linspace(0, w - 1, px).astype(int)
        return arr[ys][:, xs]


def _node_icon_dir():
    """Directory holding the saved node-icon PNGs, at the install/repo root (so it
    works from source and once installed), where install.sh puts mitmagick-icons/."""
    return resource_path('mitmagick-icons')


def _node_icon_file(ntype):
    """Filesystem path of the cached PNG sprite for node type `ntype`."""
    return os.path.join(_node_icon_dir(), f'{ntype}.png')


def _node_icon_color(ntype):
    """The legend/swatch colour for node type `ntype` (cached), defaulting to
    the page colour for unknown types."""
    if not _ICON_TYPE_COLORS:
        _ICON_TYPE_COLORS.update({
            'page': C['node_page'], 'file': C['node_file'],
            'redirect': C['node_redirect'], 'script': C['node_script'],
            'endpoint': C['node_api'], 'shell': C['node_shell']})
    return _ICON_TYPE_COLORS.get(ntype, C['node_page'])


def _render_node_icon_png(ntype, px=_ICON_SPRITE_PX):
    """Render one node-icon type to transparent PNG bytes (same technique as the
    app icon). Used by generate_node_icons() to produce the saved assets."""
    fig = plt.figure(figsize=(px / 100.0, px / 100.0), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(-_ICON_SPRITE_AXIS, _ICON_SPRITE_AXIS)
    ax.set_ylim(-_ICON_SPRITE_AXIS, _ICON_SPRITE_AXIS)
    ax.set_aspect('equal')
    ax.axis('off')
    _draw_node_icon(ax, ntype, 0.0, 0.0, _ICON_SPRITE_SCALE,
                    _node_icon_color(ntype), z=3)
    import io
    buf = io.BytesIO()
    fig.savefig(buf, format='png', transparent=True, dpi=100)
    plt.close(fig)
    return buf.getvalue()


def generate_node_icons(force=False):
    """Write the node-icon PNGs to mitmagick-icons/ next to the script. Run once
    as a build step (or `python mitmagick.py --gen-icons`); the app then just
    loads these files. Returns the list of paths written."""
    if not MPL_AVAILABLE:
        return []
    try:
        os.makedirs(_node_icon_dir(), exist_ok=True)
    except Exception:
        return []
    written = []
    for nt in _NODE_ICON_TYPES:
        path = _node_icon_file(nt)
        if not force and os.path.isfile(path):
            continue
        try:
            with open(path, 'wb') as f:
                f.write(_render_node_icon_png(nt))
            written.append(path)
        except Exception:
            pass
    return written


def _icon_sprite(ntype):
    """(RGBA array, opaque px) for a node-icon type, loaded from its saved PNG in
    mitmagick-icons/ and cached. The app only ever LOADS these files — it never
    rasterizes an icon at runtime. Returns None if matplotlib is unavailable or
    the PNG is missing/unreadable (run `python mitmagick.py --gen-icons` to
    (re)create them); the caller then shows a plain coloured dot."""
    # 'endpoint' nodes reuse the 'api' sprite (renamed label, same glyph), so the
    # icon asset doesn't have to be regenerated/renamed.
    if ntype == 'endpoint':
        ntype = 'api'
    key = ntype if ntype in _NODE_ICON_TYPES else 'page'
    if key in _ICON_SPRITES:
        return _ICON_SPRITES[key]
    if not MPL_AVAILABLE:
        return None
    path = _node_icon_file(key)
    result = None
    try:
        arr = plt.imread(path)
        # Downsample the master per the chosen resolution (High = untouched).
        arr = _resample_rgba(arr, _ICON_RES_PX.get(_ICON_RESOLUTION, 256))
        if arr.ndim == 3 and arr.shape[2] == 4:
            opaque = arr[:, :, 3] > 0.1
        else:
            opaque = np.ones(arr.shape[:2], dtype=bool)
        rows = np.where(np.any(opaque, axis=1))[0]
        cols = np.where(np.any(opaque, axis=0))[0]
        native_px = (float(max(rows[-1] - rows[0] + 1, cols[-1] - cols[0] + 1))
                     if rows.size and cols.size else float(arr.shape[0]))
        result = (arr, native_px)
    except Exception:
        result = None
    _ICON_SPRITES[key] = result
    return result


def _icon_pencil(ax, x, y, s, z):
    """Diagonal pencil drawn over the top-right of a node icon to mark it as
    user-edited. The eraser sits at the outer top-right corner; the tip points
    down and to the left, into the icon — i.e. the pencil straddles the icon's
    top-right corner."""
    tx, ty = x + s * 0.30, y + s * 0.30
    ex, ey = x + s * 1.15, y + s * 1.15
    dx, dy = tx - ex, ty - ey
    L = math.hypot(dx, dy)
    if L < 1e-9:
        return
    ux, uy = dx / L, dy / L
    perpx, perpy = -uy, ux
    hw = s * 0.12

    L_tip = s * 0.20
    L_era = s * 0.15
    L_body = max(0.0, L - L_tip - L_era)
    p_era_back  = (ex, ey)
    p_body_back = (ex + L_era * ux, ey + L_era * uy)
    p_body_tip  = (p_body_back[0] + L_body * ux,
                   p_body_back[1] + L_body * uy)
    p_tip       = (tx, ty)

    def off(p, side):
        """Offset point `p` perpendicular to the pencil axis by half-width on the
        given `side` (+1/-1), to build the pencil's two long edges."""
        return (p[0] + side * perpx * hw, p[1] + side * perpy * hw)

    # Eraser (pink)
    ax.add_patch(mpatches.Polygon([
        off(p_era_back, +1), off(p_era_back, -1),
        off(p_body_back, -1), off(p_body_back, +1)],
        closed=True, facecolor='#f48fb1', edgecolor='#202020',
        linewidth=0.6, zorder=z))
    # Body (yellow)
    ax.add_patch(mpatches.Polygon([
        off(p_body_back, +1), off(p_body_back, -1),
        off(p_body_tip, -1), off(p_body_tip, +1)],
        closed=True, facecolor='#f4d03f', edgecolor='#202020',
        linewidth=0.6, zorder=z + 0.1))
    # Wood tip (triangle)
    ax.add_patch(mpatches.Polygon([
        off(p_body_tip, +1), off(p_body_tip, -1), p_tip],
        closed=True, facecolor='#d4a373', edgecolor='#202020',
        linewidth=0.6, zorder=z + 0.2))
    # Lead point (small dark triangle at the very tip)
    p_lead_back = (p_tip[0] - L_tip * 0.55 * ux,
                   p_tip[1] - L_tip * 0.55 * uy)
    ax.add_patch(mpatches.Polygon([
        (p_lead_back[0] + perpx * hw * 0.55,
         p_lead_back[1] + perpy * hw * 0.55),
        (p_lead_back[0] - perpx * hw * 0.55,
         p_lead_back[1] - perpy * hw * 0.55),
        p_tip],
        closed=True, facecolor='#202020', edgecolor='#202020',
        linewidth=0.4, zorder=z + 0.3))


def _icon_alert(ax, x, y, s, z):
    """Yellow warning triangle with a '!' over the top-LEFT of a node icon,
    marking a failure state (transport error or 5xx). Sits opposite the
    edited-pencil (top-right) so the two never overlap on one node."""
    cx, cy = x - s * 0.72, y + s * 0.72   # top-left corner
    r = s * 0.62
    tri = [(cx, cy + r), (cx - r * 0.92, cy - r * 0.62),
           (cx + r * 0.92, cy - r * 0.62)]
    ax.add_patch(mpatches.Polygon(
        tri, closed=True, facecolor='#f4c20d', edgecolor='#202020',
        linewidth=0.7, zorder=z, joinstyle='round'))
    # Exclamation mark: a short bar plus a dot.
    ax.add_patch(mpatches.Rectangle(
        (cx - r * 0.09, cy - r * 0.18), r * 0.18, r * 0.55,
        facecolor='#202020', edgecolor='none', zorder=z + 0.1))
    ax.add_patch(mpatches.Circle(
        (cx, cy - r * 0.36), r * 0.12,
        facecolor='#202020', edgecolor='none', zorder=z + 0.1))


def _render_app_icon_png(px):
    """Render the app icon — the page-style Chicago-95 window with a magnifying
    glass centred over it (same look as the launcher icon) — to PNG bytes. The
    lens spans ~3/4 of the window's width and is semi-transparent so the window
    shows through it."""
    fig = plt.figure(figsize=(px / 100.0, px / 100.0), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(-1.3, 1.3)
    ax.set_ylim(-1.3, 1.3)
    ax.set_aspect('equal')
    ax.axis('off')

    # The window — exactly the page node's icon (silver frame, blue title bar,
    # min/max/close buttons, white client area), centred.
    wx, wy, s = 0.0, 0.08, 0.62
    _win95_window(ax, wx, wy, s, C['node_page'], z=2)

    # Magnifying glass centred on the window; diameter ≈ 3/4 of the window width.
    win_w = 1.95 * s
    r = 0.75 * win_w / 2.0
    # Nudge the glass ~5px down-right (≈10% of the icon, the axes span is 2.6).
    cx, cy = wx + 0.26, wy - 0.26
    ang = math.radians(-45)
    h1 = (cx + r * math.cos(ang), cy + r * math.sin(ang))
    h2 = (cx + (r + 0.45) * math.cos(ang), cy + (r + 0.45) * math.sin(ang))
    ax.plot([h1[0], h2[0]], [h1[1], h2[1]], color='#202020', linewidth=5.0,
            solid_capstyle='round', zorder=8)
    ax.add_patch(mpatches.Circle((cx, cy), r, facecolor='#bfe3ff', alpha=0.35,
                                 edgecolor='none', zorder=9))
    ax.add_patch(mpatches.Circle((cx, cy), r, fill=False, edgecolor='#202020',
                                 linewidth=3.0, zorder=10))
    ax.plot([cx - r * 0.5, cx - r * 0.1], [cy + r * 0.5, cy + r * 0.15],
            color='#ffffff', linewidth=1.8, solid_capstyle='round', zorder=11)

    import io
    buf = io.BytesIO()
    fig.savefig(buf, format='png', transparent=True, dpi=100)
    plt.close(fig)
    return buf.getvalue()


def _icon_file():
    """Path to the bundled app icon (the blue MitMagick hat), in mitmagick-icons/
    next to this script (the same folder as the node icons; works from source and
    once installed)."""
    return os.path.join(_node_icon_dir(), 'mitmagick-ico.png')


def _app_icon_photo(target_px=31):
    """Return the app icon as a Tk image sized to target_px. Prefers the bundled
    mitmagick-ico.png (resized cleanly via Pillow, or nearest-neighbour subsample
    as a fallback); if it's missing, falls back to the matplotlib-rendered icon.
    Requires a Tk root to already exist."""
    path = _icon_file()
    if os.path.isfile(path):
        try:
            from PIL import Image, ImageTk
            im = Image.open(path).convert('RGBA').resize(
                (target_px, target_px), Image.LANCZOS)
            return ImageTk.PhotoImage(im)
        except Exception:
            pass
        try:
            img = tk.PhotoImage(file=path)
            f = max(1, round(img.width() / target_px))
            return img.subsample(f, f)
        except Exception:
            pass
    if not MPL_AVAILABLE:
        return None
    try:
        import base64
        scale = 4
        png = _render_app_icon_png(target_px * scale)
        img = tk.PhotoImage(data=base64.b64encode(png).decode('ascii'))
        return img.subsample(scale, scale)
    except Exception:
        return None


def _scrying_orb_photo(target_px=18):
    """The scrying-orb icon (mitmagick-icons/scrying-orb.png) as a Tk image sized to
    target_px, or None if it can't be loaded. Requires a Tk root."""
    path = os.path.join(_node_icon_dir(), 'scrying-orb.png')
    if not os.path.isfile(path):
        return None
    try:
        from PIL import Image, ImageTk
        im = Image.open(path).convert('RGBA').resize(
            (target_px, target_px), Image.LANCZOS)
        return ImageTk.PhotoImage(im)
    except Exception:
        pass
    try:
        img = tk.PhotoImage(file=path)
        f = max(1, round(img.width() / target_px))
        return img.subsample(f, f)
    except Exception:
        return None


