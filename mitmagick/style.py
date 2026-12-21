# ── mitmagick/style.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# App styles (Settings ▸ Interface ▸ Style)
# ─────────────────────────────────────────────
# Each style holds the same keys; `C` is the active one, mutated in place so every
# module sees the change. Keys are named by ROLE, kept from the Chicago-95 palette:
# 'black' is the main TEXT colour (green in Hacker) and 'bg' the panel background.
DEFAULT_STYLE = 'Classic'

STYLES = {
    # Chicago 95. Widgets that set no colour keep Tk's own defaults here, which
    # the last group of keys records so a live switch can map them to and fro
    # (tk_bg is that default background; other styles keep it just off `bg`).
    'Classic': {
        'bg': '#c0c0c0', 'bg_dark': '#808080', 'highlight': '#ffffff',
        'shadow': '#808080', 'dark_shadow': '#404040',
        'title_bg': '#000080', 'title_fg': '#ffffff', 'btn': '#c0c0c0',
        'black': '#000000', 'window': '#ffffff', 'tree_bg': '#ffffff',
        'sel_bg': '#000080', 'sel_fg': '#ffffff', 'graph_bg': '#ffffff',
        'edge': '#999999',
        'node_page': '#4a9eff', 'node_file': '#ffd700',
        'node_redirect': '#b71c1c', 'node_script': '#e67e22',
        'node_api': '#9b59b6', 'node_shell': '#2e7d32', 'node_sel': '#ff6b35',
        'ok': '#2e7d32', 'err': '#b71c1c', 'warn': '#f9a825', 'ask': '#e65100',
        'go_bg': '#2e7d32', 'stop_bg': '#b71c1c', 'danger_bg': '#8d2e2e',
        'action_fg': '#ffffff', 'toggle_edge': '#000000',
        'bad_bg': '#ffd6d6', 'diff_add': '#d6f5d6', 'diff_del': '#ffd6d6',
        'diff_hdr': '#555599', 'hit_bg': '#ffe79a', 'cur_bg': '#ff9632',
        'flag_red': '#ffd6d6', 'flag_orange': '#ffe3c2', 'flag_yellow': '#fff6c2',
        'flag_green': '#d6f5d6', 'flag_blue': '#d6e4ff', 'flag_purple': '#e8d6ff',
        'dlg_info': '#000080', 'dlg_warn': '#b8860b', 'dlg_err': '#b00000',
        'dlg_sym': '#ffffff', 'dlg_edge': '#000000',
        'balloon_bg': '#fff59d', 'balloon_line': '#808080', 'code_bg': '#f3f3e0',
        'active_bg': '#ececec', 'trough': '#b3b3b3', 'disabled_fg': '#a3a3a3',
        'select_bg': '#c3c3c3', 'heading_bg': '#d9d9d9',
        'tk_bg': '#d9d9d9', 'accent': '#000080',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#646464', 'log_ok': '#205823', 'log_warn': '#6e4503', 'log_err': '#9c1818',
        # Sheller terminal (the web-shell console): a palette per style so it
        # looks native. Classic → the old cmd.exe: silver on black.
        'terminal': {'bg': '#000000', 'fg': '#c0c0c0', 'dim': '#808080',
                     'resp': '#ffffff', 'err': '#ff5555', 'caret': '#c0c0c0'},
        'font_stack': ('MS Sans Serif',), 'mono_stack': ('Courier',),
    },
    # OWASP ZAP's flat dark look: colours measured from its screenshot for panels,
    # trees, text boxes, text and borders. What it doesn't show (selection, syntax)
    # follows Darcula, the theme it is based on. Classic's fonts. The panel title
    # stripes (Site Structure, Proxy, Node Inspector) use Classic's navy #000080
    # so the blue stripe reads the same shade in both themes; the selection
    # highlights stay a dim blue (the red↔blue mirror of the old dim orange, so
    # their luminance — and white text's contrast — is unchanged).
    'Classic Dark': {
        'bg': '#3c3f41', 'bg_dark': '#2a2c2d', 'highlight': '#646464',
        'shadow': '#8c8c8c', 'dark_shadow': '#a0a0a0',
        'title_bg': '#000080', 'title_fg': '#ffffff', 'btn': '#484b4d',
        'black': '#bbbbbb', 'window': '#293134', 'tree_bg': '#293134',
        'sel_bg': '#26568c', 'sel_fg': '#ffffff', 'graph_bg': '#293134',
        'edge': '#646464',
        'node_page': '#6aa0dc', 'node_file': '#e8bf6a',
        'node_redirect': '#ff6b68', 'node_script': '#cc7832',
        'node_api': '#b48ead', 'node_shell': '#6fbf73', 'node_sel': '#ff8c5a',
        'ok': '#6fbf73', 'err': '#ff6b68', 'warn': '#e0b050', 'ask': '#e08a50',
        'go_bg': '#2e7d32', 'stop_bg': '#b71c1c', 'danger_bg': '#8d2e2e',
        'action_fg': '#ffffff', 'toggle_edge': '#646464',
        'bad_bg': '#5a2d2d', 'diff_add': '#2d4a32', 'diff_del': '#4d2f2f',
        # search matches: dim blues (current one brighter + a raised border)
        'diff_hdr': '#8c9cb4', 'hit_bg': '#142c4a', 'cur_bg': '#20406c',
        'flag_red': '#54302f', 'flag_orange': '#544028', 'flag_yellow': '#4e4a26',
        'flag_green': '#2f4a33', 'flag_blue': '#2c4058', 'flag_purple': '#443454',
        'dlg_info': '#4a88c7', 'dlg_warn': '#b8860b', 'dlg_err': '#b00000',
        'dlg_sym': '#ffffff', 'dlg_edge': '#646464',
        'balloon_bg': '#4a4632', 'balloon_line': '#646464', 'code_bg': '#323537',
        'active_bg': '#5d6265', 'trough': '#303234', 'disabled_fg': '#777777',
        # text-box selection: a darker dim blue, so its light text keeps 4.5:1
        'select_bg': '#1e3f6a', 'heading_bg': '#3e4244',
        'tk_bg': '#3d4042', 'accent': '#6aa0dc',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#8f8f8f', 'log_ok': '#6fbf73', 'log_warn': '#e0b050', 'log_err': '#ff8987',
        # Classic Dark → a VS Code-style dark console.
        'terminal': {'bg': '#1e1e1e', 'fg': '#d4d4d4', 'dim': '#808080',
                     'resp': '#4ec9b0', 'err': '#f48771', 'caret': '#d4d4d4'},
        'font_stack': ('MS Sans Serif',), 'mono_stack': ('Courier',),
        'syntax': {
            'keyword': '#cc7832', 'string': '#6a8759', 'number': '#6897bb',
            'comment': '#808080', 'punct': '#a9b7c6', 'tag': '#e8bf6a',
            'attr': '#bababa', 'attrval': '#a5c261', 'header_name': '#cc7832',
            'header_value': '#a5c261', 'status': '#6897bb', 'method': '#ffc66d',
            'url': '#6a9fd8', 'json_key': '#9876aa', 'boolean_null': '#cc7832',
            'regex': '#d0a050'},
    },
    # Windows XP (Luna) blue: cream window bodies, blue title bars and selection,
    # periwinkle task panels, warm-grey bevels. Colours measured from an XP shot.
    'Luna': {
        'bg': '#ece9d8', 'bg_dark': '#aca899', 'highlight': '#ffffff',
        'shadow': '#7e7a6c', 'dark_shadow': '#5c584c',
        'title_bg': '#2a66d6', 'title_fg': '#ffffff', 'btn': '#e4e0cd',
        'black': '#000000', 'window': '#ffffff',
        'sel_bg': '#316ac5', 'sel_fg': '#ffffff', 'graph_bg': '#ffffff',
        'edge': '#aca899',
        'node_page': '#0a84c9', 'node_file': '#e0a800',
        'node_redirect': '#c62828', 'node_script': '#e67e22',
        'node_api': '#7b52c7', 'node_shell': '#1f8a40', 'node_sel': '#ff6b35',
        'ok': '#177a33', 'err': '#c62828', 'warn': '#9a6400', 'ask': '#c25308',
        'go_bg': '#2e7d32', 'stop_bg': '#b71c1c', 'danger_bg': '#8d2e2e',
        'action_fg': '#ffffff', 'toggle_edge': '#5c584c',
        'bad_bg': '#ffd9d9', 'diff_add': '#d3f5dc', 'diff_del': '#ffdfdf',
        'diff_hdr': '#2d4b8c', 'hit_bg': '#fff2a8', 'cur_bg': '#ffb74d',
        'flag_red': '#ffdcdc', 'flag_orange': '#ffe8cc', 'flag_yellow': '#fff8cc',
        'flag_green': '#d8f7e0', 'flag_blue': '#cdeeff', 'flag_purple': '#e6dcff',
        'dlg_info': '#2a66d6', 'dlg_warn': '#9a6400', 'dlg_err': '#b00000',
        'dlg_sym': '#ffffff', 'dlg_edge': '#5c584c',
        'balloon_bg': '#ffffe1', 'balloon_line': '#aca899', 'code_bg': '#f4f2e6',
        # The Wizard speech balloon keeps the Classic pale yellow here, rather
        # than XP's cream tooltip colour, so the AI popup reads the same as in
        # Classic (tooltips stay cream via balloon_bg above).
        'wizard_bubble': '#fff59d',
        'active_bg': '#dce6f7', 'trough': '#d4d0c8', 'disabled_fg': '#8a8575',
        'select_bg': '#c1d2ee', 'heading_bg': '#b3c3ea',
        'tk_bg': '#ebe8d7', 'accent': '#0a3a8c',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#7e7a6c', 'log_ok': '#167631', 'log_warn': '#905d00', 'log_err': '#c62828',
        # Luna → the Windows PowerShell console: light text on its signature
        # deep blue (#012456), with PowerShell's yellow-ish verbose / red error.
        'terminal': {'bg': '#012456', 'fg': '#eeedf0', 'dim': '#8fa0c8',
                     'resp': '#f0e68c', 'err': '#ff6b68', 'caret': '#eeedf0'},
        'font_stack': ('Tahoma', 'Segoe UI', 'Noto Sans', 'DejaVu Sans'),
        'mono_stack': ('Consolas', 'DejaVu Sans Mono', 'Liberation Mono', 'Courier'),
        'syntax': {
            'keyword': '#0000c8', 'string': '#a31515', 'number': '#6f008a',
            'comment': '#008000', 'punct': '#000080', 'tag': '#0000c8',
            'attr': '#c62828', 'attrval': '#0000c8', 'header_name': '#000080',
            'header_value': '#a31515', 'status': '#6f008a', 'method': '#0000c8',
            'url': '#000080', 'json_key': '#0451a5', 'boolean_null': '#0000c8',
            'regex': '#811f3f'},
    },
    # Frutiger Aero: grass-green chrome (panels, buttons, dropdown + right-click
    # menus) in several shades, white text boxes, BLUE panel-title stripes, and a
    # light-blue selection/hover highlight — the grass / sky Aero pairing.
    'Frutiger Aero': {
        'bg': '#a9ce8a', 'bg_dark': '#7ba35f', 'highlight': '#ffffff',
        'shadow': '#3f5c2a', 'dark_shadow': '#2c4420',
        'title_bg': '#1178bf', 'title_fg': '#ffffff', 'btn': '#b9dd98',
        'black': '#14380a', 'window': '#ffffff',
        'sel_bg': '#aed8f5', 'sel_fg': '#0d3356', 'graph_bg': '#ffffff',
        'edge': '#6f9a52',
        'node_page': '#0a9fd4', 'node_file': '#e0a800',
        'node_redirect': '#c62828', 'node_script': '#e67e22',
        'node_api': '#7b52c7', 'node_shell': '#2e8b2e', 'node_sel': '#ff6b35',
        'ok': '#246010', 'err': '#a81e1e', 'warn': '#8a5800', 'ask': '#9e4208',
        'go_bg': '#2e8b2e', 'stop_bg': '#c62828', 'danger_bg': '#a83232',
        'action_fg': '#ffffff', 'toggle_edge': '#3f5632',
        'bad_bg': '#ffd9d9', 'diff_add': '#d3f5dc', 'diff_del': '#ffdfdf',
        'diff_hdr': '#255871', 'hit_bg': '#fff2a8', 'cur_bg': '#ffcf6b',
        'flag_red': '#ffdcdc', 'flag_orange': '#ffe8cc', 'flag_yellow': '#fff8cc',
        'flag_green': '#d8f7e0', 'flag_blue': '#cdeeff', 'flag_purple': '#e6dcff',
        'dlg_info': '#1178bf', 'dlg_warn': '#a86b00', 'dlg_err': '#b00000',
        'dlg_sym': '#ffffff', 'dlg_edge': '#3f5632',
        'balloon_bg': '#d8ebbf', 'balloon_line': '#7ba35f', 'code_bg': '#e2eed0',
        'active_bg': '#d2e9fb', 'trough': '#93bb72', 'disabled_fg': '#7a9668',
        'select_bg': '#c9e2f7', 'heading_bg': '#9cc37d',
        'tk_bg': '#aacf8b', 'accent': '#0d5fa8',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#3f5c2a', 'log_ok': '#225c0f', 'log_warn': '#704800', 'log_err': '#9b1c1c',
        # Frutiger Aero → a deep aqua console (the Vista/7-era blue).
        'terminal': {'bg': '#04243f', 'fg': '#e4f3ff', 'dim': '#79a7c8',
                     'resp': '#7fd4ff', 'err': '#ff8a80', 'caret': '#e4f3ff'},
        'font_stack': ('Segoe UI', 'Frutiger', 'Myriad Pro', 'Noto Sans',
                       'DejaVu Sans'),
        'mono_stack': ('Consolas', 'DejaVu Sans Mono', 'Liberation Mono', 'Courier'),
        'syntax': {
            'keyword': '#0651a8', 'string': '#2e7d14', 'number': '#7b2fa8',
            'comment': '#3f6b26', 'punct': '#2f6486', 'tag': '#0651a8',
            'attr': '#c62828', 'attrval': '#0651a8', 'header_name': '#14380a',
            'header_value': '#2e7d14', 'status': '#7b2fa8', 'method': '#0651a8',
            'url': '#0b5f8f', 'json_key': '#1178bf', 'boolean_null': '#0651a8',
            'regex': '#8f2a4a'},
    },
    # Neon magenta and cyan on near-black violet.
    'Cyberpunk': {
        'bg': '#120b24', 'bg_dark': '#2b1b4d', 'highlight': '#ff2bd6',
        'shadow': '#8f80c8', 'dark_shadow': '#a597dd',
        'title_bg': '#ff2bd6', 'title_fg': '#120018', 'btn': '#241447',
        'black': '#00f0ff', 'window': '#0a0616',
        'sel_bg': '#ff2bd6', 'sel_fg': '#120018', 'graph_bg': '#0a0616',
        'edge': '#5a4a8f',
        'node_page': '#00f0ff', 'node_file': '#ffe600',
        'node_redirect': '#ff4d6d', 'node_script': '#ff9e00',
        'node_api': '#c77dff', 'node_shell': '#39ff88', 'node_sel': '#ff2bd6',
        'ok': '#39ff88', 'err': '#ff4d6d', 'warn': '#ffe600', 'ask': '#ff9e00',
        'go_bg': '#00c878', 'stop_bg': '#ff4d6d', 'danger_bg': '#e0527a',
        'action_fg': '#0a0616', 'toggle_edge': '#00f0ff',
        'bad_bg': '#4d1030', 'diff_add': '#0f3d2a', 'diff_del': '#471028',
        'diff_hdr': '#c77dff', 'hit_bg': '#5c4a00', 'cur_bg': '#b3005f',
        'flag_red': '#4a1228', 'flag_orange': '#4a2c0f', 'flag_yellow': '#403a08',
        'flag_green': '#0f3a26', 'flag_blue': '#0f2a4a', 'flag_purple': '#35164d',
        'dlg_info': '#00c8d6', 'dlg_warn': '#ffe600', 'dlg_err': '#ff4d6d',
        'dlg_sym': '#0a0616', 'dlg_edge': '#ff2bd6',
        'balloon_bg': '#1d1038', 'balloon_line': '#ff2bd6', 'code_bg': '#160c2e',
        'active_bg': '#3a1f6e', 'trough': '#1a0f33', 'disabled_fg': '#6a5f94',
        'select_bg': '#4b2a8c', 'heading_bg': '#2b1b4f',
        'tk_bg': '#130c25', 'accent': '#ff6be0',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#8f80c8', 'log_ok': '#39ff88', 'log_warn': '#ffe600', 'log_err': '#ff4d6d',
        # Cyberpunk → neon cyan on near-black violet, magenta responses.
        'terminal': {'bg': '#0a0616', 'fg': '#00f0ff', 'dim': '#6a5f94',
                     'resp': '#ff6be0', 'err': '#ff4d6d', 'caret': '#00f0ff'},
        'font_stack': ('Share Tech Mono', 'JetBrains Mono', 'Fira Code',
                       'DejaVu Sans Mono', 'Liberation Mono', 'Courier'),
        'mono_stack': ('Share Tech Mono', 'JetBrains Mono', 'Fira Code',
                       'DejaVu Sans Mono', 'Liberation Mono', 'Courier'),
        'syntax': {
            'keyword': '#ff2bd6', 'string': '#ffe600', 'number': '#ff9e00',
            'comment': '#8f80c8', 'punct': '#a597dd', 'tag': '#ff2bd6',
            'attr': '#39ff88', 'attrval': '#ffe600', 'header_name': '#ff2bd6',
            'header_value': '#ffe600', 'status': '#ff9e00', 'method': '#39ff88',
            'url': '#c77dff', 'json_key': '#39ff88', 'boolean_null': '#ff9e00',
            'regex': '#ff4d6d'},
    },
    # The classic portrait: green phosphor on black. Red and amber only mark
    # errors and warnings; the rest of the scheme stays green.
    'Hacker': {
        'bg': '#000000', 'bg_dark': '#003b00', 'highlight': '#00ff41',
        'shadow': '#00a82b', 'dark_shadow': '#00c832',
        'title_bg': '#00ff41', 'title_fg': '#000000', 'btn': '#0a1f0a',
        'black': '#00ff41', 'window': '#020202',
        'sel_bg': '#00ff41', 'sel_fg': '#000000', 'graph_bg': '#020202',
        'edge': '#00a82b',
        'node_page': '#00ff41', 'node_file': '#b6ff00',
        'node_redirect': '#ff3b30', 'node_script': '#ffb000',
        'node_api': '#00e5a0', 'node_shell': '#7dff9b', 'node_sel': '#ffffff',
        'ok': '#33ff66', 'err': '#ff3b30', 'warn': '#ffb000', 'ask': '#ff8c00',
        'go_bg': '#00c832', 'stop_bg': '#ff3b30', 'danger_bg': '#d9342a',
        'action_fg': '#000000', 'toggle_edge': '#00ff41',
        'bad_bg': '#3d0000', 'diff_add': '#003300', 'diff_del': '#3d0a0a',
        'diff_hdr': '#00b838', 'hit_bg': '#4d4d00', 'cur_bg': '#805a00',
        'flag_red': '#3d0505', 'flag_orange': '#3d2300', 'flag_yellow': '#333300',
        'flag_green': '#002b0b', 'flag_blue': '#00262b', 'flag_purple': '#2b0033',
        'dlg_info': '#00c832', 'dlg_warn': '#ffb000', 'dlg_err': '#ff3b30',
        'dlg_sym': '#000000', 'dlg_edge': '#00ff41',
        'balloon_bg': '#001a00', 'balloon_line': '#00ff41', 'code_bg': '#001000',
        'active_bg': '#004d14', 'trough': '#001400', 'disabled_fg': '#006b1b',
        'select_bg': '#005c1a', 'heading_bg': '#002b0f',
        'tk_bg': '#000100', 'accent': '#b6ff00',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#00a82b', 'log_ok': '#33ff66', 'log_warn': '#ffb000', 'log_err': '#ff3b30',
        # Hacker → the classic green phosphor terminal (its signature look).
        'terminal': {'bg': '#000000', 'fg': '#00ff41', 'dim': '#00a82b',
                     'resp': '#00e5ff', 'err': '#ff3b30', 'caret': '#00ff41'},
        'font_stack': ('Terminus', 'Fixedsys', 'DejaVu Sans Mono',
                       'Liberation Mono', 'Courier'),
        'mono_stack': ('Terminus', 'Fixedsys', 'DejaVu Sans Mono',
                       'Liberation Mono', 'Courier'),
        'syntax': {
            'keyword': '#b6ff00', 'string': '#ffb000', 'number': '#00e5ff',
            'comment': '#00a82b', 'punct': '#00c832', 'tag': '#b6ff00',
            'attr': '#7dff9b', 'attrval': '#ffb000', 'header_name': '#7dff9b',
            'header_value': '#00ff41', 'status': '#00e5ff', 'method': '#b6ff00',
            'url': '#7dff9b', 'json_key': '#7dff9b', 'boolean_null': '#00e5ff',
            'regex': '#ffb000'},
    },
    # A fun one: pastel beige, mint and three blues (title stripes, selection,
    # button hover), in Comic Sans.
    'Script-kiddie': {
        'bg': '#fbf1d3', 'bg_dark': '#e6d8ae', 'highlight': '#ffffff',
        'shadow': '#8a6fb0', 'dark_shadow': '#6f5497',
        'title_bg': '#a9cff2', 'title_fg': '#2f1a52', 'btn': '#c9f2dd',
        'black': '#5b3a8c', 'window': '#fffdf2',
        'sel_bg': '#8ec5f0', 'sel_fg': '#2f1a52', 'graph_bg': '#fffdf2',
        'edge': '#8ec5f0',
        'node_page': '#6ab7ff', 'node_file': '#f2c94c',
        'node_redirect': '#ff7a93', 'node_script': '#ffa96b',
        'node_api': '#b78cf2', 'node_shell': '#6fd69b', 'node_sel': '#ff8fc7',
        'ok': '#2a8f5b', 'err': '#d6336c', 'warn': '#a97f00', 'ask': '#d9560a',
        'go_bg': '#9be3b4', 'stop_bg': '#ffa3b1', 'danger_bg': '#ff8fa0',
        'action_fg': '#2f1a52', 'toggle_edge': '#6f5497',
        'bad_bg': '#ffd1dc', 'diff_add': '#d6f5e3', 'diff_del': '#ffd6e4',
        'diff_hdr': '#7a5cc0', 'hit_bg': '#fff3a0', 'cur_bg': '#ffc48a',
        'flag_red': '#ffd9e0', 'flag_orange': '#ffe6cf', 'flag_yellow': '#fff8c9',
        'flag_green': '#d9f7e6', 'flag_blue': '#d6ecff', 'flag_purple': '#eadcff',
        'dlg_info': '#6fa8dc', 'dlg_warn': '#e0b020', 'dlg_err': '#e8638a',
        'dlg_sym': '#ffffff', 'dlg_edge': '#6f5497',
        'balloon_bg': '#fff7b8', 'balloon_line': '#8ec5f0', 'code_bg': '#e8f3fc',
        'active_bg': '#d6eafb', 'trough': '#efe3bd', 'disabled_fg': '#b3a0c9',
        'select_bg': '#bfe0f7', 'heading_bg': '#c9e2f8',
        'tk_bg': '#fbf2d4', 'accent': '#7a3fd1',
        # Log colours (Settings ▸ Logs, startup splash, status line): readable
        # on both the text-box and the panel background.
        'log_ts': '#8a6fb0', 'log_ok': '#247b4e', 'log_warn': '#8a6800', 'log_err': '#cc2962',
        # Script-kiddie → a dark grape console with pastel text.
        'terminal': {'bg': '#2f1a52', 'fg': '#ece3ff', 'dim': '#b78cf2',
                     'resp': '#8ec5f0', 'err': '#ff7a93', 'caret': '#ece3ff'},
        # Comic Sans itself is rarely on Linux; install.sh adds Comic Neue.
        'font_stack': ('Comic Sans MS', 'Comic Neue', 'Comic Relief', 'Chilanka',
                       'DejaVu Sans'),
        'mono_stack': ('Comic Mono', 'Comic Sans MS', 'Comic Neue', 'Comic Relief',
                       'Chilanka', 'DejaVu Sans Mono'),
        'syntax': {
            'keyword': '#7a3fd1', 'string': '#c2377a', 'number': '#b85a00',
            'comment': '#2a8f5b', 'punct': '#6f5497', 'tag': '#7a3fd1',
            'attr': '#d6336c', 'attrval': '#1f6fc2', 'header_name': '#7a3fd1',
            'header_value': '#c2377a', 'status': '#b85a00', 'method': '#7a3fd1',
            'url': '#1f6fc2', 'json_key': '#1f6fc2', 'boolean_null': '#b85a00',
            'regex': '#c2377a'},
    },
}
# Tree and table background: the text-box colour unless a style sets its own.
for _spec in STYLES.values():
    _spec.setdefault('tree_bg', _spec['window'])
# Sheller terminal palette: fall back to the Classic (cmd.exe) console.
_DEFAULT_TERMINAL = STYLES[DEFAULT_STYLE]['terminal']
for _spec in STYLES.values():
    _spec.setdefault('terminal', _DEFAULT_TERMINAL)
# Wizard speech balloon: its own colour so a style can set it apart from the
# tooltip balloon (Luna does); every other style reuses its tooltip colour.
for _spec in STYLES.values():
    _spec.setdefault('wizard_bubble', _spec['balloon_bg'])
STYLE_NAMES = tuple(STYLES)

C = dict(STYLES[DEFAULT_STYLE])
C.update(style=DEFAULT_STYLE,
         font=('MS Sans Serif', 8),
         font_b=('MS Sans Serif', 8, 'bold'),
         mono=('Courier', 9))


def style_name(name) -> str:
    """`name` when it is a known style, else the default (an old or hand-edited
    settings file must never stop the app from starting)."""
    return name if name in STYLES else DEFAULT_STYLE


def _first_family(stack):
    """The first family of `stack` installed on this display; the last one when
    none is (Tk substitutes it), and the first when there is no Tk root yet."""
    root = tk._default_root
    if root is None:
        return stack[0]
    try:
        from tkinter import font as _tkfont
        have = {f.lower() for f in _tkfont.families(root)}
    except tk.TclError:
        return stack[0]
    for fam in stack:
        if fam.lower() in have:
            return fam
    return stack[-1]


_CLASSIC_SYNTAX = {}            # SYNTAX_COLORS' own values, saved at the first switch


def set_style(name):
    """Make `name` the active style in `C` (and the syntax colours), keeping the
    current font sizes. Widgets read it as they are created; restyle_app() also
    updates the ones already open."""
    name = style_name(name)
    spec = STYLES[name]
    size, mono_size = C['font'][1], C['mono'][1]
    C.update(spec)
    ui, mono = _first_family(spec['font_stack']), _first_family(spec['mono_stack'])
    C.update(style=name, font=(ui, size), font_b=(ui, size, 'bold'),
             mono=(mono, mono_size))
    syntax = globals().get('SYNTAX_COLORS')
    if syntax:
        if not _CLASSIC_SYNTAX:
            _CLASSIC_SYNTAX.update(
                {tag: cfg['foreground'] for tag, cfg in syntax.items()})
        colours = spec.get('syntax') or _CLASSIC_SYNTAX
        for tag, cfg in syntax.items():
            cfg['foreground'] = colours[tag]
    return name


_NAMED_UI_FONTS = ('TkDefaultFont', 'TkTextFont', 'TkMenuFont', 'TkHeadingFont',
                   'TkCaptionFont', 'TkSmallCaptionFont', 'TkIconFont',
                   'TkTooltipFont')


def _apply_named_fonts(root):
    """Point Tk's named default fonts (used by whatever sets no font, such as the
    Treeviews) at the style's families; Classic's fonts mean the originals."""
    from tkinter import font as _tkfont
    saved = root.__dict__.setdefault('_tk_font_families', {})
    for name in _NAMED_UI_FONTS + ('TkFixedFont',):
        try:
            fnt = _tkfont.nametofont(name, root=root)
        except (tk.TclError, TypeError):
            continue
        saved.setdefault(name, fnt.actual('family'))
        if C['font_stack'] == STYLES[DEFAULT_STYLE]['font_stack']:
            family = saved[name]
        else:
            family = C['mono'][0] if name == 'TkFixedFont' else C['font'][0]
        fnt.configure(family=family)


def apply_option_db(root):
    """Seed Tk's option database for widgets created from now on. Many set no
    colour at all and would keep Tk's black text, unreadable on a dark style.
    Classic adds no colours, so those widgets look exactly as Tk draws them."""
    root.option_clear()
    # Kill the keyboard-focus dotted ring on every push button / checkbox / radio /
    # menu button across the WHOLE app, main window and popups alike (the app is
    # mouse-driven, so nothing loses usability).
    for cls in ('Button', 'Checkbutton', 'Radiobutton', 'Menubutton'):
        root.option_add('*%s.takeFocus' % cls, '0')
        root.option_add('*%s.highlightThickness' % cls, '0')
    if C['style'] == DEFAULT_STYLE:
        return
    for pattern, key in (
            ('*background', 'tk_bg'), ('*foreground', 'black'),
            ('*activeBackground', 'active_bg'), ('*activeForeground', 'black'),
            ('*disabledForeground', 'disabled_fg'),
            ('*highlightBackground', 'tk_bg'), ('*highlightColor', 'black'),
            ('*selectBackground', 'select_bg'), ('*selectForeground', 'black'),
            ('*inactiveSelectBackground', 'select_bg'),
            ('*insertBackground', 'black'), ('*troughColor', 'trough'),
            ('*selectColor', 'window'), ('*disabledBackground', 'tk_bg'),
            ('*readonlyBackground', 'window'), ('*buttonBackground', 'btn'),
            ('*Button.background', 'btn'), ('*Menubutton.background', 'btn'),
            ('*Entry.background', 'window'), ('*Text.background', 'window'),
            ('*Listbox.background', 'window'), ('*Spinbox.background', 'window'),
            ('*Menu.background', 'btn')):
        root.option_add(pattern, C[key])


# ── live switch: repaint what is already on screen ──
# A widget copies its colours and font when it is created, so changing `C` alone
# only affects new windows. Colours are translated old → new by the job they do,
# since a palette reuses one value for several jobs (Classic's white is a window
# background AND selected text). First key wins within a job.
_BG_KEYS = ('bg', 'window', 'btn', 'title_bg', 'sel_bg', 'tk_bg', 'heading_bg',
            'active_bg',
            'trough', 'select_bg', 'go_bg', 'stop_bg', 'danger_bg', 'diff_add',
            'diff_del', 'bad_bg', 'hit_bg', 'cur_bg', 'flag_red', 'flag_orange',
            'flag_yellow', 'flag_green', 'flag_blue', 'flag_purple', 'balloon_bg',
            'code_bg', 'graph_bg', 'dlg_info', 'dlg_warn', 'dlg_err', 'bg_dark',
            'shadow', 'dark_shadow', 'highlight', 'ok', 'err', 'warn', 'ask',
            'node_page', 'node_file', 'node_redirect', 'node_script', 'node_api',
            'node_shell', 'node_sel', 'edge')
_FG_KEYS = ('black', 'shadow', 'dark_shadow', 'sel_fg', 'title_fg', 'action_fg',
            'accent', 'ok', 'err', 'warn', 'ask', 'disabled_fg',
            'diff_hdr', 'balloon_line', 'toggle_edge', 'dlg_edge', 'dlg_sym',
            'highlight', 'node_page', 'node_file', 'node_redirect', 'node_script',
            'node_api', 'node_shell', 'node_sel', 'edge', 'bg_dark', 'btn', 'bg',
            'window')
_BG_OPTIONS = ('background', 'activebackground', 'disabledbackground',
               'readonlybackground', 'selectbackground', 'inactiveselectbackground',
               'highlightbackground', 'troughcolor', 'selectcolor',
               'buttonbackground')
_FG_OPTIONS = ('foreground', 'activeforeground', 'disabledforeground',
               'selectforeground', 'insertbackground', 'highlightcolor')
_BUTTON_CLASSES = ('Button', 'Menubutton')
# Options that paint a selection or hover, not a surface. Classic uses one navy for
# both selections and title bars; this is what tells them apart.
_SELECTION_OPTIONS = ('selectbackground', 'inactiveselectbackground',
                      'activebackground')


def _refit_dropdown(b):
    """Re-space a dropdown button's label and ▾ (spaces measured in the old font)."""
    if getattr(b, '_tri_label', None) is not None:
        _apply_tri(b)
    else:
        b.config(text=_dd_btn_text(b, str(b.cget('text'))[:-1].strip()))


class _Restyler:
    """One old-style → new-style translation over a tree of live widgets."""

    def __init__(self, root, old):
        self.root = root
        self.old = old
        self.rgb_cache = {}
        self.bg = self._table(_BG_KEYS)
        self.fg = self._table(_FG_KEYS)

    def _rgb(self, colour):
        """`colour` as an (r, g, b) tuple, or None when Tk can't resolve it."""
        colour = str(colour)
        if colour not in self.rgb_cache:
            try:
                self.rgb_cache[colour] = self.root.winfo_rgb(colour)
            except tk.TclError:
                self.rgb_cache[colour] = None
        return self.rgb_cache[colour]

    def _table(self, keys):
        table = {}
        for key in keys:
            table.setdefault(self._rgb(self.old[key]), C[key])
        return table

    def bg_of(self, colour, cls='', selection=False):
        """The new colour for a background `colour` on a widget of class `cls`;
        `selection` when it paints a selection or hover."""
        rgb = self._rgb(colour)
        if selection and rgb == self._rgb(self.old['sel_bg']):
            return C['sel_bg']
        if cls in _BUTTON_CLASSES and rgb == self._rgb(self.old['btn']):
            return C['btn']
        return self.bg.get(rgb)

    def fg_of(self, colour, cls=''):
        """The new colour for a foreground `colour` on a widget of class `cls`."""
        rgb = self._rgb(colour)
        if cls in _BUTTON_CLASSES and rgb == self._rgb(self.old['action_fg']):
            return C['action_fg']
        return self.fg.get(rgb)

    def font_of(self, font):
        """`font` in the new style's family, or None if it isn't one of the old
        style's (named fonts and fixed ones such as an icon's stay as they are).
        When the old style used one family for both, only the UI font is drawn at
        the UI size."""
        try:
            parts = self.root.tk.splitlist(str(font))
            family, size = parts[0], int(parts[1])
        except (tk.TclError, IndexError, ValueError):
            return None
        old_ui, old_mono = self.old['font'][0], self.old['mono'][0]
        if family == old_ui and family == old_mono:
            is_mono = size != self.old['font'][1]
        elif family == old_ui:
            is_mono = False
        elif family == old_mono:
            is_mono = True
        else:
            return None
        return ((C['mono'] if is_mono else C['font'])[0], size) + tuple(parts[2:])

    def widget(self, w):
        """Repaint `w`'s own options and contents, then its children. A widget
        may set `_keep_style` (skipped, with its children) or define `_on_style()`
        (called to redraw whatever it paints from `C`)."""
        if getattr(w, '_keep_style', False):
            return
        try:
            cls = w.winfo_class()
            keys = set(w.keys())
            changes = {}
            for opt in _BG_OPTIONS:
                if opt in keys and (new := self.bg_of(w.cget(opt), cls,
                                                      opt in _SELECTION_OPTIONS)):
                    changes[opt] = new
            for opt in _FG_OPTIONS:
                if opt in keys and (new := self.fg_of(w.cget(opt), cls)):
                    changes[opt] = new
            if 'font' in keys and (new := self.font_of(w.cget('font'))):
                changes['font'] = new
            if changes:
                w.configure(**changes)
            if cls == 'Button' and str(w.cget('text')).endswith('▾'):
                _refit_dropdown(w)
            if cls == 'Text':
                self._text(w)
            elif cls == 'Canvas':
                self._canvas(w)
            elif cls == 'Treeview':
                self._tree(w)
            hook = getattr(w, '_on_style', None)
            if hook is not None:
                hook()
            children = w.winfo_children()
        except tk.TclError:             # destroyed under us, or not a plain widget
            return
        for child in children:
            self.widget(child)

    def _text(self, w):
        prefix = globals().get('_SYN_PREFIX') or '\0'
        syntax = globals().get('SYNTAX_COLORS') or {}
        for tag in w.tag_names():
            changes = {}
            fg = w.tag_cget(tag, 'foreground')
            if tag.startswith(prefix) and tag[len(prefix):] in syntax:
                changes['foreground'] = syntax[tag[len(prefix):]]['foreground']
            elif fg and (new := self.fg_of(fg)):
                changes['foreground'] = new
            bg = w.tag_cget(tag, 'background')
            if bg and (new := self.bg_of(bg, selection=tag == 'sel')):
                changes['background'] = new
            font = w.tag_cget(tag, 'font')
            if font and (new := self.font_of(font)):
                changes['font'] = new
            if changes:
                w.tag_configure(tag, **changes)

    def _canvas(self, w):
        for item in w.find_all():
            kind = w.type(item)
            if kind not in ('rectangle', 'oval', 'polygon', 'arc', 'line', 'text'):
                continue
            changes = {}
            fill = w.itemcget(item, 'fill')
            if fill:
                new = (self.fg_of(fill) if kind in ('line', 'text')
                       else self.bg_of(fill))
                if new:
                    changes['fill'] = new
            if kind not in ('line', 'text'):
                outline = w.itemcget(item, 'outline')
                if outline and (new := self.fg_of(outline)):
                    changes['outline'] = new
            if changes:
                w.itemconfigure(item, **changes)

    def _tree(self, w):
        for tag in w.tk.splitlist(w.tk.call(w, 'tag', 'names')):
            changes = {}
            bg = w.tag_configure(tag, 'background')
            if tag in C:                # a flag tint: named after its palette key
                changes['background'] = C[tag]
            elif bg and (new := self.bg_of(bg)):
                changes['background'] = new
            fg = w.tag_configure(tag, 'foreground')
            if fg and (new := self.fg_of(fg)):
                changes['foreground'] = new
            if changes:
                w.tag_configure(tag, **changes)


def restyle_app(root, name):
    """Switch to style `name` live: the palette, the defaults for new widgets, the
    ttk theme and every widget already open. Nothing is rebuilt or restarted, so a
    running scan or proxy carries on."""
    old = dict(C)
    name = set_style(name)
    apply_option_db(root)
    _apply_named_fonts(root)
    _Restyler(root, old).widget(root)
    apply_theme(root)       # last: it sets new colours the walk would re-translate
    return name
