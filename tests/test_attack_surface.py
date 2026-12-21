"""Node Inspector ▸ Overview ▸ Possible Attack Surface: passive leads from one
request/response pair (surface.py), and the list that replaced Links."""
import base64
import json
import threading
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _node(url='https://shop.test/item', method='GET', req_headers=None,
          req_body='', status=200, resp_headers=None, resp_body=''):
    n = R.SiteNode(url)
    n.req_method, n.req_url = method, url
    n.req_headers = dict(req_headers or {})
    n.req_body = req_body
    n.resp_status, n.resp_reason = status, 'OK'
    n.resp_headers = dict(resp_headers or {'Content-Type': 'application/json'})
    n.resp_body = resp_body
    return n


def _cats(node):
    return {(f['cat'], f['where']) for f in R.attack_surface(node)}


def _sev(node, cat, where):
    for f in R.attack_surface(node):
        if f['cat'] == cat and f['where'] == where:
            return f['sev']
    return None


class InputRules(unittest.TestCase):
    def test_redirect_param_with_url_value_is_high_ssrf(self):
        n = _node('https://a.test/login?next=https://evil.test/x')
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "next"'), 'High')

    def test_redirect_param_name_alone_is_medium(self):
        n = _node('https://a.test/login?next=home')
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "next"'), 'Medium')

    def test_file_param_and_path_value_is_lfi(self):
        n = _node('https://a.test/view?file=reports/q1.pdf')
        self.assertEqual(_sev(n, 'LFI / Path traversal', 'param "file"'), 'High')

    def test_command_param(self):
        n = _node('https://a.test/tools?ping=8.8.8.8')
        self.assertIn(('Command injection', 'param "ping"'), _cats(n))

    def test_numeric_id_param_and_path_segment_are_idor(self):
        n = _node('https://a.test/api/users/1042/invoices?invoice_id=884')
        c = _cats(n)
        self.assertIn(('IDOR', 'param "invoice_id"'), c)
        self.assertIn(('IDOR', 'path segment "1042"'), c)

    def test_uuid_path_segment_is_idor(self):
        n = _node('https://a.test/doc/3f2b8c1e-1d2a-4b7c-9e0f-a1b2c3d4e5f6')
        self.assertIn(('IDOR', 'path segment "3f2b8c1e-1d2a-4b7c-9e0f-a1b2c3d4e5f6"'),
                      _cats(n))

    def test_jwt_cookie_and_bearer(self):
        head = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b'=')
        body = base64.urlsafe_b64encode(b'{"sub":"42","role":"user"}').rstrip(b'=')
        jwt = f'{head.decode()}.{body.decode()}.sig_abc'
        n = _node(req_headers={'Cookie': f'session={jwt}',
                               'Authorization': f'Bearer {jwt}'})
        rows = [f for f in R.attack_surface(n) if f['cat'] == 'JWT attacks']
        self.assertTrue(any('HS256' in f['why'] for f in rows
                            if f['where'] == 'cookie "session"'), rows)
        self.assertTrue(any(f['where'] == 'header "Authorization"' for f in rows))

    def test_serialized_blobs_are_deserialization(self):
        n = _node('https://a.test/x?state=rO0ABXNyABFqYXZh&p=O:8:"stdClass":0:{}')
        c = _cats(n)
        self.assertIn(('Insecure deserialization', 'param "state"'), c)
        self.assertIn(('Insecure deserialization', 'param "p"'), c)

    def test_base64_json_value_is_tamperable(self):
        v = base64.b64encode(json.dumps({'user': 'bob', 'admin': False}).encode())
        n = _node('https://a.test/x?ctx=' + v.decode().rstrip('='))
        self.assertIn(('Tamperable encoded data', 'param "ctx"'), _cats(n))

    def test_json_body_privileged_field_and_mass_assignment(self):
        n = _node(method='POST',
                  req_headers={'Content-Type': 'application/json',
                               'Authorization': 'Bearer x'},
                  req_body='{"name":"bob","profile":{"role":"user"}}')
        c = _cats(n)
        self.assertIn(('Privilege escalation / Mass assignment',
                       'JSON field "profile.role"'), c)
        self.assertIn(('Privilege escalation / Mass assignment', 'JSON body'), c)

    def test_multipart_file_upload(self):
        body = ('--b\r\nContent-Disposition: form-data; name="avatar"; '
                'filename="me.png"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--b--')
        n = _node(method='POST', req_body=body,
                  req_headers={'Content-Type': 'multipart/form-data; boundary=b'})
        self.assertEqual(_sev(n, 'File upload', 'form field "avatar"'), 'High')

    def test_xml_body_is_xxe_and_graphql_detected(self):
        self.assertIn(('XXE', 'request body'), _cats(_node(
            method='POST', req_headers={'Content-Type': 'application/xml'},
            req_body='<?xml version="1.0"?><a/>')))
        self.assertIn(('GraphQL', 'request'), _cats(_node(
            'https://a.test/graphql', method='POST',
            req_headers={'Content-Type': 'application/json'},
            req_body='{"query":"{ me { id } }"}')))


class ReflectionAndRequest(unittest.TestCase):
    def test_value_reflected_in_html_is_xss(self):
        n = _node('https://a.test/search?q=moonbeam42',
                  resp_headers={'Content-Type': 'text/html'},
                  resp_body='<p>Results for moonbeam42</p>')
        self.assertEqual(_sev(n, 'Reflected XSS', 'param "q"'), 'High')
        self.assertIn(('SSTI', 'param "q"'), _cats(n))

    def test_value_reflected_in_location_is_open_redirect(self):
        n = _node('https://a.test/go?to=dashboard', status=302,
                  resp_headers={'Location': '/app/dashboard'})
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "to"'), 'High')

    def test_csrf_only_for_cookie_auth_without_token(self):
        form = {'Content-Type': 'application/x-www-form-urlencoded',
                'Cookie': 'sid=abc123'}
        n = _node(method='POST', req_headers=form, req_body='email=a@b.c')
        self.assertEqual(_sev(n, 'CSRF', 'POST request'), 'Medium')
        n = _node(method='POST', req_headers=form,
                  req_body='email=a@b.c&csrf_token=zz')
        self.assertIsNone(_sev(n, 'CSRF', 'POST request'))
        n = _node(method='POST', req_headers=dict(form, Authorization='Bearer t'),
                  req_body='email=a@b.c')
        self.assertIsNone(_sev(n, 'CSRF', 'POST request'))


class ResponseRules(unittest.TestCase):
    def test_cors_reflects_origin_with_credentials(self):
        n = _node(req_headers={'Origin': 'https://evil.test'},
                  resp_headers={'Access-Control-Allow-Origin': 'https://evil.test',
                                'Access-Control-Allow-Credentials': 'true'})
        self.assertEqual(_sev(n, 'CORS misconfiguration',
                              'Access-Control-Allow-Origin'), 'High')

    def test_html_without_csp_or_xfo(self):
        c = _cats(_node(resp_headers={'Content-Type': 'text/html'},
                        resp_body='<html></html>'))
        self.assertIn(('XSS amplification', 'response headers'), c)
        self.assertIn(('Clickjacking', 'response headers'), c)
        c = _cats(_node(resp_headers={
            'Content-Type': 'text/html', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'"}))
        self.assertNotIn(('Clickjacking', 'response headers'), c)
        self.assertNotIn(('XSS amplification', 'response headers'), c)

    def test_cookie_flags(self):
        n = _node(resp_headers={'Set-Cookie': 'sid=1; Path=/; Secure'})
        f = [x for x in R.attack_surface(n) if x['cat'] == 'Cookie flags']
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]['why'], 'missing HttpOnly, SameSite')

    def test_disclosures(self):
        n = _node(resp_body="You have an error in your SQL syntax near ''' "
                            "AKIAABCDEFGHIJKLMNOP host 10.0.3.7",
                  resp_headers={'Content-Type': 'text/plain',
                                'X-Powered-By': 'PHP/7.2.1'})
        c = _cats(n)
        self.assertIn(('SQL injection', 'response body'), c)
        self.assertIn(('Exposed secret', 'response body'), c)
        self.assertIn(('Information disclosure', 'response body'), c)
        self.assertIn(('Version disclosure', 'header "X-Powered-By"'), c)

    def test_sorted_most_likely_first_and_row_format(self):
        n = _node('https://a.test/go?next=https://x.test&id=5',
                  resp_headers={'Content-Type': 'text/html'})
        sevs = [R.SURFACE_SEVERITIES.index(f['sev'])
                for f in R.attack_surface(n)]
        self.assertEqual(sevs, sorted(sevs))
        self.assertEqual(
            R.surface_row({'sev': 'High', 'cat': 'SSRF / Open Redirect',
                           'where': 'param "next"', 'why': 'value is a URL'}),
            '[High] SSRF / Open Redirect — param "next": value is a URL')
        self.assertEqual(
            R.surface_row({'sev': 'Low', 'cat': 'X', 'where': 'w', 'why': 'y',
                           'wstg': ('INJT-18', 'INJT-23')}),
            '[Low] X — w: y (WSTG-INJT-18)')

    def test_plain_static_get_has_no_findings(self):
        n = _node('https://a.test/static/app.css',
                  resp_headers={'Content-Type': 'text/css',
                                'X-Content-Type-Options': 'nosniff',
                                'Strict-Transport-Security': 'max-age=31536000'},
                  resp_body='body{color:red}')
        self.assertEqual(R.attack_surface(n), [])

    def test_unsent_node_does_not_crash(self):
        n = R.SiteNode('https://a.test/x?next=https://y.test')
        self.assertIn(('SSRF / Open Redirect', 'param "next"'), _cats(n))


class Colours(unittest.TestCase):
    def test_every_style_every_severity_is_readable(self):
        for name, pal in R.STYLES.items():
            seen = set()
            for sev in R.SURFACE_SEVERITIES:
                c = R.surface_color(sev, pal, pal['window'])
                self.assertGreaterEqual(R.surface_contrast(c, pal['window']), 4.5,
                                        (name, sev, c))
                seen.add(c)
            self.assertEqual(len(seen), 4, name)          # four distinct colours

    def test_readable_colour_kept_as_is(self):
        pal = {'err': '#b71c1c', 'window': '#ffffff'}
        self.assertEqual(R.surface_color('High', pal), '#b71c1c')


@unittest.skipIf(_root is None, 'no display for Tk')
class InspectorList(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('900x600+0+0')
        self.ip = R.InfoPanel(self.top, None)
        self.ip.pack(fill='both', expand=True)
        self.top.update()

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_overview_lists_attack_surface_instead_of_links(self):
        labels = [w.cget('text') for w in self.ip._ov_t0.winfo_children()
                  if isinstance(w, tk.Label)]
        self.assertIn('Possible Attack Surface:', labels)
        self.assertNotIn('Links:', labels)
        self.assertFalse(hasattr(self.ip, 'links_lb'))
        n = _node('https://a.test/login?next=https://evil.test')
        n.links = ['https://a.test/about']
        self.ip.show(n)
        rows = self._rows()
        self.assertIn('[High] SSRF / Open Redirect — param "next": value is a URL '
                      '(WSTG-INJT-18)', rows)
        self.assertNotIn('https://a.test/about', rows)
        self.ip.clear()
        self.assertEqual(self.ip.surface_lb.size(), 0)

    def test_surface_list_has_a_horizontal_scrollbar(self):
        lb = self.ip.surface_lb
        # a long row must scroll sideways, not widen the inspector
        self.assertTrue(lb.cget('xscrollcommand'))
        hbars = [w for w in lb.master.winfo_children()
                 if isinstance(w, tk.Scrollbar) and
                 str(w.cget('orient')) == 'horizontal']
        self.assertEqual(len(hbars), 1)
        # it drives the listbox's xview
        self.assertIn('xview', str(hbars[0].cget('command')))

    def test_hover_text_describes_the_list_not_a_row(self):
        # the tooltip is one static description of the whole list, not the
        # per-row detail that surface_detail() builds
        self.assertNotIn('WSTG', R._SURFACE_HELP)
        self.assertNotIn('CWE', R._SURFACE_HELP)
        self.assertIn('worth testing', R._SURFACE_HELP)
        self.assertFalse(hasattr(self.ip, '_surface_tip'))

    def _rows(self, secs=5):
        end = time.time() + secs
        while time.time() < end:
            self.top.update()
            rows = list(self.ip.surface_lb.get(0, 'end'))
            if rows != [self.ip.SURFACE_BUSY]:
                return rows
            time.sleep(0.02)
        return list(self.ip.surface_lb.get(0, 'end'))

    def test_analysed_off_the_ui_thread_then_cached(self):
        n = _node('https://a.test/x?next=https://e.test')
        calls = []
        real = R.attack_surface

        def slow(node):
            calls.append(threading.current_thread() is threading.main_thread())
            time.sleep(0.2)
            return real(node)
        with mock.patch.object(R, 'attack_surface', side_effect=slow):
            self.ip.show(n)
            self.assertEqual(list(self.ip.surface_lb.get(0, 'end')),
                             [self.ip.SURFACE_BUSY])     # the UI is not blocked
            self.assertTrue(any('next' in r for r in self._rows()))
            self.assertEqual(calls, [False])             # ran on a worker
            self.ip.show(n)                              # unchanged → cache
            self.assertNotEqual(list(self.ip.surface_lb.get(0, 'end')),
                                [self.ip.SURFACE_BUSY])
            self.assertEqual(len(calls), 1)
            n.resp_body = '<p>changed</p>'                # new response → again
            self.ip.show(n)
            self._rows()
            self.assertEqual(len(calls), 2)

    def test_stale_result_never_shown_for_another_node(self):
        slow_node = _node('https://a.test/slow?next=https://e.test')
        fast_node = _node('https://a.test/fast?file=a.php')
        real = R.attack_surface

        def maybe_slow(node):
            if node is slow_node:
                time.sleep(0.3)
            return real(node)
        with mock.patch.object(R, 'attack_surface', side_effect=maybe_slow):
            self.ip.show(slow_node)
            self.ip.show(fast_node)
            self._rows()
            end = time.time() + 0.6
            while time.time() < end:
                self.top.update()
                time.sleep(0.02)
        rows = list(self.ip.surface_lb.get(0, 'end'))
        self.assertTrue(any('"file"' in r for r in rows), rows)
        self.assertFalse(any('"next"' in r for r in rows), rows)

    def test_rows_coloured_by_severity(self):
        n = _node('https://a.test/x?next=https://e.test&q=1',
                  resp_headers={'Content-Type': 'text/html'}, resp_body='<p>')
        self.ip.show(n)
        self._rows()
        lb, found = self.ip.surface_lb, self.ip._surface_findings
        self.assertEqual({f['sev'] for f in found} >= {'High', 'Low'}, True)
        bg = lb.cget('background')
        for i, f in enumerate(found):
            self.assertEqual(lb.itemcget(i, 'foreground'),
                             R.surface_color(f['sev'], R.C, bg), f)
        colours = {f['sev']: lb.itemcget(i, 'foreground')
                   for i, f in enumerate(found)}
        self.assertNotEqual(colours['High'], colours['Low'])

    def test_style_switch_repaints_rows(self):
        n = _node('https://a.test/x?next=https://e.test')
        self.ip.show(n)
        self._rows()
        lb = self.ip.surface_lb
        with mock.patch.dict(R.C, {'err': '#123456', 'window': '#ffffff'}):
            lb._on_style()
            self.assertEqual(lb.itemcget(0, 'foreground'),
                             R.surface_color('High', R.C, lb.cget('background')))

    def test_hover_detail(self):
        f = R.attack_surface(_node('https://a.test/x?next=https://e.test'))[0]
        d = R.surface_detail(f)
        self.assertIn('WSTG ' + ', '.join(f['wstg']), d)
        self.assertIn('Source: ', d)
        self.assertIn('not a confirmed vulnerability', d)


if __name__ == '__main__':
    unittest.main()
