"""Possible Attack Surface, batch 2: the response body — HTML structure, the
context a reflected value lands in, JavaScript sources / sinks, gitleaks
secrets, retire.js vulnerable libraries, disclosure (ZAP passive rules)."""
import unittest

from _bootstrap import mitmagick as R
from test_attack_surface import _node, _cats, _sev

HTML = {'Content-Type': 'text/html; charset=utf-8'}
JS = {'Content-Type': 'application/javascript'}


def _find(node, cat, where=None):
    return [f for f in R.attack_surface(node)
            if f['cat'] == cat and (where is None or f['where'] == where)]


def _page(body, url='https://a.test/p', **kw):
    return _node(url, resp_headers=kw.pop('resp_headers', HTML), resp_body=body,
                 **kw)


class Data(unittest.TestCase):
    def test_bundled_data_loads(self):
        d = R._as_load_data()
        self.assertGreater(len(d['gitleaks']), 200)
        self.assertGreater(len(d['retire']), 50)
        self.assertIn('jquery', d['retire'])

    def test_version_compare(self):
        vul = [{'below': '3.5.0', 'atOrAbove': '1.2'}]
        self.assertTrue(R._as_vulnerable('1.12.4', vul))
        self.assertFalse(R._as_vulnerable('3.5.0', vul))
        self.assertFalse(R._as_vulnerable('1.1.9', vul))
        self.assertTrue(R._as_vulnerable('3.5.0-beta1', [{'below': '3.5.0'}]))


class HtmlRules(unittest.TestCase):
    def test_forms(self):
        body = ('<form action="http://a.test/login" method="post">'
                '<input name="user"><input type="password" name="pw">'
                '<input type="hidden" name="price" value="10">'
                '<input type="file" name="f"><textarea name="comment"></textarea>'
                '</form>')
        n = _page(body)
        where = 'form "http://a.test/login"'
        self.assertEqual(_sev(n, 'CSRF', where), 'Medium')
        self.assertEqual(_sev(n, 'Cleartext credentials', where), 'High')
        self.assertIn(('File upload', where), _cats(n))
        self.assertIn(('Stored XSS', where), _cats(n))
        self.assertIn(('Browser-stored password', where), _cats(n))
        self.assertEqual(_sev(n, 'Client-trusted business value',
                              'hidden field "price"'), 'Medium')

    def test_form_with_token_and_get_password(self):
        n = _page('<form method="post"><input type="hidden" name="csrf_token" '
                  'value="x"><input name="a"></form>'
                  '<form method="get" action="/s"><input type="password" '
                  'name="p" autocomplete="off"></form>')
        self.assertFalse(_find(n, 'CSRF'))
        self.assertIn(('Sensitive data in URL', 'form "/s"'), _cats(n))

    def test_viewstate(self):
        n = _page('<form><input type="hidden" name="__VIEWSTATE" value="/wEPDw">'
                  '<input type="hidden" name="javax.faces.ViewState" value="H4sI">'
                  '</form>')
        c = _cats(n)
        self.assertIn(('Insecure deserialization', 'hidden field "__VIEWSTATE"'), c)
        self.assertIn(('Insecure deserialization',
                       'hidden field "javax.faces.ViewState"'), c)

    def test_scripts_mixed_tabnabbing_meta_comments(self):
        body = ('<html><head><meta name="generator" content="WordPress 6.1">'
                '<meta http-equiv="X-Frame-Options" content="DENY">'
                '<script src="https://cdn.other.test/lib.js"></script>'
                '<script src="https://polyfill.io/v3/polyfill.min.js"></script>'
                '<script src="http://cdn.test/x.js"></script></head><body>'
                '<!-- TODO remove admin password before go-live -->'
                '<a href="https://x.test" target="_blank">x</a>'
                '<a href="/backup/db.sql">db</a><a href="/admin/">adm</a>'
                '</body></html>')
        c = _cats(_page(body))
        self.assertIn(('Third-party script without SRI',
                       'script from cdn.other.test'), c)
        self.assertIn(('Malicious script host',
                       'script "https://polyfill.io/v3/polyfill.min.js"'), c)
        self.assertIn(('Mixed content', 'script "http://cdn.test/x.js"'), c)
        self.assertIn(('Reverse tabnabbing', 'links'), c)
        self.assertIn(('Backup / sensitive file', 'links'), c)
        self.assertIn(('Admin interface', 'links'), c)
        self.assertIn(('Technology disclosure', 'meta generator'), c)
        self.assertIn(('Clickjacking', 'meta X-Frame-Options'), c)
        self.assertIn(('Suspicious comment', 'comments'), c)


class ReflectionContext(unittest.TestCase):
    def ctx_rows(self, body, value='zq9xk'):
        n = _page(body.replace('V', value), url=f'https://a.test/s?q={value}')
        return [f['why'] for f in R.attack_surface(n)
                if f['where'] == 'param "q"' and f['why'].startswith('reflected')]

    def test_contexts(self):
        for body, part in (('<p>V</p>', 'HTML text'),
                           ('<script>var s="V";</script>', '<script>'),
                           ('<a title="V">', 'HTML attribute'),
                           ('<img src=x onerror="go(\'V\')">', 'event handler'),
                           ('<a href="/x?V">', 'URL attribute'),
                           ('<style>a{color:V}</style>', 'CSS'),
                           ('<!-- V -->', 'comment')):
            rows = self.ctx_rows(body)
            self.assertTrue(any(part in r for r in rows), (body, rows))

    def test_csti(self):
        n = _page('<div ng-app>Hello zq9xk</div>', url='https://a.test/?n=zq9xk')
        self.assertEqual(_sev(n, 'Client-side template injection', 'param "n"'),
                         'High')


class JavaScript(unittest.TestCase):
    def js(self, code, **kw):
        return _node('https://a.test/app.js', resp_headers=JS, resp_body=code, **kw)

    def test_dom_xss_flow_and_levels(self):
        n = self.js('var h=location.hash.slice(1); el.innerHTML = h;')
        self.assertEqual(_sev(n, 'DOM-based XSS', 'response body'), 'High')
        n = self.js('el.innerHTML = x;' + ' ' * 500 + 'var q = location.search;')
        self.assertEqual(_sev(n, 'DOM-based XSS', 'response body'), 'Medium')
        n = self.js('eval(x)')
        self.assertIn(('Dangerous JS function', 'response body'), _cats(n))

    def test_inline_script_analysed(self):
        n = _page('<script>document.write(location.search)</script>')
        self.assertEqual(_sev(n, 'DOM-based XSS', 'inline script'), 'High')

    def test_browser_features(self):
        code = ("window.addEventListener('message', function(e){ run(e.data) });"
                "parent.postMessage(d, '*');"
                "localStorage.setItem('auth_token', t);"
                "navigator.serviceWorker.register('/sw.js');"
                "WebAssembly.instantiate(buf);"
                "var ws = new WebSocket('wss://a.test/live');"
                "var cfg = window.CONFIG || {};"
                "fetch('/api/users/' + params.get('id'));"
                "location.href = new URLSearchParams(location.search).get('next');"
                "fetch('/api/v2/orders')")
        c = {f['cat'] for f in R.attack_surface(self.js(code))}
        for cat in ('Web messaging', 'Browser storage', 'Service worker',
                    'WebAssembly', 'WebSocket', 'DOM clobbering',
                    'Client-side path traversal', 'Client-side open redirect',
                    'API endpoints in JavaScript'):
            self.assertIn(cat, c)

    def test_vulnerable_library_by_url_and_content(self):
        n = _page('<script src="https://code.jquery.com/jquery-1.8.3.min.js">'
                  '</script>')
        f = _find(n, 'Vulnerable JS library')
        self.assertTrue(f)
        self.assertIn('jquery 1.8.3', f[0]['where'])
        self.assertIn('CVE-', f[0]['why'])
        n = self.js('/*! jQuery v3.7.1 | (c) OpenJS Foundation */')
        self.assertFalse(_find(n, 'Vulnerable JS library'))
        n = self.js('/*! jQuery v2.2.4 | (c) jQuery Foundation */')
        self.assertTrue(_find(n, 'Vulnerable JS library'))


class Disclosure(unittest.TestCase):
    def test_gitleaks_secrets_masked(self):
        body = ('{"aws":"AKIAZ7UQXSJ3KB4MTWVE","gh":"ghp_' + 'aB3dE5fG7hJ9kL1mN3pQ5r'
                'S7tU9vW1xY3zA4' + '"}')
        n = _node(resp_body=body)
        whys = [f['why'] for f in _find(n, 'Exposed secret')]
        self.assertTrue(any('aws' in w for w in whys), whys)
        self.assertTrue(any('github' in w for w in whys), whys)
        self.assertFalse(any('AKIAZ7UQXSJ3KB4MTWVE' in w for w in whys))

    def test_disclosure_patterns(self):
        body = ('$2b$12$' + 'a' * 53 + ' at /var/www/html/index.php '
                '<!--#exec cmd="ls" --> https://files.s3.amazonaws.com/x '
                "There isn't a GitHub Pages site here "
                'jinja2.exceptions.TemplateSyntaxError Bad search filter '
                'MongoServerError: E11000 duplicate key admin@corp.test '
                '4111 1111 1111 1111')
        c = {f['cat'] for f in R.attack_surface(_node(resp_body=body, resp_headers={
            'Content-Type': 'text/plain'}))}
        for cat in ('Password hash', 'Information disclosure', 'SSI injection',
                    'Cloud storage', 'Subdomain takeover', 'SSTI',
                    'LDAP injection', 'NoSQL injection', 'PII disclosure'):
            self.assertIn(cat, c)

    def test_excessive_exposure_flags_and_mass_assignment(self):
        n = _node(method='PATCH', req_headers={'Content-Type': 'application/json',
                                               'Authorization': 'Bearer t'},
                  req_body='{"name":"bob"}',
                  resp_body='{"name":"bob","password_hash":"x","role":"user",'
                            '"feature_beta":true}')
        self.assertEqual(_sev(n, 'Excessive data exposure', 'response JSON'), 'High')
        self.assertIn(('Feature flags', 'response JSON'), _cats(n))
        self.assertIn(('Privilege escalation / Mass assignment', 'response JSON'),
                      _cats(n))

    def test_xssi_metafiles_csv(self):
        n = _node(req_headers={'Cookie': 's=1'}, resp_body='[{"id":1}]')
        self.assertIn(('Cross-site script inclusion', 'response body'), _cats(n))
        n = _node('https://a.test/robots.txt', resp_headers={
            'Content-Type': 'text/plain'}, resp_body='User-agent: *\n'
            'Disallow: /secret-admin/\nDisallow: /old/')
        self.assertIn('/secret-admin/', _find(n, 'Hidden paths')[0]['why'])
        n = _node(resp_headers={'Content-Type': 'text/csv'}, resp_body='a,b')
        self.assertIn(('CSV / formula injection', 'response'), _cats(n))



class Regressions(unittest.TestCase):
    """Found on a realistic login page."""
    def test_row_leads_with_the_categorys_wstg_test(self):
        n = _page('<form method="post" action="/l"><input name="a"></form>')
        f = _find(n, 'CSRF')[0]
        self.assertEqual(f['wstg'][0], 'SESS-05')
        self.assertTrue(R.surface_row(f).endswith('(WSTG-SESS-05)'))

    def test_cookie_reset_by_set_cookie_is_not_header_injection(self):
        n = _node(req_headers={'Cookie': 'session=8f2a9c1d7e6b'},
                  resp_headers={'Content-Type': 'application/json',
                                'Set-Cookie': 'session=8f2a9c1d7e6b; Path=/'})
        self.assertFalse(_find(n, 'Header injection (CRLF)'))

    def test_redirect_with_source_before_sink(self):
        n = _page("<script>var n=new URLSearchParams(location.search).get('next');"
                  "if(n) location.href=n;</script>")
        self.assertTrue(_find(n, 'Client-side open redirect', 'inline script'))

    def test_library_version_without_file_suffix(self):
        n = _page('<script src="https://code.jquery.com/jquery-3.4.1.min.js">'
                  '</script>')
        self.assertIn('jquery 3.4.1 ', _find(n, 'Vulnerable JS library')[0]['where'])
        self.assertEqual(R._as_clean_version('2.2.4-slim.min'), '2.2.4')


if __name__ == '__main__':
    unittest.main()
