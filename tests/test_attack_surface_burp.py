"""Possible Attack Surface — gaps found against Burp Scanner's issue list
(portswigger.net/kb/issues) and Burp extension sources. Batch 1: DOM-based
sink families, SQL / base64 / serialized values, cookie extras, login by
fields, Struts tokens, React Server Components."""
import base64
import unittest

from _bootstrap import mitmagick as R
from test_attack_surface import _node, _cats, _sev

JS = {'Content-Type': 'application/javascript'}


def _js(code):
    return _node('https://a.test/app.js', resp_headers=JS, resp_body=code)


def _rows(node, cat):
    return [f for f in R.attack_surface(node) if f['cat'] == cat]


class DomFamilies(unittest.TestCase):
    CASES = (
        ('eval(location.hash.slice(1))', 'DOM-based JavaScript injection', 'High'),
        ('document.cookie = "lang=" + location.search', 'DOM-based cookie manipulation',
         'Low'),
        ('x.setRequestHeader("X-Id", location.hash)',
         'DOM-based Ajax header manipulation', 'Low'),
        ('var ws = new WebSocket(new URLSearchParams(location.search).get("u"))',
         'DOM-based WebSocket URL poisoning', 'High'),
        ('tx.executeSql("SELECT * FROM t WHERE id=" + location.hash)',
         'DOM-based client-side SQL injection', 'High'),
        ('document.evaluate("//u[@n=\'" + location.hash + "\']", d)',
         'DOM-based client-side XPath injection', 'Low'),
        ('var o = JSON.parse(decodeURIComponent(location.hash.slice(1)))',
         'DOM-based client-side JSON injection', 'Low'),
        ('r.readAsText(location.hash)', 'DOM-based local file path manipulation', 'High'),
        ('w.postMessage(location.hash, "https://x.test")',
         'DOM-based web message manipulation', 'Info'),
        ('localStorage.setItem("q", location.search)', 'DOM-based storage manipulation',
         'Info'),
        ('a.href = location.hash.slice(1)', 'DOM-based link manipulation', 'Low'),
        ('document.domain = location.hash.slice(1)',
         'DOM-based document.domain manipulation', 'Medium'),
        ('el.textContent = location.hash', 'DOM-based DOM data manipulation', 'Info'),
        ('new RegExp(location.hash.slice(1))', 'DOM-based denial of service', 'Info'),
    )

    def test_each_family_with_a_source(self):
        for code, cat, sev in self.CASES:
            rows = _rows(_js(code), cat)
            self.assertTrue(rows, (code, cat))
            self.assertEqual(rows[0]['sev'], sev, code)
            self.assertTrue(rows[0]['burp'], cat)

    def test_no_source_no_noise(self):
        for code in ('el.textContent = data.name', 'var o = JSON.parse(text)',
                     'a.href = "/home"', 'new RegExp("^a+$")',
                     'navigator.geolocation.getCurrentPosition(f); el.value = 1'):
            fam = [f for f in R.attack_surface(_js(code))
                   if f['cat'].startswith('DOM-based ')]
            self.assertEqual(fam, [], code)

    def test_dangerous_alone(self):
        self.assertEqual(_rows(_js('tx.executeSql(q)'),
                               'DOM-based client-side SQL injection')[0]['sev'], 'Low')
        self.assertEqual(_rows(_js('document.domain = "a.test"'),
                               'DOM-based document.domain manipulation')[0]['sev'],
                         'Low')

    def test_cookie_sink_is_not_its_own_source(self):
        self.assertFalse(_rows(_js('document.cookie = "a=1"'),
                               'DOM-based cookie manipulation'))


class RequestAndCookies(unittest.TestCase):
    def test_sql_statement_in_parameter(self):
        n = _node('https://a.test/r?q=SELECT%20name%20FROM%20users%20WHERE%20id%3D1')
        f = [x for x in R.attack_surface(n) if x['rule'] == 'req.sqlvalue']
        self.assertEqual(f[0]['sev'], 'Medium')
        self.assertIn('SQL statement in request parameter', f[0]['burp'])
        self.assertFalse([x for x in R.attack_surface(_node(
            'https://a.test/r?q=select%20your%20plan') ) if x['rule'] == 'req.sqlvalue'])

    def test_base64_text_parameter(self):
        v = base64.b64encode(b'user=bob;role=member;ts=1700000000').decode()
        n = _node('https://a.test/x?ctx=' + v.replace('=', '%3D'))
        self.assertIn('user=bob', _rows(n, 'Base64-encoded data')[0]['why'])
        n = _node('https://a.test/x?h=' + 'deadbeef' * 4)
        self.assertFalse(_rows(n, 'Base64-encoded data'))

    def test_serialized_in_response_and_cookie(self):
        n = _node(resp_headers={'Content-Type': 'text/html',
                                'Set-Cookie': 'st=rO0ABXNyABFqYXZhLnV0aWw; Path=/'},
                  resp_body='<input value="rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0">')
        c = _cats(n)
        self.assertIn(('Insecure deserialization', 'cookie "st"'), c)
        self.assertIn(('Insecure deserialization', 'response body'), c)

    def test_duplicate_and_password_cookies(self):
        n = _node(method='POST', req_body='user=a&password=hunter22',
                  req_headers={'Content-Type': 'application/x-www-form-urlencoded'},
                  resp_headers={'Set-Cookie': ['sid=1; HttpOnly', 'sid=2; HttpOnly',
                                               'remember=hunter22']})
        c = _cats(n)
        self.assertIn(('Duplicate cookies', 'Set-Cookie'), c)
        self.assertEqual(_sev(n, 'Password in cookie', 'cookie "remember"'), 'Medium')

    def test_login_by_fields_keeps_session(self):
        n = _node('https://a.test/process', method='POST', status=302,
                  req_body='username=a&passwd=b',
                  req_headers={'Content-Type': 'application/x-www-form-urlencoded',
                               'Cookie': 'JSESSIONID=ABC123'})
        self.assertIn(('Session fixation', 'response'), _cats(n))

    def test_struts_token_and_rsc(self):
        n = _node(resp_headers={'Content-Type': 'text/html'},
                  resp_body='<form><input type="hidden" name="struts.token.name" '
                            'value="token"><input type="hidden" name="token" '
                            'value="X1"></form>')
        self.assertIn(('Struts token', 'form'), _cats(n))
        n = _node(method='POST', req_headers={'Next-Action': 'abc123'})
        self.assertEqual(_sev(n, 'React Server Components', 'request'), 'High')


HTML = {'Content-Type': 'text/html; charset=utf-8'}


def _page(body, url='https://a.test/p', **kw):
    hdrs = dict(HTML, **kw.pop('resp_headers', {}))
    return _node(url, resp_headers=hdrs, resp_body=body, **kw)


class BurpCoverage(unittest.TestCase):
    def test_every_observable_burp_issue_has_a_rule(self):
        self.assertEqual(len(R.SURFACE_BURP_ISSUES), 183)
        missing = [n for n in R.SURFACE_BURP_ISSUES
                   if n not in R.SURFACE_BURP_NOT_OBSERVABLE
                   and n not in R.surface_burp_coverage()]
        self.assertEqual(missing, [])

    def test_mapped_names_are_real_burp_issues(self):
        self.assertTrue(R.surface_burp_coverage() <= set(R.SURFACE_BURP_ISSUES))
        self.assertTrue(R.SURFACE_BURP_NOT_OBSERVABLE <= set(R.SURFACE_BURP_ISSUES))

    def test_hover_names_the_burp_issue(self):
        f = [x for x in R.attack_surface(_node('https://a.test/x?q=SELECT%20a%20FROM%20b'))
             if x['rule'] == 'req.sqlvalue'][0]
        self.assertIn('Burp: SQL statement in request parameter', R.surface_detail(f))


class ResponseGaps(unittest.TestCase):
    def test_viewstate_without_mac(self):
        vs = base64.b64encode(b'\xff\x01\x0f\x0f\x05\n-12345dd').decode()
        n = _page(f'<form><input type="hidden" name="__VIEWSTATE" value="{vs}"></form>')
        self.assertEqual(_sev(n, 'Insecure deserialization',
                              'hidden field "__VIEWSTATE"'), 'High')
        mac = base64.b64encode(b'\xff\x01\x0f\x0f\x05\n-12345dd' + b'M' * 20).decode()
        n = _page(f'<form><input type="hidden" name="__VIEWSTATE" value="{mac}"></form>')
        self.assertEqual(_sev(n, 'Insecure deserialization',
                              'hidden field "__VIEWSTATE"'), 'Medium')

    def test_trace_axd_redirects(self):
        n = _page('<h1>Application Trace</h1>', url='https://a.test/trace.axd')
        self.assertEqual(_sev(n, 'Debug mode enabled', 'URL path'), 'High')
        n = _page('<form><input name=a></form>' + 'x' * 1200, status=302,
                  resp_headers={'Location': '/login'})
        self.assertIn(('Information disclosure', 'redirect body'), _cats(n))
        n = _node('http://a.test/', status=301,
                  resp_headers={'Location': 'https://a.test/'})
        self.assertIn(('HTTP to HTTPS redirect', 'header "Location"'), _cats(n))

    def test_password_leaks_and_referer(self):
        n = _page('<form><input type="password" name="pw" value="s3cret"></form>'
                  '<a href="/next?password=abc">x</a>')
        self.assertEqual(_sev(n, 'Password in response', 'field "pw"'), 'Medium')
        self.assertIn(('Sensitive data in URL', 'response URL'), _cats(n))
        n = _page('<img src="https://tracker.test/p.gif">',
                  url='https://a.test/reset?token=abc123')
        self.assertEqual(_sev(n, 'Referrer leakage', 'page URL'), 'Medium')
        n = _page('<img src="https://tracker.test/p.gif">',
                  url='https://a.test/reset?token=abc123',
                  resp_headers={'Referrer-Policy': 'no-referrer'})
        self.assertNotIn(('Referrer leakage', 'page URL'), _cats(n))

    def test_disclosures(self):
        body = ('Server=db1;Database=shop;User Id=sa;Password=Hunter22; '
                '<%@ Page Language="C#" %> SSN: 123-45-6789 '
                '<p>SELECT id, name FROM users WHERE id = 4</p>')
        rows = [f['why'] for f in R.attack_surface(_node(
            resp_headers={'Content-Type': 'text/plain'}, resp_body=body))]
        for part in ('connection string', 'server-side code', 'social security',
                     'SQL statement in the response'):
            self.assertTrue(any(part in r for r in rows), (part, rows))
        self.assertFalse(any('Hunter22' in r for r in rows))
        n = _node(resp_body='{"keys":[{"kty":"RSA","kid":"1","n":"x","e":"AQAB"}]}')
        self.assertIn(('JWT signing keys', 'response body'), _cats(n))
        n = _node(resp_body='{"keys":[{"kty":"RSA","n":"x","e":"AQAB","d":"priv"}]}')
        self.assertEqual(_sev(n, 'Exposed secret', 'response body'), 'High')

    def test_cross_domain_policies(self):
        n = _node('https://a.test/crossdomain.xml', resp_headers={
            'Content-Type': 'text/xml'}, resp_body='<cross-domain-policy>'
            '<allow-access-from domain="*"/></cross-domain-policy>')
        self.assertEqual(_sev(n, 'Cross-domain policy', 'crossdomain.xml'), 'High')
        n = _node('https://a.test/clientaccesspolicy.xml', resp_headers={
            'Content-Type': 'text/xml'}, resp_body='<access-policy><domain uri="*"/>')
        self.assertIn(('Cross-domain policy', 'clientaccesspolicy.xml'), _cats(n))

    def test_csp_gadgets_and_malformed(self):
        n = _page('<p>', resp_headers={'Content-Security-Policy':
                  "script-src 'self' https://cdnjs.cloudflare.com; scirpt-src x"})
        whys = [f['why'] for f in R.attack_surface(n) if f['cat'] == 'CSP weakness']
        self.assertTrue(any('cdnjs' in w for w in whys), whys)
        self.assertTrue(any('scirpt-src' in w for w in whys), whys)

    def test_cors_sibling_and_info(self):
        n = _node('https://api.shop.test/me', req_headers={'Origin':
                  'https://blog.shop.test'}, resp_headers={
                  'Access-Control-Allow-Origin': 'https://blog.shop.test'})
        whys = [f['why'] for f in R.attack_surface(n)
                if f['cat'] == 'CORS misconfiguration']
        self.assertTrue(any('sibling' in w for w in whys), whys)
        self.assertIn(('Cross-origin resource sharing', 'Access-Control-Allow-Origin'),
                      _cats(n))

    def test_form_action_hijack_and_client_hpp(self):
        n = _page('<form action="/go/zq9xk"><input></form>',
                  url='https://a.test/p?r=zq9xk')
        self.assertEqual(_sev(n, 'Form action hijacking', 'param "r"'), 'Medium')
        n = _page('<a href="/list?page=2&sort=zq9xk">2</a>',
                  url='https://a.test/p?sort=zq9xk')
        self.assertIn(('Client-side parameter pollution', 'param "sort"'), _cats(n))

    def test_prssi_and_content_types(self):
        n = _node(resp_headers={'Content-Type': 'text/html'},
                  resp_body='<html><link rel="stylesheet" href="style.css"></html>')
        self.assertIn(('Path-relative style sheet import', 'page'), _cats(n))
        self.assertIn(('Charset not specified', 'Content-Type'), _cats(n))
        n = _node(resp_headers={'Content-Type': 'text/html; charset=x-bogus'},
                  resp_body='<!doctype html><p>')
        self.assertIn(('Charset not recognised', 'Content-Type'), _cats(n))
        n = _node(resp_headers={'Content-Type': 'application/json'},
                  resp_body='<!doctype html><p>hi')
        self.assertIn(('Content-Type mismatch', 'Content-Type'), _cats(n))
        n = _node(resp_headers={'Content-Type': ['text/html', 'application/json']},
                  resp_body='x')
        self.assertIn(('Content-Type ambiguity', 'Content-Type'), _cats(n))

    def test_plain_http_xxp_hsts_age(self):
        self.assertIn(('Unencrypted communications', 'URL'),
                      _cats(_node('http://a.test/')))
        n = _page('<p>', resp_headers={'X-XSS-Protection': '0',
                                       'Strict-Transport-Security': 'max-age=86400'})
        c = _cats(n)
        self.assertIn(('Browser hardening', 'X-XSS-Protection'), c)
        self.assertTrue(any('max-age 1 days' in f['why'] for f in R.attack_surface(n)))

    def test_cache_poisoning(self):
        n = _page('<script src="https://evil.test/a.js"></script>',
                  req_headers={'X-Forwarded-Host': 'evil.test'},
                  resp_headers={'Cache-Control': 'public, max-age=60'})
        self.assertEqual(_sev(n, 'Web cache poisoning', 'header "X-Forwarded-Host"'),
                         'High')

    def test_linkfinder_endpoints(self):
        eps = R.surface_js_endpoints('a("/api/v1/users");b("https://cdn.x.test/'
                                     'lib.js");c("admin/panel.php?id=1");'
                                     'd("logo.png")')
        self.assertIn('/api/v1/users', eps)
        self.assertIn('https://cdn.x.test/lib.js', eps)
        self.assertIn('admin/panel.php?id=1', eps)
        self.assertNotIn('logo.png', eps)


if __name__ == '__main__':
    unittest.main()
