"""Possible Attack Surface, batch 1: the rule registry (WSTG / CWE / source on
every finding), the request-side rules and the response-header rules (ZAP
passive rule set). See docs/attack-surface-research.md."""
import unittest

from _bootstrap import mitmagick as R
from test_attack_surface import _node, _cats, _sev


def _find(node, cat, where):
    for f in R.attack_surface(node):
        if f['cat'] == cat and f['where'] == where:
            return f
    return None


def _whys(node, cat):
    return [f['why'] for f in R.attack_surface(node) if f['cat'] == cat]


HTML = {'Content-Type': 'text/html'}


class Registry(unittest.TestCase):
    def test_every_finding_carries_rule_wstg_cwe_source(self):
        n = _node('https://a.test/x?next=https://e.test&file=../a',
                  resp_headers=HTML, resp_body='<p>x</p>')
        found = R.attack_surface(n)
        self.assertTrue(found)
        for f in found:
            self.assertIn(f['rule'], R.SURFACE_RULES, f)
            self.assertTrue(f['wstg'], f)
            self.assertTrue(f['src'], f)

    def test_rule_tags_are_observable_wstg_tests(self):
        obs, never = R.SURFACE_WSTG_OBSERVABLE, R.SURFACE_WSTG_NOT_OBSERVABLE
        self.assertFalse(obs & never)
        self.assertEqual(len(obs | never), 132)        # the whole WSTG checklist
        for rid, meta in R.SURFACE_RULES.items():
            for w in meta['wstg']:
                self.assertIn(w, obs, f'{rid} tags {w}')

    def test_batch1_coverage(self):
        # Request side + headers alone already cover these WSTG areas.
        cov = R.surface_coverage()
        for w in ('INFO-02', 'INFO-06', 'INFO-08', 'INFO-09', 'CONF-03',
                  'CONF-04', 'CONF-05', 'CONF-06', 'CONF-10', 'CONF-11',
                  'CONF-12', 'CONF-14', 'ATHN-05', 'ATHN-06', 'ATHZ-01',
                  'ATHZ-02', 'ATHZ-03', 'ATHZ-04', 'SESS-02', 'SESS-04',
                  'SESS-05', 'SESS-09', 'SESS-10', 'INJT-03', 'INJT-04',
                  'INJT-05', 'INJT-06', 'INJT-09', 'INJT-10', 'INJT-11',
                  'INJT-14', 'INJT-15', 'INJT-16', 'INJT-17', 'INJT-18',
                  'INJT-19', 'INJT-21', 'INJT-22', 'INJT-23', 'INJT-25',
                  'INJT-27', 'CRYP-02', 'CRYP-03', 'BUSL-01', 'BUSL-06',
                  'BUSL-08', 'CLNT-07', 'CLNT-08', 'CLNT-12'):
            self.assertIn(w, cov, w)


class RequestRules(unittest.TestCase):
    def test_hunt_gf_names_and_strength(self):
        n = _node('https://a.test/x?redirect_uri=a&window=b&daemon=c&cn=d&cc=e')
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "redirect_uri"'),
                         'Medium')
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "window"'), 'Low')
        self.assertEqual(_sev(n, 'Command injection', 'param "daemon"'), 'Medium')
        self.assertIn(('LDAP injection', 'param "cn"'), _cats(n))
        self.assertIn(('IMAP/SMTP injection', 'param "cc"'), _cats(n))

    def test_bracket_names_match_on_their_last_key(self):
        n = _node('https://a.test/x?user[role]=member&cart[0][price]=10')
        c = _cats(n)
        self.assertIn(('Privilege escalation / Mass assignment',
                       'param "user[role]"'), c)
        self.assertIn(('Client-trusted business value', 'param "cart[0][price]"'), c)
        self.assertIn(('Prototype pollution', 'query string'), c)

    def test_host_value_and_traversal(self):
        n = _node('https://a.test/x?host=10.0.0.5:8080&doc=..%2F..%2Fetc')
        self.assertEqual(_sev(n, 'SSRF / Open Redirect', 'param "host"'), 'Medium')
        n = _node('https://a.test/x?doc=../../etc/passwd')
        self.assertIn('traversal', _find(n, 'LFI / Path traversal',
                                         'param "doc"')['why'])

    def test_nosql_proto_hpp_dupjson(self):
        self.assertEqual(_sev(_node('https://a.test/login?user[$ne]=x'),
                              'NoSQL injection', 'param "user[$ne]"'), 'High')
        n = _node(method='POST', req_headers={'Content-Type': 'application/json'},
                  req_body='{"user":{"$gt":""},"__proto__":{"a":1},"q":1,"q":2}')
        c = _cats(n)
        self.assertIn(('NoSQL injection', 'JSON body'), c)
        self.assertEqual(_sev(n, 'Prototype pollution', 'request'), 'High')
        self.assertIn(('JSON parser differential', 'JSON body'), c)
        n = _node('https://a.test/x?id=1&id=2')
        self.assertEqual(_sev(n, 'HTTP parameter pollution', 'param "id"'), 'Medium')

    def test_method_override_and_smuggling(self):
        n = _node('https://a.test/x?_method=DELETE',
                  req_headers={'X-HTTP-Method-Override': 'PUT'})
        c = _cats(n)
        self.assertIn(('HTTP method override', 'param "_method"'), c)
        self.assertIn(('HTTP method override', 'header "X-HTTP-Method-Override"'), c)
        n = _node(method='POST', req_headers={'Content-Length': '4',
                                              'Transfer-Encoding': 'chunked'})
        self.assertEqual(_sev(n, 'HTTP request smuggling', 'request'), 'Medium')

    def test_cipher_token_and_client_side_authz(self):
        tok = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08a1'
        n = _node(req_headers={'Cookie': 'enc=' + tok[:64] + 'ab12cd34ef56ab78'
                               + '; isAdmin=false'})
        c = _cats(n)
        self.assertIn(('Padding oracle / bit flipping', 'cookie "enc"'), c)
        self.assertEqual(_sev(n, 'Client-side authorization', 'cookie "isAdmin"'),
                         'High')
        # a plain SHA-256 hex digest is not flagged as ciphertext
        n = _node('https://a.test/x?h=' + tok[:64])
        self.assertNotIn(('Padding oracle / bit flipping', 'param "h"'), _cats(n))

    def test_sensitive_data_in_url_and_referer(self):
        n = _node('https://a.test/cb;jsessionid=ABC?access_token=xyz',
                  req_headers={'Referer': 'https://b.test/?password=hunter2'})
        c = _cats(n)
        self.assertIn(('Sensitive data in URL', 'param "access_token"'), c)
        self.assertEqual(_sev(n, 'Session ID in URL', 'URL path'), 'High')
        self.assertIn(('Sensitive data in Referer', 'header "Referer"'), c)

    def test_cleartext_and_auth_schemes(self):
        n = _node('http://a.test/login', method='POST',
                  req_headers={'Content-Type': 'application/x-www-form-urlencoded'},
                  req_body='user=a&password=b')
        self.assertEqual(_sev(n, 'Cleartext credentials', 'request'), 'High')
        n = _node(req_headers={'Authorization': 'Basic YTpi'}, status=401,
                  resp_headers={'WWW-Authenticate': 'NTLM'})
        c = _cats(n)
        self.assertEqual(_sev(n, 'Weak authentication method',
                              'header "Authorization"'), 'Medium')
        self.assertIn(('Weak authentication method', 'header "WWW-Authenticate"'), c)

    def test_backup_and_admin_paths(self):
        c = _cats(_node('https://a.test/admin/config.php.bak'))
        self.assertIn(('Backup / sensitive file', 'URL path'), c)
        self.assertIn(('Admin interface', 'URL path'), c)

    def test_host_header_reflection(self):
        n = _node(req_headers={'Host': 'a.test', 'X-Forwarded-Host': 'evil.test'},
                  resp_headers=HTML,
                  resp_body='<a href="https://evil.test/reset?t=1">reset</a>')
        self.assertEqual(_sev(n, 'Host header injection',
                              'header "X-Forwarded-Host"'), 'High')


class HeaderRules(unittest.TestCase):
    def test_csp_details(self):
        n = _node(resp_headers=dict(HTML, **{
            'Content-Security-Policy':
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; "
                "style-src 'unsafe-inline'"}))
        whys = _whys(n, 'CSP weakness')
        for part in ("'unsafe-inline'", "'unsafe-eval'", 'https:', 'style-src',
                     'object-src', 'base-uri'):
            self.assertTrue(any(part in w for w in whys), (part, whys))
        n = _node(resp_headers=dict(HTML, **{
            'Content-Security-Policy-Report-Only': "default-src 'self'"}))
        self.assertIn('report-only', _find(n, 'XSS amplification',
                                           'response headers')['why'])
        # a nonce-based policy is not flagged for unsafe-inline (CSP3 fallback)
        n = _node(resp_headers=dict(HTML, **{
            'Content-Security-Policy': "default-src 'self'; script-src "
                                       "'nonce-abc' 'unsafe-inline'; base-uri "
                                       "'none'; form-action 'self'"}))
        self.assertEqual(_whys(n, 'CSP weakness'), [])

    def test_xfo_variants(self):
        n = _node(resp_headers=dict(HTML, **{'X-Frame-Options': 'ALLOWALL'}))
        self.assertIn('malformed', _find(n, 'Clickjacking', 'X-Frame-Options')['why'])
        n = _node(resp_headers=dict(HTML, **{'X-Frame-Options': 'DENY\nDENY'}))
        self.assertIn('more than once',
                      _find(n, 'Clickjacking', 'X-Frame-Options')['why'])

    def test_hsts_variants(self):
        for value, part in (('max-age=0', 'max-age=0'), ('includeSubDomains',
                                                          'no max-age'),
                            ('max-age=abc', 'malformed')):
            n = _node(resp_headers={'Strict-Transport-Security': value})
            self.assertIn(part, _find(n, 'HSTS', 'Strict-Transport-Security')['why'])
        n = _node('http://a.test/', resp_headers={'Strict-Transport-Security':
                                                  'max-age=1'})
        self.assertEqual(_sev(n, 'HSTS', 'Strict-Transport-Security'), 'Info')

    def test_browser_headers(self):
        n = _node(resp_headers=HTML, resp_body='<p>')
        c = _cats(n)
        self.assertIn(('MIME sniffing', 'response headers'), c)
        self.assertIn(('Referrer leakage', 'response headers'), c)
        self.assertIn(('Cross-site leaks (XS-Leaks)', 'response headers'), c)
        n = _node(resp_headers={'X-A': '1'}, resp_body='hello')
        self.assertIn(('Content-Type missing', 'response headers'), _cats(n))

    def test_cors_http_origin_and_allow(self):
        n = _node(resp_headers={'Access-Control-Allow-Origin': 'http://a.test',
                                'Allow': 'GET, PUT, TRACE'})
        self.assertIn('plain-HTTP', _find(n, 'CORS misconfiguration',
                                          'Access-Control-Allow-Origin')['why'])
        self.assertEqual(_sev(n, 'HTTP methods', 'header "Allow"'), 'Medium')

    def test_cookie_attributes(self):
        n = _node('https://app.a.test/', resp_headers={'Set-Cookie': [
            'sessionid=1; HttpOnly; Secure; SameSite=None; Domain=.a.test; '
            'Max-Age=99999999',
            'pref=1; HttpOnly; Secure; SameSite=Bogus']})
        whys = _whys(n, 'Cookie flags')
        self.assertTrue(any('SameSite=None' in w for w in whys), whys)
        self.assertTrue(any('invalid SameSite' in w for w in whys), whys)
        self.assertIn(('Loosely scoped cookie', 'cookie "sessionid"'), _cats(n))
        self.assertIn(('Long-lived session', 'cookie "sessionid"'), _cats(n))
        n = _node(resp_headers={'Set-Cookie': 'sessionid=1'})
        self.assertEqual(_sev(n, 'Cookie flags', 'cookie "sessionid"'), 'Medium')

    def test_cache_rules(self):
        n = _node(req_headers={'Cookie': 'sid=1'}, resp_body='{"email":"a@b"}')
        self.assertIn(('Cacheable sensitive response', 'Cache-Control'), _cats(n))
        n = _node(req_headers={'Cookie': 'sid=1'}, resp_body='{}',
                  resp_headers={'Content-Type': 'application/json',
                                'Cache-Control': 'no-store'})
        self.assertNotIn(('Cacheable sensitive response', 'Cache-Control'), _cats(n))
        n = _node('https://a.test/account/me.css', resp_headers=dict(
            HTML, **{'X-Cache': 'HIT'}), resp_body='<p>Hi bob</p>')
        c = _cats(n)
        self.assertIn(('Web cache deception', 'URL path'), c)
        self.assertIn(('Web cache', 'response headers'), c)

    def test_web_cache_row_on_a_miss_too(self):
        # PortSwigger's path-mapping cache deception lab: the first response is
        # X-Cache: miss with Cache-Control: max-age=30 — the cache is already
        # visible, one send before the hit.
        n = _node('https://a.test/my-account/abc.js', resp_headers={
            'Content-Type': 'text/html', 'X-Cache': 'miss',
            'Cache-Control': 'max-age=30'}, resp_body='<p>Your API key is x</p>')
        f = _find(n, 'Web cache', 'response headers')
        self.assertIsNotNone(f)
        self.assertIn('X-Cache: miss', f['why'])
        for hdr in ('Cache-Status', 'CF-Cache-Status', 'X-Cache-Status'):
            n = _node(resp_headers={'Content-Type': 'text/plain', hdr: 'MISS'},
                      resp_body='x')
            self.assertIsNotNone(_find(n, 'Web cache', 'response headers'), hdr)
        # no cache header, no Age, no public / s-maxage → no row
        n = _node(resp_headers={'Content-Type': 'text/plain',
                                'Cache-Control': 'max-age=30'}, resp_body='x')
        self.assertIsNone(_find(n, 'Web cache', 'response headers'))

    def test_banners_debug_architecture_framework(self):
        n = _node(req_headers={'Cookie': 'PHPSESSID=1'}, resp_headers={
            'Content-Type': 'text/plain', 'Server': 'nginx', 'X-Powered-By':
            'PHP/8.1.2', 'X-Backend-Server': 'app-07.internal',
            'X-Debug-Token': 'ab12', 'Via': '1.1 varnish', 'CF-Ray': 'x'})
        c = _cats(n)
        self.assertIn(('Technology disclosure', 'header "Server"'), c)
        self.assertIn(('Version disclosure', 'header "X-Powered-By"'), c)
        self.assertIn(('Information disclosure', 'header "X-Backend-Server"'), c)
        self.assertEqual(_sev(n, 'Debug mode enabled', 'header "X-Debug-Token"'),
                         'Medium')
        self.assertIn('Cloudflare', _find(n, 'Architecture', 'response headers')['why'])
        self.assertIn('PHP', _find(n, 'Framework fingerprint', 'cookies')['why'])

    def test_offsite_redirect(self):
        n = _node(status=302, resp_headers={'Location': 'https://other.test/x'})
        self.assertIn('other.test', _find(n, 'SSRF / Open Redirect',
                                          'header "Location"')['why'])


if __name__ == '__main__':
    unittest.main()
