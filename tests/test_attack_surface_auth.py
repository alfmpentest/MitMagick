"""Possible Attack Surface, batch 3: authentication, sessions and APIs — JWT
headers / claims, OAuth / OIDC, SAML, login / reset / register / MFA / logout
flows, session tokens, API docs / auth / rate limits / webhooks, gRPC,
GraphQL, WebSocket handshakes, LLM endpoints, WebAssembly. Plus the
coverage contract: every WSTG test observable in one pair has a rule."""
import base64
import json
import unittest
import zlib

from _bootstrap import mitmagick as R
from test_attack_surface import _node, _cats, _sev


def _b64u(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()


def _jwt(head, payload, sig='c2ln'):
    return f'{_b64u(head)}.{_b64u(payload)}.{sig}'


def _whys(node, cat, where=None):
    return [f['why'] for f in R.attack_surface(node)
            if f['cat'] == cat and (where is None or f['where'] == where)]


class Coverage(unittest.TestCase):
    def test_every_observable_wstg_test_has_a_rule(self):
        missing = R.SURFACE_WSTG_OBSERVABLE - R.surface_coverage()
        self.assertEqual(sorted(missing), [])

    def test_never_claims_unobservable_tests(self):
        self.assertFalse(R.surface_coverage() & R.SURFACE_WSTG_NOT_OBSERVABLE)


class Jwt(unittest.TestCase):
    def test_header_and_claim_checks(self):
        tok = _jwt({'alg': 'RS256', 'jku': 'https://e.test/k', 'kid': '1'},
                   {'sub': 1, 'role': 'user', 'password': 'x'})
        w = _whys(_node(req_headers={'Authorization': 'Bearer ' + tok}),
                  'JWT attacks', 'header "Authorization"')
        for part in ('jku', 'kid', 'no exp', 'role'):
            self.assertTrue(any(part in x for x in w), (part, w))
        self.assertTrue(_whys(_node(req_headers={'Authorization': 'Bearer ' + tok}),
                              'Excessive data exposure'))

    def test_unsigned_and_issued(self):
        tok = _jwt({'alg': 'none'}, {'sub': 1, 'exp': 9}, sig='')
        n = _node(req_headers={'Cookie': 'jwt=' + tok},
                  resp_body='{"token":"%s"}' % tok)
        self.assertTrue(any('unsigned' in x for x in _whys(n, 'JWT attacks')))
        self.assertTrue(any('issues a JWT' in x
                            for x in _whys(n, 'JWT attacks', 'response body')))


class OAuthSaml(unittest.TestCase):
    def test_authorization_request(self):
        n = _node('https://idp.test/authorize?response_type=token%20id_token'
                  '&client_id=c&redirect_uri=https://evil.test/cb')
        w = _whys(n, 'OAuth / OpenID Connect', 'OAuth request')
        for part in ('no state', 'implicit', 'nonce', 'evil.test'):
            self.assertTrue(any(part in x for x in w), (part, w))
        n = _node('https://idp.test/authorize?response_type=code&client_id=c'
                  '&redirect_uri=/cb&state=s')
        self.assertTrue(any('PKCE' in x for x in _whys(n, 'OAuth / OpenID Connect')))

    def test_code_and_token_leaks(self):
        n = _node('https://a.test/cb?code=abc&state=s', status=302,
                  resp_headers={'Location': 'https://a.test/#access_token=xyz'})
        c = _cats(n)
        self.assertIn(('OAuth / OpenID Connect', 'param "code"'), c)
        self.assertIn(('OAuth / OpenID Connect', 'header "Location"'), c)

    def test_saml_unsigned_response_and_relaystate(self):
        xml = b'<samlp:Response><Assertion>x</Assertion></samlp:Response>'
        n = _node('https://sp.test/acs', method='POST',
                  req_headers={'Content-Type': 'application/x-www-form-urlencoded'},
                  req_body='SAMLResponse=' + base64.b64encode(xml).decode()
                  + '&RelayState=https://evil.test/')
        self.assertEqual(_sev(n, 'SAML', 'body param "SAMLResponse"'), 'High')
        self.assertIn(('SSRF / Open Redirect', 'body param "RelayState"'), _cats(n))
        # redirect binding: raw deflate
        comp = zlib.compressobj(wbits=-15)
        defl = comp.compress(b'<samlp:AuthnRequest/>') + comp.flush()
        n = _node('https://idp.test/sso?SAMLRequest='
                  + base64.b64encode(defl).decode())
        self.assertIn(('SAML', 'param "SAMLRequest"'), _cats(n))


class AuthFlows(unittest.TestCase):
    def test_endpoints(self):
        for path, cat in (('/forgot-password', 'Password reset'),
                          ('/signup', 'Registration'), ('/invite', 'Account '
                                                        'provisioning'),
                          ('/verify-email', 'Email verification'),
                          ('/login', 'Login'), ('/logout', 'Logout'),
                          ('/2fa', 'MFA'), ('/security-question',
                                            'Security questions')):
            self.assertIn((cat, 'endpoint'), _cats(_node('https://a.test' + path)),
                          path)

    def test_enumeration_otp_logout_fixation(self):
        n = _node('https://a.test/login', method='POST',
                  resp_body='{"error":"User not found"}')
        self.assertIn(('Account enumeration', 'response body'), _cats(n))
        n = _node('https://a.test/api/2fa/send', method='POST',
                  resp_body='{"sent":true,"otp":"123456"}')
        self.assertEqual(_sev(n, 'MFA', 'response body'), 'High')
        n = _node('https://a.test/logout', resp_headers={})
        self.assertIn(('Logout', 'response'), _cats(n))
        n = _node('https://a.test/login', method='POST',
                  req_headers={'Cookie': 'PHPSESSID=abc123def456'}, status=302)
        self.assertIn(('Session fixation', 'response'), _cats(n))

    def test_reset_token_in_url_and_default_creds(self):
        n = _node('https://a.test/reset-password?token=abc')
        self.assertIn(('Sensitive data in URL', 'endpoint'), _cats(n))
        n = _node('https://a.test/manager/html', resp_headers={
            'Content-Type': 'text/html'}, resp_body='<title>Tomcat Manager</title>'
            '<form><input type="password" name="p"></form>')
        self.assertIn(('Default credentials', 'login page'), _cats(n))

    def test_weak_session_tokens(self):
        n = _node(req_headers={'Cookie': 'session=1042; remember_me=abc'})
        self.assertEqual(_sev(n, 'Weak session token', 'cookie "session"'), 'High')
        self.assertIn(('Remember-me token', 'cookie "remember_me"'), _cats(n))


class Apis(unittest.TestCase):
    def test_spec_and_versions(self):
        n = _node('https://a.test/api/v3/openapi.json',
                  resp_body='{"openapi":"3.0.1","paths":{}}')
        c = _cats(n)
        self.assertIn(('API documentation', 'response body'), c)
        self.assertIn(('Old API version', 'URL path'), c)

    def test_api_auth_bfla_rate_limit(self):
        n = _node('https://a.test/api/users/me', resp_body='{"email":"a@b.c"}')
        self.assertIn(('Missing API authentication', 'request'), _cats(n))
        n = _node('https://a.test/api/admin/users', req_headers={'Cookie': 's=1'})
        self.assertIn(('Function-level authorization', 'URL path'), _cats(n))
        n = _node('https://a.test/api/login', method='POST')
        self.assertEqual(_sev(n, 'Rate limiting', 'response headers'), 'Low')
        n = _node('https://a.test/api/x', resp_headers={
            'Content-Type': 'application/json', 'X-RateLimit-Limit': '10'})
        self.assertEqual(_sev(n, 'Rate limiting', 'response headers'), 'Info')

    def test_webhook_grpc_graphql_ws_llm_wasm(self):
        self.assertEqual(_sev(_node('https://a.test/webhooks/stripe', method='POST'),
                              'Inbound webhook', 'endpoint'), 'Medium')
        self.assertIn(('gRPC', 'request'), _cats(_node(
            method='POST', req_headers={'Content-Type': 'application/grpc-web+proto'})))
        n = _node('https://a.test/graphql', method='POST',
                  req_headers={'Content-Type': 'application/json'},
                  req_body='[{"query":"{a}"},{"query":"{b}"}]',
                  resp_body='{"data":{"__schema":{}},"errors":[{"message":'
                            '"Did you mean \\"user\\"?"}]}')
        w = _whys(n, 'GraphQL')
        for part in ('introspection', 'suggestions', 'batched'):
            self.assertTrue(any(part in x for x in w), (part, w))
        n = _node('https://a.test/live?api_key=abc',
                  req_headers={'Upgrade': 'websocket', 'Cookie': 's=1'})
        w = _whys(n, 'WebSocket', 'handshake')
        self.assertTrue(any('hijacking' in x for x in w))
        self.assertTrue(any('credential' in x for x in w))
        n = _node('https://a.test/api/chat', method='POST',
                  req_body='{"messages":[{"role":"user","content":"hi"}]}',
                  req_headers={'Content-Type': 'application/json'})
        self.assertIn(('LLM prompt injection', 'endpoint'), _cats(n))
        n = _node('https://a.test/app.wasm', resp_headers={
            'Content-Type': 'application/wasm'}, resp_body='\x00asm')
        self.assertIn(('WebAssembly', 'response body'), _cats(n))

    def test_stored_xss_lead_from_request(self):
        n = _node('https://a.test/api/comments', method='POST',
                  req_headers={'Content-Type': 'application/json'},
                  req_body='{"comment":"nice post"}')
        self.assertIn(('Stored XSS', 'JSON field "comment"'), _cats(n))


if __name__ == '__main__':
    unittest.main()
