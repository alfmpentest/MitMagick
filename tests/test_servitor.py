"""Servitor (OAST) — mitmagick/oast.py.

Covers the headless core (tokens, addressing, correlation, DNS parse/response,
the interaction store, minting) and, where a socket can be bound, the live
listeners (HTTP + DNS capture) and the authenticated VPS poll endpoint. All
logic is exercised as plain `mitmagick.<name>(...)` per the headless contract —
no Tk root is needed for these.
"""
import socket
import struct
import time
import json
import types
import unittest
import urllib.request
import urllib.error

from _bootstrap import mitmagick as m


def _free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    try:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]
    finally:
        s.close()


def _dns_query(name, tid=b'\xab\xcd'):
    labels = b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\x00'
    return (tid + b'\x01\x00' + struct.pack('>HHHH', 1, 0, 0, 0)
            + labels + struct.pack('>HH', 1, 1))


class TokensAndAddressing(unittest.TestCase):
    def test_token_is_dns_safe(self):
        t = m.servitor_mint_token()
        self.assertTrue(t[0].isalpha())
        self.assertTrue(t.isalnum() and t.islower())
        self.assertEqual(len(t), 12)
        self.assertNotEqual(t, m.servitor_mint_token())   # unique

    def test_host_for_domain_vs_ipport(self):
        t = 'abcdef123456'
        self.assertEqual(m.servitor_host_for('oob.example.com', t),
                         t + '.oob.example.com')
        self.assertEqual(m.servitor_host_for('192.168.1.50:8000', t),
                         '192.168.1.50:8000/' + t)
        # trailing slash tolerated
        self.assertEqual(m.servitor_host_for('10.0.0.1:9/', t), '10.0.0.1:9/' + t)

    def test_token_of_recovers_both_placements(self):
        t = 'abcdef123456'
        self.assertEqual(m.servitor_token_of(t + '.oob.example.com'), t)
        self.assertEqual(m.servitor_token_of('192.168.1.50:8000/' + t + '/leak?x=1'), t)


class Correlation(unittest.TestCase):
    def test_register_and_correlate(self):
        t = m.servitor_mint_token()
        m.servitor_register(t, 'Fuzzer #1: payload')
        self.assertEqual(m.servitor_correlate(t + '.oob.example.com'),
                         'Fuzzer #1: payload')
        # token in a URL path (ip:port base) + surrounding junk still correlates
        self.assertEqual(
            m.servitor_correlate('1.2.3.4:8000/%s/x GET /%s/x HTTP/1.1' % (t, t)),
            'Fuzzer #1: payload')

    def test_unknown_token_is_empty(self):
        self.assertEqual(m.servitor_correlate('deadbeefcafe.nowhere.test'), '')
        self.assertEqual(m.servitor_correlate(''), '')


class DnsWire(unittest.TestCase):
    def test_parse_query(self):
        qn, qt = m._dns_parse(_dns_query('abc.oob.test'))
        self.assertEqual(qn, 'abc.oob.test')
        self.assertEqual(qt, 1)

    def test_parse_malformed(self):
        self.assertEqual(m._dns_parse(b'\x00\x01'), ('', None))

    def test_response_has_a_record(self):
        q = _dns_query('abc.oob.test')
        resp = m._dns_response(q, '192.168.1.50')
        self.assertEqual(resp[:2], q[:2])                 # echoed transaction id
        self.assertEqual(resp[6:8], struct.pack('>H', 1))  # ANCOUNT = 1
        self.assertTrue(resp.endswith(socket.inet_aton('192.168.1.50')))


class Store(unittest.TestCase):
    def test_add_snapshot_since_clear(self):
        s = m.ServitorStore()
        r1 = s.add('dns', 'a.oob.test', '1.2.3.4', raw='x')
        r2 = s.add('http', 'b.oob.test', '5.6.7.8', raw='y')
        self.assertEqual([r['id'] for r in s.snapshot()], [r1['id'], r2['id']])
        self.assertEqual(len(s.since(r1['id'])), 1)       # only r2 is newer
        s.clear()
        self.assertEqual(s.snapshot(), [])


class ServerMint(unittest.TestCase):
    def test_mint_without_listeners(self):
        srv = m.ServitorServer()
        t, host = srv.mint('oob.example.com')
        self.assertTrue(host.endswith('.oob.example.com'))
        self.assertEqual(m.servitor_token_of(host), t)

    def test_singleton(self):
        self.assertIs(m.servitor_server(), m.servitor_server())


class LiveCapture(unittest.TestCase):
    """Bind real listeners on free localhost ports; skip if the environment
    forbids binding."""

    def setUp(self):
        # Drive config through a live-app settings dict, NOT the real settings
        # file (writing ~/.mitmagick/settings.json trips other modules' tripwire).
        self._app = types.SimpleNamespace(settings=dict(m.DEFAULT_SETTINGS))
        m.set_live_app(self._app)
        self.srv = None

    def tearDown(self):
        if self.srv is not None:
            self.srv.stop()
        m.set_live_app(None)

    def _configure(self, **over):
        self._app.settings.update(
            servitor_mode='local', servitor_bind_ip='127.0.0.1',
            servitor_https_enabled=False, servitor_dns_enabled=True)
        self._app.settings.update(over)

    def test_http_and_dns_capture_and_correlate(self):
        http_port = _free_port()
        dns_port = _free_port(socket.SOCK_DGRAM)
        self._configure(servitor_http_port=http_port, servitor_dns_port=dns_port,
                        servitor_domains=['oob.test'], servitor_active_domain='oob.test')
        self.srv = m.ServitorServer()
        if not self.srv.start():
            self.skipTest('could not start listeners: %s' % self.srv.last_error)
        tok, _host = self.srv.mint()
        m.servitor_register(tok, 'Fuzzer #7: test')
        time.sleep(0.15)
        # HTTP callback (token in the path)
        try:
            urllib.request.urlopen('http://127.0.0.1:%d/%s/leak?x=1'
                                   % (http_port, tok), timeout=3).read()
        except Exception as e:
            self.skipTest('loopback HTTP blocked: %s' % e)
        # DNS callback (token in a subdomain)
        ds = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ds.settimeout(3)
        try:
            ds.sendto(_dns_query(tok + '.oob.test'), ('127.0.0.1', dns_port))
            ds.recvfrom(512)
        finally:
            ds.close()
        time.sleep(0.3)
        snap = self.srv.store.snapshot()
        kinds = {r['kind'] for r in snap}
        self.assertIn('http', kinds)
        self.assertIn('dns', kinds)
        for r in snap:
            self.assertEqual(
                m.servitor_correlate('%s %s' % (r['target'], r.get('raw', ''))),
                'Fuzzer #7: test')

    def test_vps_poll_endpoint(self):
        http_port = _free_port()
        self._configure(servitor_http_port=http_port, servitor_dns_enabled=False,
                        servitor_vps_token='sekret')
        self.srv = m.ServitorServer()
        if not self.srv.start():
            self.skipTest('could not start listener: %s' % self.srv.last_error)
        self.srv.store.add('dns', 'abc.oob.test', '9.9.9.9', raw='DNS query',
                           reply='A 1.2.3.4')
        time.sleep(0.15)
        base = 'http://127.0.0.1:%d%s' % (http_port, m._SERVITOR_POLL_PATH)
        # wrong token → 403
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(base + '?token=nope&since=0', timeout=3)
        self.assertEqual(cm.exception.code, 403)
        # right token → JSON interactions
        data = json.loads(urllib.request.urlopen(
            base + '?token=sekret&since=0', timeout=3).read())
        self.assertEqual(len(data['items']), 1)
        self.assertEqual(data['items'][0]['kind'], 'dns')
        self.assertEqual(data['items'][0]['reply'], 'A 1.2.3.4')


if __name__ == '__main__':
    unittest.main()
