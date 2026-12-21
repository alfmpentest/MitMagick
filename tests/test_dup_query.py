"""Query variants of one endpoint are one duplicate group (backend contract).

POST /?t=1 then POST /?t=2 → head '<url>/?t=1 [POST]' + '<head>#dup-2'; each
member keeps its own req_url/wire_url (exact query); a different path or
method stays separate; children / redirect targets nest under the head; the
HAR import and Repeater save follow the same rule.
"""
import unittest

from test_dup_nodes import Base, flow, edited, R

H = 'https://shop.test'


class QueryDupTest(Base):
    def test_post_query_variants_cluster(self):
        self.send(H + '/', body=b'home')
        for t in (1, 2, 3):
            self.send(H + f'/?t={t}', method='POST', ref=H + '/', status=302,
                      ctype=None, body=b'', loc='/')
        head = H + '/?t=1 [POST]'
        group = R.dup_group(self.nodes, head)
        self.assertEqual([n.url for n in group],
                         [head, head + '#dup-2', head + '#dup-3'])
        self.assertEqual([n.dup_index for n in group], [1, 2, 3])
        self.assertEqual([n.wire_url for n in group],
                         [H + f'/?t={t}' for t in (1, 2, 3)])
        self.assertTrue(all(n.parent_url == group[0].parent_url
                            for n in group))

    def test_get_query_variants_and_bare(self):
        self.send(H + '/search?q=a')
        self.send(H + '/search?q=b')
        self.send(H + '/search')
        group = R.dup_group(self.nodes, H + '/search?q=a')
        self.assertEqual([n.wire_url for n in group],
                         [H + '/search?q=a', H + '/search?q=b', H + '/search'])

    def test_other_path_or_method_separate(self):
        self.send(H + '/a?t=1', method='POST', ref=H + '/', status=200)
        self.send(H + '/b?t=2', method='POST', ref=H + '/', status=200)
        self.send(H + '/a?t=3', method='PUT', ref=H + '/', status=200)
        self.send(H + '/a?t=4')
        for k in (H + '/a?t=1 [POST]', H + '/b?t=2 [POST]',
                  H + '/a?t=3 [PUT]', H + '/a?t=4'):
            self.assertEqual(len(R.dup_group(self.nodes, k)), 1, k)

    def test_children_nest_under_head(self):
        self.send(H + '/p?v=1', body=b'v1')
        self.send(H + '/p?v=2', body=b'v2')
        self.send(H + '/img.png', ref=H + '/p?v=2', dest='image',
                  ctype='image/png', body=b'x')
        self.assertEqual(self.nodes[H + '/img.png'].parent_url, H + '/p?v=1')
        self.send(H + '/go?x=1', method='POST', ref=H + '/p?v=1', status=302,
                  ctype=None, body=b'', loc='/done')
        self.send(H + '/go?x=2', method='POST', ref=H + '/p?v=2', status=302,
                  ctype=None, body=b'', loc='/next')
        self.send(H + '/next', ref=H + '/p?v=2')
        self.assertEqual(self.nodes[H + '/next'].parent_url, H + '/p?v=1')

    def test_placeholder_variant_not_overwritten(self):
        self.send(H + '/', body=b'home')
        self.send(H + '/x', ref=H + '/route?id=5', dest='empty',
                  ctype='application/json', body=b'{}')
        ph = self.nodes[H + '/route?id=5']
        self.assertIsNone(ph.resp_status)
        self.send(H + '/route?id=6', body=b'six')
        self.assertIsNone(self.nodes[H + '/route?id=5'].resp_status)
        self.assertEqual(self.nodes[H + '/route?id=5#dup-2'].wire_url,
                         H + '/route?id=6')

    def test_repeater_save_query_variant(self):
        self.send(H + '/api?t=1', method='POST', ref=H + '/', status=200)
        self.app._add_edited_node(edited(H + '/api?t=9', method='POST'))
        dup = self.nodes[H + '/api?t=1 [POST]#dup-2']
        self.assertEqual(dup.wire_url, H + '/api?t=9')
        self.assertEqual(dup.dup_of, H + '/api?t=1 [POST]')


if __name__ == '__main__':
    unittest.main()
