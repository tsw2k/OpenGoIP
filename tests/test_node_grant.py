"""Signed route grants (NODE_LINK_PROTOCOL_SPEC_EN.md NL-17, NL-18)."""

import sys
from pathlib import Path
import unittest
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import grant_vectors as vectors  # noqa: E402
from goipcore import node_grant as grants  # noqa: E402
from goipcore.node_link import Direction, RouteDescriptor  # noqa: E402


def check(raw, route=None, **options):
    values = dict(route_id=vectors.ROUTE, generation=vectors.GENERATION, keys=vectors.KEYS, receiver=vectors.SIM,
                  now=vectors.NOW)
    values.update(options)
    return grants.verify(raw, route or vectors.descriptor(), **values)


class GrantTests(unittest.TestCase):
    def test_layout_and_signed_text(self):
        raw = vectors.signed(ghsfvt_long=True)
        self.assertEqual(len(raw), 102)
        grant = grants.Grant.decode(raw)
        self.assertEqual((grant.route_id, grant.generation, grant.flags), (vectors.ROUTE, vectors.GENERATION, 1))
        self.assertEqual(grant.key_id, vectors.KEYS[0].key_id)
        self.assertEqual(grant.encode(), raw)
        message = grants.signed_message(vectors.descriptor(), raw[:38])
        self.assertTrue(message.startswith(b'OpenGoIP Node Link grant 1\x00'))
        vectors.KEY_A.public_key().verify(raw[38:], message)

    def test_valid_grant_gives_its_profile(self):
        grant = check(vectors.signed(require_bank_atr=True))
        self.assertFalse(grant.ghsfvt_long)
        self.assertTrue(grant.require_bank_atr)
        self.assertEqual(grant.not_after, vectors.NOW + 600)

    def test_every_check_has_a_case(self):
        seen = {case['expect'].get('error') for case in vectors.cases()}
        self.assertEqual(seen - {None}, {'size', 'version', 'flags', 'unknown_key', 'key_window', 'signature',
                                         'route', 'not_yet_valid', 'expired', 'receiver', 'leg'})

    def test_a_line_legs_grant_holds_only_toward_the_line_and_at_the_gateway_node(self):
        line = vectors.signed(line_leg=True)
        grant = check(line, receiver=vectors.GATEWAY, toward=Direction.LINE)
        self.assertEqual((grant.line_leg, grants.Grant.decode(line).flags), (True, grants.LINE_LEG))
        self.assertFalse(check(vectors.signed()).line_leg)
        for raw, options, reason in (
                (line, {'receiver': vectors.GATEWAY}, 'leg'),
                (line, {'receiver': vectors.SIM, 'toward': Direction.LINE}, 'receiver'),
                (vectors.signed(), {'receiver': vectors.GATEWAY, 'toward': Direction.LINE}, 'leg')):
            with self.subTest(options=options), self.assertRaises(grants.GrantError) as caught:
                check(raw, **options)
            self.assertEqual(caught.exception.reason, reason)

    def test_the_whole_descriptor_is_signed(self):
        raw = vectors.signed()
        base = vectors.descriptor()
        for field, value in (('gateway_node', vectors.TRANSIT), ('gateway_line', UUID(int=5)),
                             ('gateway_wire_id', 400), ('sim_source', UUID(int=6)), ('sim_wire_id', 500),
                             ('source_kind', 2), ('transit_node', vectors.TRANSIT)):
            with self.subTest(field=field):
                values = {name: getattr(base, name) for name in RouteDescriptor.__dataclass_fields__}
                values[field] = value
                with self.assertRaises(grants.GrantError) as caught:
                    check(raw, RouteDescriptor(**values))
                self.assertEqual(caught.exception.reason, 'signature')

    def test_published_keys_are_consistent(self):
        key = vectors.KEYS[0]
        with self.assertRaises(ValueError):
            grants.PublishedKey(vectors.KEYS[1].key_id, key.public_key, key.not_before, key.not_after)
        with self.assertRaises(ValueError):
            grants.PublishedKey(key.key_id, key.public_key, key.not_after, key.not_before)

    def test_signing_refuses_bad_values(self):
        for options in ({'route_id': 0}, {'generation': 0}, {'generation': 2 ** 32}, {'not_after': vectors.NOW}):
            values = dict(route_id=1, generation=1, issued_at=vectors.NOW, not_after=vectors.NOW + 1)
            values.update(options)
            with self.subTest(options=options), self.assertRaises(ValueError):
                grants.sign(vectors.KEY_A, vectors.descriptor(), **values)


if __name__ == '__main__':
    unittest.main()
