"""Route grant vectors from the reference ``goipcore.node_grant`` (NL-17, NL-18).

Imported by ``tools/agent_vectors.py``, which writes ``agent/vectors/grants.json``.
Each case is a grant, the descriptor of its OPEN, the OPEN's route id and generation,
the receiving node and its clock; the expected outcome is the reference verdict:
``ok`` with the profile flags, or the name of the failed check. The keys are fixed
test keys derived from a text, never used outside the vectors.
"""

from hashlib import sha256
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from goipcore import node_grant as grants
from goipcore.node_link import Direction, RouteDescriptor, SourceKind


GATEWAY = UUID('6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181')
SIM = UUID('0c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f')
TRANSIT = UUID('5a5a5a5a-1111-4222-8333-444455556666')
LINE = UUID('a1a1a1a1-0000-4000-8000-000000000001')
SOURCE = UUID('b2b2b2b2-0000-4000-8000-000000000002')
NOW = 1_800_000_000
ROUTE = 7
GENERATION = 3


def test_key(name):
    return Ed25519PrivateKey.from_private_bytes(sha256(b'OpenGoIP grant vector key ' + name).digest())


KEY_A = test_key(b'A')
KEY_B = test_key(b'B')
UNPUBLISHED = test_key(b'unpublished')


def published(key, not_before, not_after):
    public = grants.public_bytes(key.public_key())
    return grants.PublishedKey(grants.key_id(public), public, not_before, not_after)


KEYS = [published(KEY_A, NOW - 86400, NOW + 86400), published(KEY_B, NOW, NOW + 2 * 86400)]


def descriptor(**changes):
    values = dict(gateway_node=GATEWAY, gateway_line=LINE, gateway_wire_id=401, sim_node=SIM, sim_source=SOURCE,
                  sim_wire_id=501, source_kind=SourceKind.BANK, transit_node=None)
    values.update(changes)
    return RouteDescriptor(**values)


def signed(key=KEY_A, route=None, *, issued_at=NOW - 10, not_after=NOW + 600, **flags):
    return grants.sign(key, route or descriptor(), route_id=ROUTE, generation=GENERATION, issued_at=issued_at,
                       not_after=not_after, **flags)


def patched(raw, offset, value):
    raw = bytearray(raw)
    raw[offset] = value
    return bytes(raw)


def cases():
    direct = descriptor()
    transit = descriptor(transit_node=TRANSIT)
    plain = signed()
    line = signed(line_leg=True)
    items = [
        ('valid', plain, direct, {}),
        ('valid_profile_flags', signed(ghsfvt_long=True, require_bank_atr=True), direct, {}),
        ('valid_ghsfvt_long_only', signed(ghsfvt_long=True), direct, {}),
        ('valid_second_key', signed(KEY_B, issued_at=NOW), direct, {}),
        ('valid_at_transit_node', signed(route=transit), transit, {'receiver': TRANSIT}),
        ('valid_issued_within_skew', signed(issued_at=NOW + grants.CLOCK_SKEW_SECONDS), direct, {}),
        ('other_bank_slot', plain, descriptor(sim_wire_id=502), {}),
        ('other_line', plain, descriptor(gateway_wire_id=402), {}),
        ('other_sim_source', plain, descriptor(sim_source=UUID(int=SOURCE.int + 1)), {}),
        ('transit_added', plain, transit, {}),
        ('generation_byte_changed', patched(plain, 17, plain[17] ^ 1), direct, {}),
        ('not_after_byte_changed', patched(plain, 29, plain[29] ^ 1), direct, {}),
        ('signature_byte_changed', patched(plain, 60, plain[60] ^ 1), direct, {}),
        ('other_route_in_open', plain, direct, {'route_id': ROUTE + 1}),
        ('older_generation_in_open', plain, direct, {'generation': GENERATION - 1}),
        ('newer_generation_in_open', plain, direct, {'generation': GENERATION + 1}),
        ('expired', plain, direct, {'now': NOW + 600}),
        ('expires_next_second', plain, direct, {'now': NOW + 599}),
        ('issued_in_future', signed(issued_at=NOW + grants.CLOCK_SKEW_SECONDS + 1, not_after=NOW + 900), direct, {}),
        ('unpublished_key', signed(UNPUBLISHED), direct, {}),
        ('before_key_window', signed(KEY_B, issued_at=NOW - 1), direct, {}),
        ('after_key_window', signed(issued_at=NOW + 86400, not_after=NOW + 86400 + 600), direct, {'now': NOW + 86400}),
        ('received_by_gateway', plain, direct, {'receiver': GATEWAY}),
        ('received_by_third_node', plain, direct, {'receiver': TRANSIT}),
        ('version_2', patched(plain, 0, 2), direct, {}),
        ('unknown_flag', patched(plain, 37, 8), direct, {}),
        # Line legs (NL-31): the OPEN goes toward the line, the gateway node is the device end.
        ('valid_line_leg', line, direct, {'receiver': GATEWAY, 'toward': Direction.LINE}),
        ('valid_line_leg_at_transit_node', signed(route=transit, line_leg=True), transit,
         {'receiver': TRANSIT, 'toward': Direction.LINE}),
        ('line_leg_toward_the_card', line, direct, {'receiver': GATEWAY}),
        ('card_leg_toward_the_line', plain, direct, {'receiver': GATEWAY, 'toward': Direction.LINE}),
        ('line_leg_received_by_sim_node', line, direct, {'receiver': SIM, 'toward': Direction.LINE}),
        ('line_leg_flag_added', patched(plain, 37, 4), direct, {'receiver': GATEWAY, 'toward': Direction.LINE}),
        ('short', plain[:-1], direct, {}),
        ('long', plain + b'\x00', direct, {}),
        ('empty', b'', direct, {}),
    ]
    result = []
    for name, raw, route, options in items:
        check = dict(route_id=ROUTE, generation=GENERATION, receiver=SIM, now=NOW, toward=Direction.CARD)
        check.update(options)
        try:
            grant = grants.verify(raw, route, keys=KEYS, **check)
        except grants.GrantError as error:
            expect = {'error': error.reason}
        else:
            expect = {'ok': {'ghsfvt_long': grant.ghsfvt_long, 'require_bank_atr': grant.require_bank_atr,
                             'line_leg': grant.line_leg, 'not_after': grant.not_after}}
        result.append({'name': name, 'grant': raw.hex(), 'descriptor': route.encode().hex(),
                       'route_id': check['route_id'], 'generation': check['generation'],
                       'receiver': str(check['receiver']), 'now': check['now'],
                       'toward': check['toward'].name.lower(), 'expect': expect})
    return result


def generate():
    return {'format': 1,
            'keys': [{'key_id': key.key_id.hex(), 'public_key': key.public_key.hex(), 'not_before': key.not_before,
                      'not_after': key.not_after} for key in KEYS],
            'signing': {'context': grants.CONTEXT.hex(), 'size': grants.SIZE},
            'cases': cases()}
