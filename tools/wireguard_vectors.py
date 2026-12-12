"""WireGuard peers vectors from the reference ``goipcore.node_wireguard`` (NL-12, NL-27).

Imported by ``tools/agent_vectors.py``, which writes ``agent/vectors/wireguard.json``.
The ``opengoip-wg`` crate (``agent/wireguard``) must read the same keys and endpoints, put
the same key in force at the same moment and write the same peers file byte for byte; its
own root side must then accept every file here. The keys are fixed test bytes.
"""

import base64
from ipaddress import IPv4Address
from uuid import UUID

from goipcore import node_wireguard as wg


def key(byte):
    return bytes([byte]) * 32


def text(value):
    return base64.b64encode(value).decode()


KEY_TEXTS = [
    text(key(0)), text(key(0x22)), text(bytes(range(32))), text(bytes(range(224, 256))),
    'AAAA', text(key(1) + b'\x01'), text(key(1))[:-1], text(key(1)).rstrip('='), text(key(1))[:-2] + 'B=',
    ' ' + text(key(1)), text(key(1)) + '\n', '-' + text(key(1))[1:],
    'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=', 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA', '',
    '=' * 44, 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH*A=',
]

ENDPOINTS = [
    '203.0.113.5:51820', 'wg.example.net:1', 'a-b.c:65535', '[2001:db8::1]:51820', 'localhost:51820',
    'A.EXAMPLE.NET:51820', '[::ffff:192.0.2.1]:51820', 'x' * 63 + '.example:1', '1a.example:2',
    '203.0.113.5', '203.0.113.5:0', '203.0.113.5:65536', '203.0.113.5:051820', ':51820', '2001:db8::1:51820',
    '[203.0.113.5]:51820', '-wg.example.net:51820', 'wg-.example.net:51820', 'wg..example:51820',
    'wg example:51820', 'wg.example:51820\nAllowedIPs = 0.0.0.0/0', 'wg.example:51820 # x', '999.1.1.1:51820',
    '01.2.3.4:51820', '1.2.3:51820', 'wg.example.:51820', 'x' * 64 + '.example:1', ('a.' * 127) + 'ab:1',
    '[fe80::1%eth0]:51820', '[]:51820', 'wg.example:', 'wg.example:+1', 'wg.example:99999', 'wg_x.example:1',
    'bücher.example:1', '[2001:db8::1]', '1.2.3.4:5:6',
]

NOW = 1_800_000_000

SWITCHES = [
    (key(1), None, NOW), (key(1), (key(2), NOW + 600), NOW + 599), (key(1), (key(2), NOW + 600), NOW + 600),
    (key(1), (key(2), NOW + 600), NOW + 86_400),
]

GATEWAY = UUID('6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181')
SIM = UUID('0c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f')
TRANSIT = UUID('5a5a5a5a-1111-4222-8333-444455556666')
OTHER = UUID('a1a1a1a1-0000-4000-8000-000000000001')


def peer(node, address, byte, endpoint=None):
    return wg.Peer(node, IPv4Address(address), key(byte), endpoint)


FILES = [
    ('empty', None, [], False),
    ('own_key_only', key(7), [], True),
    ('direct_public', key(7), [peer(SIM, '10.70.0.3', 0x33)], False),
    ('nat_keeps_endpoints_alive', key(7), [peer(TRANSIT, '10.70.0.9', 0x99, 'transit.example.net:51820'),
                                           peer(GATEWAY, '10.70.0.2', 0x22, '203.0.113.2:51820'),
                                           peer(SIM, '10.70.0.3', 0x33)], True),
    ('public_keeps_none_alive', None, [peer(TRANSIT, '10.70.0.9', 0x99, '[2001:db8::9]:51820'),
                                       peer(GATEWAY, '10.70.0.2', 0x22, '203.0.113.2:51820')], False),
    ('address_order', None, [peer(OTHER, '10.70.1.0', 0x10), peer(SIM, '10.70.0.255', 0x33),
                             peer(GATEWAY, '10.70.0.20', 0x22), peer(TRANSIT, '10.70.0.3', 0x99)], True),
]


def generate():
    keys = []
    for item in KEY_TEXTS:
        try:
            parsed = wg.parse_key(item).hex()
        except ValueError:
            parsed = None
        keys.append({'text': item, 'key': parsed})
    switches = [{'public_key': public.hex(), 'next': None if switch is None else {'key': switch[0].hex(), 'at': switch[1]},
                 'now': now,
                 'in_force': wg.Keys(public, None if switch is None else wg.Switch(*switch)).at(now).hex()}
                for public, switch, now in SWITCHES]
    files = [{'name': name, 'own': None if own is None else own.hex(), 'nat': nat,
              'peers': [{'node': str(item.node), 'address': str(item.address), 'public_key': item.public_key.hex(),
                         'endpoint': item.endpoint} for item in peers],
              'text': wg.render(own, peers, nat)}
             for name, own, peers, nat in FILES]
    return {'format': 1, 'header': wg.HEADER, 'keepalive_seconds': wg.KEEPALIVE_SECONDS, 'keys': keys,
            'endpoints': [{'text': item, 'valid': wg.valid_endpoint(item)} for item in ENDPOINTS],
            'switches': switches, 'files': files}
