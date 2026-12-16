"""WireGuard peers in Python (`goipcore.node_wireguard`, NL-12, NL-27), offline.

The Rust crate `agent/wireguard` is held to the same output by `agent/vectors/wireguard.json`.
"""

import base64
from ipaddress import IPv4Address
import os
import stat
import tempfile
import unittest
from uuid import UUID

from goipcore import node_wireguard as wg


def key(byte):
    return bytes([byte]) * 32


def text(byte):
    return base64.b64encode(key(byte)).decode()


GATEWAY = UUID('22222222-2222-2222-2222-222222222222')
SIM = UUID('33333333-3333-3333-3333-333333333333')
RESERVED = (IPv4Address('10.70.0.1'), IPv4Address('10.70.0.254'))


class KeyTests(unittest.TestCase):
    def test_keys_are_base64_in_their_one_spelling(self):
        self.assertEqual(wg.parse_key(text(0x22)), key(0x22))
        self.assertEqual(wg.encode_key(key(0x22)), text(0x22))
        self.assertIsNone(wg.encode_key(None))
        for broken in ('AAAA', text(1)[:-1], text(1).rstrip('='), ' ' + text(1), text(1) + '\n', '', text(1)[:-2] + 'B=',
                       base64.b64encode(key(1) + b'\x01').decode(), None, 7):
            with self.subTest(text=broken), self.assertRaises(ValueError):
                wg.parse_key(broken)

    def test_an_endpoint_is_a_host_and_a_port(self):
        for good in ('203.0.113.5:51820', 'wg.example.net:1', 'a-b.c:65535', '[2001:db8::1]:51820'):
            self.assertTrue(wg.valid_endpoint(good), good)
        for bad in ('203.0.113.5', '203.0.113.5:0', '203.0.113.5:051820', '2001:db8::1:51820', '[fe80::1%eth0]:1',
                    'wg.example:51820\nAllowedIPs = 0.0.0.0/0', '999.1.1.1:51820', None):
            self.assertFalse(wg.valid_endpoint(bad), bad)

    def test_a_scheduled_switch_puts_the_next_key_in_force_at_its_time(self):
        keys = wg.Keys(key(1), wg.Switch(key(2), 1000))
        self.assertEqual((keys.at(999), keys.at(1000), keys.at(5000)), (key(1), key(2), key(2)))
        self.assertEqual(wg.Keys(key(1)).at(5000), key(1))

    def test_the_listed_keys_and_endpoint_are_checked(self):
        item = {'wg_public_key': text(1), 'wg_next_key': text(2), 'wg_switch_at': 1000,
                'wg_endpoint': 'peer.example.net:51820'}
        self.assertEqual(wg.listed_wireguard(item),
                         wg.WireGuard(wg.Keys(key(1), wg.Switch(key(2), 1000)), 'peer.example.net:51820'))
        self.assertIsNone(wg.listed_wireguard({'wg_public_key': None, 'wg_endpoint': None}))
        self.assertIsNone(wg.listed_keys({}))
        for broken in ({'wg_endpoint': 'peer.example.net:51820'},
                       {'wg_public_key': text(1), 'wg_endpoint': 'peer.example.net'},
                       {'wg_public_key': 'AQID'},
                       {'wg_public_key': text(1), 'wg_next_key': text(1), 'wg_switch_at': 1},
                       {'wg_public_key': text(1), 'wg_next_key': text(2)},
                       {'wg_public_key': text(1), 'wg_next_key': text(2), 'wg_switch_at': '1'},
                       {'wg_public_key': text(1), 'wg_next_key': text(2), 'wg_switch_at': True},
                       {'wg_public_key': text(1), 'wg_switch_at': 1},
                       {'wg_next_key': text(2), 'wg_switch_at': 1}):
            with self.subTest(item=broken), self.assertRaises(ValueError):
                wg.listed_wireguard(broken)


class FileTests(unittest.TestCase):
    def test_one_peer_section_per_node_with_its_tunnel_address_only(self):
        peers = [wg.Peer(SIM, IPv4Address('10.70.0.3'), key(0x33)),
                 wg.Peer(GATEWAY, IPv4Address('10.70.0.2'), key(0x22), '203.0.113.2:51820')]
        expected = (f'{wg.HEADER}\n[Peer]\n# node {GATEWAY}\nPublicKey = {text(0x22)}\nAllowedIPs = 10.70.0.2/32\n'
                    'Endpoint = 203.0.113.2:51820\n'
                    f'\n[Peer]\n# node {SIM}\nPublicKey = {text(0x33)}\nAllowedIPs = 10.70.0.3/32\n')
        self.assertEqual(wg.render(None, peers, False), expected)
        self.assertEqual(wg.render(None, peers, True), expected.replace(
            'Endpoint = 203.0.113.2:51820\n', 'Endpoint = 203.0.113.2:51820\nPersistentKeepalive = 25\n'))
        self.assertTrue(wg.render(key(7), [], False).endswith(
            f"\n[Interface]\n# the public key this node's interface holds now\nPublicKey = {text(7)}\n"))
        self.assertEqual(wg.render(None, [], False), wg.HEADER)

    def test_a_peer_without_a_key_or_at_a_reserved_address_is_left_out(self):
        listed = [(UUID(int=node), IPv4Address(f'10.70.0.{last}'),
                   wg.WireGuard(wg.Keys(key(node))) if has_key else None)
                  for node, last, has_key in ((2, 2, True), (3, 3, False), (4, 254, True), (5, 1, True), (6, 6, True))]
        peers, left_out = wg.select(listed, RESERVED, 0)
        self.assertEqual(peers, [wg.Peer(UUID(int=2), IPv4Address('10.70.0.2'), key(2)),
                                 wg.Peer(UUID(int=6), IPv4Address('10.70.0.6'), key(6))])
        self.assertEqual(left_out, [(UUID(int=3), 'no_key'), (UUID(int=4), 'reserved_address'),
                                    (UUID(int=5), 'reserved_address')])

    def test_the_file_is_replaced_whole_and_only_when_it_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'wg-peers.conf')
            self.assertTrue(wg.write_peers(path, 'one\n'))
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
            modified = os.stat(path).st_mtime_ns
            self.assertFalse(wg.write_peers(path, 'one\n'))
            self.assertEqual(os.stat(path).st_mtime_ns, modified)
            self.assertTrue(wg.write_peers(path, 'two\n'))
            self.assertEqual(os.listdir(directory), ['wg-peers.conf'])
            with self.assertRaises(OSError):
                wg.write_peers(os.path.join(directory, 'absent', 'wg-peers.conf'), 'one\n')


class WriterTests(unittest.TestCase):
    def writer(self, path, *, nat=True):
        events = []
        writer = wg.PeerWriter(path, nat=nat, reserved=RESERVED,
                               log=lambda event, **fields: events.append((event, fields)))
        return writer, events

    def test_the_writer_follows_the_list_and_the_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'wg-peers.conf')
            writer, events = self.writer(path)
            writer.write(0)
            self.assertEqual((events, os.path.exists(path)), ([], False), 'nothing before the first list')
            switching = wg.WireGuard(wg.Keys(key(0x22), wg.Switch(key(0x23), 1000)), '203.0.113.2:51820')
            writer.take([(GATEWAY, IPv4Address('10.70.0.2'), switching), (SIM, IPv4Address('10.70.0.3'), None)],
                        wg.Keys(key(7), wg.Switch(key(8), 2000)))
            writer.write(999)
            before = wg.render(key(7), [wg.Peer(GATEWAY, IPv4Address('10.70.0.2'), key(0x22), '203.0.113.2:51820')],
                               True)
            with open(path) as file:
                self.assertEqual(file.read(), before)
            self.assertEqual(events, [('wireguard_peers', {'path': path, 'peers': 1}),
                                      ('wireguard_peer_left_out', {'peer': SIM, 'reason': 'no_key'}),
                                      ('wireguard_interface_key', {'key': text(7)})])
            writer.write(999)
            self.assertEqual(len(events), 3, 'the same peers: not written again')
            writer.write(1000)
            with open(path) as file:
                self.assertIn(f'PublicKey = {text(0x23)}\n', file.read())
            self.assertEqual(events[3:], [('wireguard_peers', {'path': path, 'peers': 1}),
                                          ('wireguard_peer_left_out', {'peer': SIM, 'reason': 'no_key'})])
            writer.write(2000)
            self.assertEqual(events[-1], ('wireguard_interface_key', {'key': text(8)}))
            writer.take([], None)
            writer.write(2001)
            self.assertEqual(events[-2:], [('wireguard_peers', {'path': path, 'peers': 0}),
                                           ('wireguard_interface_key', {'key': '-'})])

    def test_a_failed_write_is_recorded_and_tried_again(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'absent', 'wg-peers.conf')
            writer, events = self.writer(path, nat=False)
            writer.take([(GATEWAY, IPv4Address('10.70.0.2'), wg.WireGuard(wg.Keys(key(0x22))))], None)
            writer.write(0)
            writer.write(1)
            self.assertEqual([event for event, _ in events], ['wireguard_failed', 'wireguard_failed'])
            os.mkdir(os.path.dirname(path))
            writer.write(2)
            self.assertEqual(events[-1], ('wireguard_peers', {'path': path, 'peers': 1}))


if __name__ == '__main__':
    unittest.main()
