"""Site agent conformance vectors stay generated from the Python reference (NODE-28, NODE-29)."""

import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import agent_vectors  # noqa: E402
from goipcontrol import native_sim_relay  # noqa: E402


def scenario(name):
    return next(item for item in agent_vectors.handwritten() if item['name'] == name)


def reasons(item):
    return [event[2] for out in item['expect'] for event in out.get('events', [])]


class AgentVectorTests(unittest.TestCase):
    def test_stored_vectors_match_the_reference(self):
        for name, document in agent_vectors.generate().items():
            with self.subTest(name=name):
                stored = (agent_vectors.VECTORS / name).read_text(encoding='utf-8')
                self.assertEqual(stored, agent_vectors.render(document, name),
                                 'Run python tools/agent_vectors.py --write and cargo test in agent')

    def test_relay_traces_follow_relay_timers(self):
        baseline = scenario('get_response_repeat')
        self.assertIn('card_get_response_repeat_relay', reasons(baseline))
        self.assertIn('card_get_response_cached_relay', reasons(baseline))
        with patch.object(native_sim_relay, 'GET_RESPONSE_REPEAT_GAP_SECONDS', 3):
            slower = scenario('get_response_repeat')
        self.assertNotIn('card_get_response_repeat_relay', reasons(slower))
        with patch.object(native_sim_relay, 'BANK_RESPONSE_SILENCE_SECONDS', 60):
            silent = scenario('response_silence_timeout')
        self.assertNotIn('aborted', silent['expect'][-1])
        self.assertEqual(scenario('response_silence_timeout')['expect'][-1]['aborted']['reason'],
                         'bank_slot_response_timeout')

    def test_routes_end_at_their_last_step(self):
        document = json.loads((agent_vectors.VECTORS / 'relay' / 'fuzz.json').read_text(encoding='utf-8'))
        for item in document['scenarios']:
            self.assertEqual(len(item['steps']), len(item['expect']), item['name'])
            ended = [index for index, out in enumerate(item['expect']) if 'closed' in out or 'aborted' in out]
            self.assertIn(ended, ([], [len(item['steps']) - 1]), item['name'])

    def test_wire_vectors_cover_both_outcomes(self):
        document = agent_vectors.wire_vectors()
        for key in ('signed', 'atr'):
            outcomes = {case['valid'] for case in document[key]}
            self.assertEqual(outcomes, {True, False}, key)
        self.assertTrue(any(case['hex'] is None for case in document['controls']))

    def test_listener_vectors_cover_reader_and_admission_outcomes(self):
        document = json.loads((agent_vectors.VECTORS / 'listener.json').read_text(encoding='utf-8'))
        reads = [entry for item in document['plain'] for entry in item['expect']]
        self.assertEqual({entry.get('error', 'packet') for entry in reads},
                         {'packet', 'timeout', 'incomplete', 'invalid'})
        self.assertEqual({entry['recovered'] for entry in reads if 'recovered' in entry}, {True, False})
        self.assertTrue(any(entry.get('idle') is False for entry in reads))
        results = [case['expect'] for case in document['admission']['register']]
        self.assertTrue(any('rejected' not in result and result['reply'] for result in results))
        self.assertGreaterEqual(len({result.get('rejected') for result in results}), 12)

    def test_datagram_vectors_cover_the_udp_path(self):
        document = json.loads((agent_vectors.VECTORS / 'listener.json').read_text(encoding='utf-8'))
        scenarios = document['datagrams']
        self.assertGreaterEqual(len(scenarios), 200)
        self.assertEqual({item['mode'] for item in scenarios}, {'udp', 'udp_rc4'})
        entries = [entry for item in scenarios for entry in item['expect']]
        self.assertLessEqual({'sendto', 'rejected', 'seen', 'connection', 'burst_served'}, {entry[0] for entry in entries})
        reasons = {entry[1] for entry in entries if entry[0] == 'rejected'}
        self.assertLessEqual({'signature_mismatch', 'transport_mismatch', 'unsupported_message', 'encrypted_frame',
                              'registration_required', 'invalid_frame'}, reasons)
        # A burst larger than the queue loses its tail without a record.
        overflow = next(item for item in scenarios if item['name'] == 'queue_keeps_sixty_four')
        self.assertEqual(sum(entry[0] == 'sendto' for entry in overflow['expect']), 65)

    def test_stack_vectors_cover_route_outcomes(self):
        document = json.loads((agent_vectors.VECTORS / 'stack.json').read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(document['scenarios']), 250)
        self.assertEqual({item['mode'] for item in document['scenarios']}, {'tcp', 'tcp_rc4'})
        entries = [entry for item in document['scenarios'] for entry in item['expect']]
        # Aborts (`expire_tcp_socket`) are logged apart from ordinary closes.
        self.assertLessEqual({'write', 'close', 'abort', 'end'}, {entry[0] for entry in entries})
        self.assertEqual({tuple(entry[1:]) for entry in entries if entry[0] == 'closed'},
                         {(False, False), (False, True), (True, False)})
        self.assertEqual({entry[1] for entry in entries if entry[0] == 'open'}, {True, False})
        closed = {entry[4] for entry in entries if entry[:2] == ['connection', 'closed']}
        self.assertLessEqual({'bank_slot_reset_timeout', 'bank_slot_response_timeout', 'bank_slot_idle_timeout',
                              'bank_slot_frame_rejected', 'gateway_sim_disconnected'}, closed)
        observed = {entry[4] for entry in entries if entry[:2] == ['connection', 'observed']}
        for kind in ('bank_card_tcp', 'bank_card_repeat_tcp'):
            self.assertLessEqual({kind + '_acked', kind + '_unacked'}, observed)
        reasons = {entry[3] for entry in entries if entry[0] == 'event'}
        self.assertLessEqual({'bank_binding_lost_sent', 'bank_identity_refresh', 'startup_atr_observed',
                              'route_attach_requested', 'modem_restart_after_peer_type'}, reasons)
        names = {item['name'] for item in document['scenarios']}
        for name in ('line_reconnects_tcp', 'bank_reconnects_tcp_rc4', 'route_reopens_after_revocation'):
            self.assertIn(name, names)


if __name__ == '__main__':
    unittest.main()
