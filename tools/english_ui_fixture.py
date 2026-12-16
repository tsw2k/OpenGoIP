"""Start an isolated local portal for the English DOM smoke test."""
from pathlib import Path
import argparse
import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import secrets
import socket
import subprocess
import sys
from functools import partial

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal.db import initialize, connect, add_user
from portal.http import Server

def write_credentials(state, password, port, scheme='http'):
    credentials = state / 'fixture.json'
    pending = credentials.with_suffix('.tmp')
    with os.fdopen(os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as handle:
        json.dump({'url': f'{scheme}://127.0.0.1:{port}', 'username': 'englishqa', 'password': password}, handle)
    pending.replace(credentials)


def sqlite_fixture(state, password, credentials):
    database = state / 'portal.db'
    initialize(database)
    with closing(connect(database)) as connection:
        add_user(connection, 'englishqa', password, 'admin')
    with Server(('127.0.0.1', 0), database) as server:
        credentials(server.server_port)
        server.serve_forever()


def seed_network_fixture(settings, actor):
    from goipcontrol import card_diagnostics, gateway_registration, gateway_sim
    from goipcontrol.database import Connection
    from goipcontrol.device_connections import rejected, write
    from goipcontrol.network_api import configure
    from goipcontrol.sms_lab import Admission
    from goipcontrol.sms_worker import Datagram, OfflineSmsWorker
    from goipcore.sms_wire import Profile, parse_event
    from goipcore.telemetry import EC25
    from portal.api import dispatch

    with Connection(settings) as db:
        def create(path, **body):
            return dispatch(db, actor, 'POST', '/api/v1/' + path, body, idem=secrets.token_hex(8))['id']

        group = create('groups', name='Network fixture')
        site = create('sites', name='Fixture site', country='RU', timezone='Europe/Moscow', group_id=group,
                      latitude=55.75, longitude=37.62, location_source='Synthetic coordinates')
        profile = create('device-profiles', code='dom-fixture', device_kind='gateway',
                         model='Fixture', firmware='1', evidence_kind='synthetic',
                         evidence_ref='DOM fixture', capabilities=['sms.send'])
        device = create('devices', name='Fixture gateway', kind='gateway', model='Fixture', firmware='1',
                        capacity=3, profile_id=profile, group_id=group, site_id=site)
        write(db, 'radmin', 'tcp', 'accepted', ('198.51.100.74', 51234), device)
        rejected(settings, 'sim', 'tcp', ('198.51.100.75', 51235),
                 reason='signature_mismatch', wire_id=101, role=1, command=1)
        lines = db.execute('SELECT id,wire_id FROM lines WHERE device_id=? AND ordinal<3 ORDER BY ordinal', (device,)).fetchall()
        configure(db, actor, f'groups/{group}/roaming-policy', {'mode':'allowed'}, 'dom-policy')
        for index, line in enumerate(lines):
            sim = create('sims', label='Fixture subscription', group_id=group,
                         imsi=f'25001012345678{index}', iccid=f'891234567890123456{index}', phone='+12025550101')
            if index == 0:
                card = db.execute('SELECT id,iccid,imsi FROM sims WHERE id=?', (sim,)).fetchone()
                card_diagnostics.save_atr(db, card, bytes.fromhex('3B00'), 'sim_bank')
            binding = create('bindings', sim_id=sim, line_id=line['id'])
            db.execute("UPDATE bindings SET observed_state='bound' WHERE id=?", (binding,))
        gateway_registration.write(db, settings, actor, device, 'POST', {
            'protocol': 'sms', 'line': 3, 'wire_id': 'dom-sms', 'secret': 'fixture-sms', 'source_ip': '192.0.2.17',
        }, 'dom-sms', True)

    async def collect():
        for index, line in enumerate(lines):
            peer = 'network-dom-' + str(index)
            worker = OfflineSmsWorker(settings, Admission(line['id'], line['wire_id'], b'locked-fixture', 1,
                                      Profile('dom-fixture', keepalive_seconds=180), modem_profiles=(EC25,)), peer)
            packet = f"req:1;id:{line['wire_id']};pass:locked-fixture;".encode()
            await worker.receive(Datagram(peer, packet))
            ticket = await worker.network_ticket(peer)
            await worker.observe_modem(ticket, '+CREG: 2,5,"001A","00AB",0', profile=EC25, form='query',
                                       observed_at=datetime.now(timezone.utc))
            incoming = f"RECEIVE:3;id:{line['wire_id']};password:locked-fixture;srcnum:carrier;msg:Fixture text".encode()
            await worker.receive(Datagram(peer, incoming))
        with Connection(settings) as db:
            db.execute("UPDATE sms_lab_sessions SET network_valid_until=clock_timestamp()-interval '1 second' "
                       "WHERE peer='network-dom-1'")
    asyncio.run(collect())
    event = parse_event(
        b'req:1;id:dom-sms;pass:fixture-sms;gsm_status:LOGIN;signal:17;pro:Fixture carrier;'
        b'CELLINFO:LAC:001A,CELL ID:00AB;CGATT:Y;', Profile('dom-fixture'),
    )
    with Connection(settings) as db, db.write_transaction():
        credential = db.execute("SELECT * FROM gateway_credentials WHERE device_id=? AND protocol='sms' AND line=3",
                                (device,)).fetchone()
        peer = ('192.0.2.17', 1234)
        gateway_registration.record(db, credential['generation'], peer)
        gateway_sim.record(db, credential, event, peer)


def seed_node_link_fixture(settings):
    """Two Node Link routes at the authority: a released one without generation records, and one
    with a generation that
    both ends reported: the owner end closed it on a lost card with an exchange open, so its
    outcome is unknown."""
    from uuid import UUID
    from goipcontrol import node_authority as authority
    from goipcontrol.database import Connection

    gateway, sim = UUID(int=0xA1), UUID(int=0xB2)
    now = datetime.now(timezone.utc)
    with Connection(settings) as db, db.write_transaction():
        authority.enroll(db, gateway, '127.9.0.1')
        authority.enroll(db, sim, '127.9.0.2')
        route = authority.add_binding(db, name='dom-route', gateway_node=gateway, gateway_wire_id=601,
                                      sim_node=sim, sim_wire_id=701)
        old = authority.add_binding(db, name='dom-old', gateway_node=gateway, gateway_wire_id=602, sim_node=sim,
                                    sim_wire_id=702)
        authority.release_binding(db, old)
        db.execute('UPDATE node_link_nodes SET epoch = 3, heartbeat_at = ?', (now,))
        db.execute('UPDATE node_link_bindings SET generation = 1 WHERE route_id = ?', (route,))
        db.execute('INSERT INTO node_link_generations (route_id, generation, gateway_epoch, issued_at, not_after) '
                   'VALUES (?, 1, 3, ?, ?)', (route, now, now))
        for node, role, peer, by, reason in ((gateway, 'owner', sim, 'local', 'card_lost'),
                                             (sim, 'card', gateway, 'remote', 'card_lost')):
            db.execute('INSERT INTO node_link_leg_reports (node_id, role, epoch, route_id, generation, peer_node, '
                       'delivery, opened_at, live_at, closed_at, closed_by, close_reason, bank_lost, exchange_open, '
                       "path_rtt_us, path_rttvar_us, path_samples, path_lost, reported_at) VALUES "
                       "(?, ?, 3, ?, 1, ?, 'reported', ?, ?, ?, ?, ?, ?, TRUE, ?, ?, ?, 0, ?)",
                       (node, role, route, peer, now, now, now, by, reason, True if role == 'owner' else None,
                        *((42000, 3000, 12) if role == 'owner' else (None, None, None)), now))
        # This node's own records (NL-39): an owner leg that ended and was reported, and a card leg
        # that is live through a transit node and has a change the authority has not taken yet.
        device = db.execute("SELECT id FROM devices WHERE name = 'Fixture gateway'").fetchone()['id']
        ago = lambda seconds: now - timedelta(seconds=seconds)
        db.execute("INSERT INTO node_link_legs (role, epoch, route_id, generation, binding, peer_node, gateway_node, "
                   "sim_node, gateway_wire_id, sim_wire_id, device_id, endpoint, delivery, opened_at, live_at, "
                   "closed_at, closed_by, close_reason, bank_lost, exchange_open, observed, path_rtt_us, "
                   "path_rttvar_us, path_samples, path_lost, revision, reported_revision) VALUES ('owner', 3, 41, 2, "
                   "'dom-line', ?, ?, ?, 601, 701, ?, 1, 'reported', ?, ?, ?, 'remote', 'card_lost', TRUE, TRUE, "
                   "'reset acknowledged', 42000, 3000, 12, 0, 3, 3)",
                   (sim, gateway, sim, device, ago(60), ago(50), ago(10)))
        db.execute("INSERT INTO node_link_legs (role, epoch, route_id, generation, peer_node, gateway_node, sim_node, "
                   "transit_node, gateway_wire_id, sim_wire_id, endpoint, delivery, opened_at, live_at, revision, "
                   "reported_revision) VALUES ('card', 3, 42, 1, ?, ?, ?, ?, 601, 702, 2, 'reported', ?, ?, 2, 1)",
                   (UUID(int=0xC3), gateway, sim, UUID(int=0xC3), ago(5), now))


def postgres_fixture(password, credentials, tls_dir=None):
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    import uvicorn
    from goipcontrol.app import create_app
    from goipcontrol.database import Connection, migrate
    from goipcontrol.settings import Settings

    database_url = os.environ['GOIP_TEST_DATABASE_URL']
    schema = 'ui_' + secrets.token_hex(12)
    with psycopg.connect(database_url, autocommit=True) as db:
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
    settings = Settings(database_url=make_conninfo(database_url, options='-c search_path='+schema),
                        secure_cookie=tls_dir is not None, gateway_wrapping_key=secrets.token_hex(32),
                        softsim_wrapping_key=secrets.token_hex(32))
    try:
        migrate(settings)
        with Connection(settings) as connection:
            owner = add_user(connection, 'englishqa', password, 'admin')
        seed_network_fixture(settings, {'id':owner,'username':'englishqa','role':'admin'})
        seed_node_link_fixture(settings)
        tls = {}
        if tls_dir is not None:
            cert, key = tls_dir / 'tls.crt', tls_dir / 'tls.key'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                            '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
            tls = {'ssl_certfile': str(cert), 'ssl_keyfile': str(key)}
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            config = uvicorn.Config(create_app(settings), access_log=False, log_level='warning', **tls)
            credentials(listener.getsockname()[1], 'https' if tls else 'http')
            uvicorn.Server(config).run(sockets=[listener])
    finally:
        with psycopg.connect(database_url, autocommit=True) as db:
            db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--state', required=True)
    parser.add_argument('--backend', choices=('sqlite', 'postgres'), default='sqlite')
    parser.add_argument('--https', action='store_true')
    args = parser.parse_args()
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    password = secrets.token_urlsafe(24)
    credentials = partial(write_credentials, state, password)
    if args.backend == 'postgres':
        postgres_fixture(password, credentials, state if args.https else None)
    else:
        sqlite_fixture(state, password, credentials)

if __name__ == '__main__':
    main()
