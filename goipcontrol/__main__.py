import argparse
import getpass
import json
import logging
import os
from pathlib import Path
import sqlite3

import psycopg
from pydantic import ValidationError

from portal.db import add_user, uid

from .activity import Scheduler
from .database import Connection, SchemaError, migrate, require_current_schema
from .device_setup import PORT as PROVISION_PORT
from .jobs import JobQueue, QueueError
from .integrations import Worker
from .legacy_import import LegacyImportError, import_sqlite
from .node_authority import AuthorityError as NodeAuthorityError
from . import postgres_backup
from .settings import Settings


TIMERS = ('ping_interval', 'silence_limit', 'hello_timeout', 'redial')


def authority_option(value, option):
    """`ADDRESS:PORT` of the Node Link authority as `(address, port)`."""
    from ipaddress import IPv4Address

    host, colon, port = value.rpartition(':')
    if not colon or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError(f'{option} is ADDRESS:PORT')
    return str(IPv4Address(host)), int(port)


def check_node_options(interval, wireguard_peers, interval_option):
    if not interval > 0:
        raise ValueError(f'{interval_option} must be positive')
    if wireguard_peers is not None and not os.path.isabs(wireguard_peers):
        raise ValueError('--wireguard-peers needs an absolute file path')


def main():
    parser = argparse.ArgumentParser(description='GoIP Control PostgreSQL administration')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('migrate', help='Apply database migrations')
    admin = commands.add_parser('init-admin', help='Create an administrator')
    admin.add_argument('username')
    legacy = commands.add_parser('import-sqlite', help='Import a validated SQLite backup into an empty database')
    legacy.add_argument('path', type=Path)
    enqueue = commands.add_parser('queue-simulation', help='Select a pending job for synthetic execution')
    enqueue.add_argument('job_id')
    commands.add_parser('run-simulation', help='Recover expired attempts and execute one synthetic job')
    commands.add_parser('subscription-tick', help='Plan due balance and activity jobs without transmitting')
    commands.add_parser('integration-tick', help='Send one due notification to a configured destination')
    commands.add_parser('prune-device-connections', help='Remove device connection events older than seven days, Node Link leg records that ended more than 30 days ago, and the Node Link authority\'s generations and leg reports that ended more than 30 days ago')
    commands.add_parser('sync-pptp-accounts', help='Update native PPTP accounts from device inventory')
    server = commands.add_parser('serve', help='Run the ASGI portal with redacted access logs')
    server.add_argument('--host', default='127.0.0.1')
    server.add_argument('--port', type=int, default=8080)
    listener = commands.add_parser('gateway-listen', help='Accept native gateway registration')
    listener.add_argument('--host')
    source_help = 'Comma-separated list of admitted source IPv4 addresses or CIDR networks'
    listener.add_argument('--allow-network', help=source_help)
    listener.add_argument('--sms-port', type=int, default=44444)
    listener.add_argument('--radmin-port', type=int, default=1920)
    sim_listener = commands.add_parser('remote-sim-listen', help='Accept native Remote SIM registration')
    sim_listener.add_argument('--host')
    sim_listener.add_argument('--allow-network', help=source_help)
    sim_listener.add_argument('--node-address',
                              help="Also run this server's Node Link node on this tunnel address (IPv4): its bank "
                                   'slots serve the card legs of routes that other nodes own')
    sim_listener.add_argument('--node-listen', type=int, default=7400, help='The Node Link listen port')
    sim_listener.add_argument('--node-authority', help="The authority's tunnel address and port, ADDRESS:PORT")
    sim_listener.add_argument('--node-interval', type=float, default=30.0,
                              help='Seconds between heartbeats and refreshes of the grant keys and the peers')
    sim_listener.add_argument('--wireguard-peers',
                              help='The file to write the WireGuard peers of the peer list to, for opengoip-wg apply')
    for timer in ('ping-interval', 'silence-limit', 'hello-timeout', 'redial'):
        sim_listener.add_argument(f'--node-{timer}', type=float, help='Channel timer in seconds')
    provision = commands.add_parser('provision-listen', help='Serve Auto-provision profiles on the device network')
    provision.add_argument('--host')
    provision.add_argument('--allow-network', help=source_help)
    backup = commands.add_parser('postgres-backup', help='Create, verify, or restore a PostgreSQL backup bundle')
    backup.add_argument('action', choices=('create','verify','restore'))
    backup.add_argument('directory', type=Path)
    authority = commands.add_parser('node-authority', help='Serve the Node Link control plane on the tunnel address')
    authority.add_argument('--host', required=True, help='The authority tunnel address (IPv4)')
    authority.add_argument('--port', type=int, default=7401)
    enroll = commands.add_parser('node-enroll', help='Enroll a Node Link node with its tunnel address')
    enroll.add_argument('node')
    enroll.add_argument('tunnel_address')
    enroll.add_argument('--wg-public-key', help="The node's WireGuard public key, as `wg pubkey` prints it")
    enroll.add_argument('--wg-endpoint', help="The node's underlay host:port, for a node that others reach directly")
    wg_key = commands.add_parser('node-wg-key-switch',
                                 help="Schedule a node's switch to its next WireGuard key, or cancel one")
    wg_key.add_argument('node')
    switch = wg_key.add_mutually_exclusive_group(required=True)
    switch.add_argument('--wg-public-key', help="The node's next WireGuard public key, as `wg pubkey` prints it")
    switch.add_argument('--cancel', action='store_true', help='Cancel the pending switch')
    wg_key.add_argument('--switch-at', type=int,
                        help='The switch time in Unix seconds, 300 s to 30 days ahead; 600 s ahead without it')
    wg_peers = commands.add_parser('node-wg-peers',
                                   help="Write the authority host's WireGuard peers: one per enrolled node with a key")
    wg_peers.add_argument('--output', help='The file to replace; standard output without it')
    binding = commands.add_parser('node-binding-add', help='Create a cross-site binding; prints its route id')
    binding.add_argument('name')
    binding.add_argument('--gateway-node', required=True)
    binding.add_argument('--line-wire', type=int, required=True)
    binding.add_argument('--sim-node', required=True)
    binding.add_argument('--bank-wire', type=int, required=True)
    binding.add_argument('--ghsfvt-long', action='store_true')
    binding.add_argument('--require-bank-atr', action='store_true')
    binding.add_argument('--transit-node', action='append', default=[],
                         help='A public node that may carry the routes of two NAT nodes; repeat it to list '
                              'candidates in order, and each OPEN gets the one with the lowest reported RTT')
    binding.add_argument('--rtt-limit-ms', type=int, help='The highest path RTT of the card leg, 1 to 2000 ms')
    route_legs = commands.add_parser('node-route-legs',
                                     help="Print a binding's generations joined with both ends' leg records as JSON")
    route_legs.add_argument('route_id', type=int)
    route_legs.add_argument('--limit', type=int, default=20, help='The newest generations to print, 1 to 100')
    release = commands.add_parser('node-binding-release', help='Release a cross-site binding')
    release.add_argument('route_id', type=int)
    key = commands.add_parser('node-grant-key', help='Add an Ed25519 grant key; prints its key id')
    key.add_argument('--starts-in-days', type=float, default=0.0)
    key.add_argument('--days', type=float, default=90.0)
    revoke = commands.add_parser('node-grant-key-revoke', help='Revoke a grant key')
    revoke.add_argument('key_id')
    transit = commands.add_parser('node-transit',
                                  help='Run this node as a Node Link transit node on its tunnel address')
    transit.add_argument('--address', required=True, help="This node's tunnel address (IPv4)")
    transit.add_argument('--listen', type=int, default=7400, help='The Node Link listen port')
    transit.add_argument('--authority', required=True, help="The authority's tunnel address and port, ADDRESS:PORT")
    transit.add_argument('--interval', type=float, default=30.0,
                         help='Seconds between heartbeats and refreshes of the grant keys and the peers')
    transit.add_argument('--wireguard-peers',
                         help='The file to write the WireGuard peers of the peer list to, for opengoip-wg apply')
    for timer in ('ping-interval', 'silence-limit', 'hello-timeout', 'redial'):
        transit.add_argument(f'--{timer}', type=float, help='Channel timer in seconds')
    args = parser.parse_args()
    try:
        if args.command == 'postgres-backup' and args.action == 'verify':
            print(json.dumps(postgres_backup.verify(args.directory)))
            return
        settings = Settings(_secrets_dir=os.environ.get('GOIP_SECRETS_DIR'))
        if args.command in ('gateway-listen', 'remote-sim-listen', 'provision-listen'):
            args.host = args.host or settings.server_ipv4 or '127.0.0.1'
            args.allow_network = args.allow_network or ('0.0.0.0/0' if settings.server_ipv4 else '127.0.0.0/8')
        if args.command == 'migrate':
            migrate(settings)
            print('Database migrations are current.')
        elif args.command == 'init-admin':
            password = getpass.getpass('New password (minimum 12 characters): ')
            with Connection(settings) as db, db.write_transaction():
                require_current_schema(db)
                add_user(db, args.username, password, 'admin')
            print('Administrator created.')
        elif args.command == 'import-sqlite':
            print(json.dumps(import_sqlite(args.path, settings), sort_keys=True))
        elif args.command == 'queue-simulation':
            JobQueue(settings).queue_simulation(args.job_id)
            print('Job queued for synthetic execution.')
        elif args.command == 'subscription-tick':
            with Connection(settings) as db:
                require_current_schema(db)
            print(json.dumps({'created': len(Scheduler(settings).tick())}))
        elif args.command == 'integration-tick':
            with Connection(settings) as db:
                require_current_schema(db)
            print(json.dumps({'attempted': Worker(settings).tick()}))
        elif args.command == 'postgres-backup':
            action = postgres_backup.create if args.action == 'create' else postgres_backup.restore
            print(json.dumps(action(settings, args.directory)))
        elif args.command == 'prune-device-connections':
            from .device_connections import prune
            from .node_authority import prune_legs as prune_reports
            from .node_legs import prune as prune_legs

            prune(settings)
            prune_legs(settings)
            prune_reports(settings)
        elif args.command == 'sync-pptp-accounts':
            from portal.resources import APIError
            from .pptp_api import synchronize

            try:
                synchronize(settings)
            except (APIError, OSError, ValueError):
                parser.exit(1, 'PPTP account synchronization failed. Check the management socket and RADMIN credentials.\n')
        elif args.command == 'gateway-listen':
            import asyncio
            from .gateway_listener import listen

            if settings.gateway_wrapping_key is None:
                raise ValueError('Set GOIP_GATEWAY_WRAPPING_KEY before starting the gateway listener.')
            logging.basicConfig(format='%(message)s', level=logging.INFO)
            asyncio.run(listen(settings, args.host, args.sms_port, args.radmin_port, args.allow_network))
        elif args.command == 'remote-sim-listen':
            import asyncio
            from .remote_sim_listener import listen

            if settings.gateway_wrapping_key is None:
                raise ValueError('Set GOIP_GATEWAY_WRAPPING_KEY before starting the Remote SIM listener.')
            logging.basicConfig(format='%(message)s', level=logging.INFO)
            node = None
            if args.node_address is not None or args.node_authority is not None:
                from ipaddress import IPv4Address
                from .node_card import NodeOptions
                from .node_identity import start_epoch

                if args.node_address is None or args.node_authority is None:
                    raise ValueError('--node-address and --node-authority go together')
                node_address = IPv4Address(args.node_address)
                authority_address = authority_option(args.node_authority, '--node-authority')
                check_node_options(args.node_interval, args.wireguard_peers, '--node-interval')
                timers = {name: getattr(args, 'node_' + name) for name in TIMERS
                          if getattr(args, 'node_' + name) is not None}
                # The epoch is committed before any channel is accepted or dialled (NL-19).
                node_uuid, epoch = start_epoch(settings, 'remote-sim-listen', connect=Connection)
                node = NodeOptions(node_uuid, epoch, node_address, authority_address,
                                   args.node_listen, args.node_interval, args.wireguard_peers, timers)
            elif args.wireguard_peers is not None:
                raise ValueError('--wireguard-peers needs the Node Link node (--node-address)')
            try:
                asyncio.run(listen(settings, args.host, args.allow_network, node))
            except OSError as error:
                if node is None:
                    raise
                raise ValueError(f'Remote SIM listener with Node Link on {args.node_address}:{args.node_listen}: '
                                 f'{error.strerror}') from None
        elif args.command == 'provision-listen':
            from uvicorn import run
            from .provision_listener import create_app

            if settings.gateway_wrapping_key is None:
                raise ValueError('Set GOIP_GATEWAY_WRAPPING_KEY before starting the Auto-provision listener.')
            run(create_app(settings, args.allow_network), host=args.host, port=PROVISION_PORT,
                access_log=False, proxy_headers=False, limit_concurrency=64)
        elif args.command == 'node-authority':
            from ipaddress import IPv4Address
            from uvicorn import run
            from .node_authority import application

            if settings.node_authority_wrapping_key is None:
                raise ValueError('Set GOIP_NODE_AUTHORITY_WRAPPING_KEY before starting the Node Link authority.')
            logging.basicConfig(format='%(message)s', level=logging.INFO)
            run(application(settings), host=str(IPv4Address(args.host)), port=args.port, access_log=False,
                proxy_headers=False, limit_concurrency=64)
        elif args.command == 'node-transit':
            import asyncio
            from ipaddress import IPv4Address
            from .node_identity import start_epoch
            from .node_transit import serve

            authority_address = authority_option(args.authority, '--authority')
            timers = {name: getattr(args, name) for name in TIMERS if getattr(args, name) is not None}
            check_node_options(args.interval, args.wireguard_peers, '--interval')
            with Connection(settings) as db:
                require_current_schema(db)
            # The epoch is committed before any channel is accepted or dialled (NL-19).
            node, epoch = start_epoch(settings, 'node-transit', connect=Connection)
            try:
                asyncio.run(serve(node, epoch, IPv4Address(args.address), args.listen, authority_address,
                                  interval=args.interval, wireguard_peers=args.wireguard_peers, **timers))
            except OSError as error:
                raise ValueError(f'Node Link channels on {args.address}:{args.listen}: {error.strerror}') from None
        elif args.command.startswith('node-'):
            import time
            from . import node_authority as authority

            with Connection(settings) as db:
                require_current_schema(db)
                if args.command == 'node-enroll':
                    print(authority.enroll(db, args.node, args.tunnel_address, wg_public_key=args.wg_public_key,
                                           wg_endpoint=args.wg_endpoint))
                elif args.command == 'node-wg-key-switch':
                    now = int(time.time())
                    if args.cancel:
                        if args.switch_at is not None:
                            raise ValueError('--switch-at goes with --wg-public-key')
                        authority.cancel_key_switch(db, args.node, now)
                        print(f'The key switch of node {args.node} is cancelled.')
                    else:
                        switch_at = authority.schedule_key_switch(
                            db, args.node, args.wg_public_key,
                            now + 600 if args.switch_at is None else args.switch_at, now)
                        print(f'Node {args.node} switches to {args.wg_public_key} at {switch_at} '
                              f'({authority.moment(switch_at).isoformat()}).')
                elif args.command == 'node-wg-peers':
                    from goipcore.node_wireguard import write_peers
                    text, count = authority.wireguard_peers(db, time.time())
                    if args.output is None:
                        print(text, end='')
                    else:
                        try:
                            written = write_peers(args.output, text)
                        except OSError as error:
                            raise ValueError(f'{args.output}: {error.strerror}') from None
                        print(f'{count} WireGuard peers {"written to" if written else "unchanged in"} {args.output}.')
                elif args.command == 'node-binding-add':
                    print(authority.add_binding(db, name=args.name, gateway_node=args.gateway_node,
                                                gateway_wire_id=args.line_wire, sim_node=args.sim_node,
                                                sim_wire_id=args.bank_wire, ghsfvt_long=args.ghsfvt_long,
                                                require_bank_atr=args.require_bank_atr,
                                                transit_nodes=args.transit_node,
                                                rtt_limit_ms=args.rtt_limit_ms))
                elif args.command == 'node-route-legs':
                    if not 1 <= args.limit <= authority.LEG_JOIN_LIMIT:
                        raise ValueError(f'--limit is 1 to {authority.LEG_JOIN_LIMIT}')
                    print(json.dumps(authority.route_legs(db, args.route_id, limit=args.limit), indent=2))
                elif args.command == 'node-binding-release':
                    authority.release_binding(db, args.route_id)
                    print('Binding released.')
                elif args.command == 'node-grant-key':
                    start = int(time.time() + args.starts_in_days * 86400)
                    print(authority.add_key(db, settings, not_before=start,
                                            not_after=start + int(args.days * 86400)).hex())
                else:
                    authority.revoke_key(db, bytes.fromhex(args.key_id))
                    print('Grant key revoked.')
        elif args.command == 'serve':
            from uvicorn import run
            from .app import create_app

            logging.basicConfig(format='%(message)s', level=logging.INFO)
            run(create_app(settings), host=args.host, port=args.port, access_log=False,
                forwarded_allow_ips=os.environ.get('FORWARDED_ALLOW_IPS','127.0.0.1'))
        else:
            queue = JobQueue(settings)
            recovered = queue.recover()
            lease = queue.claim('simulation-' + uid())
            outcome = None
            if lease is not None:
                outcome = queue.finish(lease, 'simulated') if queue.start(lease) else 'failed'
            print(json.dumps({'recovered': recovered, 'job_id': lease.job_id if lease else None, 'outcome': outcome}))
    except ValidationError:
        parser.exit(1, 'Check the GOIP_DATABASE_URL and GOIP_SECURE_COOKIE settings.\n')
    except NodeAuthorityError as error:
        parser.exit(1, f'{error.message}\n')
    except (SchemaError, LegacyImportError, QueueError, postgres_backup.BackupError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    except (psycopg.Error, sqlite3.Error, OSError):
        parser.exit(1, 'Database operation failed. Check connectivity, permissions, and data constraints.\n')


if __name__ == '__main__':
    main()
