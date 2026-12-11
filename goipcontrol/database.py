from contextlib import contextmanager
from dataclasses import dataclass
from importlib.resources import files

import psycopg
from psycopg.rows import dict_row

from .settings import Settings


class SchemaError(RuntimeError):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    filename: str


MIGRATIONS = (
    Migration(1, '001_initial.sql'),
    Migration(2, '002_session_indexes.sql'),
    Migration(3, '003_inventory_jobs.sql'),
    Migration(4, '004_sms_ussd_lab.sql'),
    Migration(5, '005_remote_lab.sql'),
    Migration(6, '006_network_observations.sql'),
    Migration(7, '007_sim_control_lab.sql'),
    Migration(8, '008_simbank_lab.sql'),
    Migration(9, '009_pcsc_agent.sql'),
    Migration(10, '010_softsim.sql'),
    Migration(11, '011_subscription_activity.sql'),
    Migration(12, '012_free_call_destinations.sql'),
    Migration(13, '013_manual_roaming_call_numbers.sql'),
    Migration(14, '014_noc_summary.sql'),
    Migration(15, '015_external_integrations.sql'),
    Migration(16, '016_gateway_registration.sql'),
    Migration(17, '017_remote_sim_registration.sql'),
    Migration(18, '018_device_setup.sql'),
    Migration(19, '019_optional_device_source.sql'),
    Migration(20, '020_optional_provision_address.sql'),
    Migration(21, '021_device_connections.sql'),
    Migration(22, '022_native_sms_jobs.sql'),
    Migration(23, '023_native_remote_web.sql'),
    Migration(24, '024_simbank_observations.sql'),
    Migration(25, '025_simbank_discovery.sql'),
    Migration(26, '026_sim_identity.sql'),
    Migration(27, '027_device_identity.sql'),
    Migration(28, '028_native_sim_routes.sql'),
    Migration(29, '029_enrolled_sim_profile.sql'),
    Migration(30, '030_line_modem_reports.sql'),
    Migration(31, '031_radmin_connection.sql'),
    Migration(32, '032_softsim_inventory.sql'),
    Migration(33, '033_ghsfvt_softsim_bench.sql'),
    Migration(34, '034_gateway_line_status.sql'),
    Migration(35, '035_native_goip1_sms.sql'),
    Migration(36, '036_remote_sim_tcp_line.sql'),
    Migration(37, '037_sim_bank_card_dispatch.sql'),
    Migration(38, '038_native_sim_atr.sql'),
    Migration(39, '039_native_dial.sql'),
    Migration(40, '040_gateway_messaging.sql'),
    Migration(41, '041_card_diagnostics.sql'),
    Migration(42, '042_softsim_smsc.sql'),
    Migration(43, '043_softsim_startup_recovery.sql'),
    Migration(44, '044_node_link.sql'),
    Migration(45, '045_node_authority.sql'),
    Migration(46, '046_node_link_transit.sql'),
    Migration(47, '047_node_link_rtt_limit.sql'),
    Migration(48, '048_node_link_wireguard.sql'),
    Migration(49, '049_node_link_transit_selection.sql'),
    Migration(50, '050_node_link_wireguard_rotation.sql'),
    Migration(51, '051_node_link_legs.sql'),
    Migration(52, '052_node_link_leg_join.sql'),
)
CURRENT_VERSION = MIGRATIONS[-1].version
WRITE_LOCK = 572019571
CONNECTION_OPTIONS = {'autocommit': True, 'connect_timeout': 3, 'row_factory': dict_row}


class Connection:
    backend_name = 'PostgreSQL'
    group_scopes = True
    list_order = '_row_order'
    integrity_error = psycopg.IntegrityError

    def __init__(self, settings: Settings, *, pool=None):
        self.pool = pool
        self.raw = (pool.getconn(timeout=3) if pool is not None else
                    psycopg.connect(settings.database_url.get_secret_value(), **CONNECTION_OPTIONS))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.pool is None:
            self.raw.close()
        else:
            self.pool.putconn(self.raw)

    def execute(self, statement, parameters=()):
        # Shared portal statements use qmark placeholders. Values stay bound.
        if parameters:
            return self.raw.execute(statement.replace('?', '%s'), parameters)
        return self.raw.execute(statement)

    def begin_write(self):
        # Serialize portal writes and worker state transitions.
        self.execute('BEGIN')
        try:
            self.execute('SELECT pg_advisory_xact_lock(?)', (WRITE_LOCK,))
        except Exception:
            self.execute('ROLLBACK')
            raise

    @contextmanager
    def write_transaction(self):
        with self.raw.transaction():
            self.execute('SELECT pg_advisory_xact_lock(?)', (WRITE_LOCK,))
            yield self


def schema_versions(db: Connection) -> list[int]:
    exists = db.execute("SELECT to_regclass('schema_version') AS name").fetchone()
    if exists['name'] is None:
        return []
    return [row['version'] for row in db.execute('SELECT version FROM schema_version ORDER BY version')]


def require_current_schema(db: Connection):
    if schema_versions(db) != [migration.version for migration in MIGRATIONS]:
        raise SchemaError('Apply the current database migrations')


def migrate(settings: Settings, target: int = CURRENT_VERSION):
    if target not in {migration.version for migration in MIGRATIONS}:
        raise SchemaError('Unknown migration target')
    with Connection(settings) as db, db.raw.transaction():
        db.execute('SELECT pg_advisory_xact_lock(?)', (WRITE_LOCK,))
        versions = schema_versions(db)
        expected = [migration.version for migration in MIGRATIONS if migration.version <= target]
        if versions != expected[:len(versions)]:
            raise SchemaError('Unsupported migration history or downgrade')
        for migration in MIGRATIONS[len(versions):len(expected)]:
            sql = files('goipcontrol').joinpath('migrations', migration.filename).read_text(encoding='utf-8')
            db.execute(sql)
            db.execute('INSERT INTO schema_version(version) VALUES(?)', (migration.version,))
        if target >= 32 and settings.softsim_wrapping_key is not None:
            from .softsim_secrets import backfill_identities
            backfill_identities(db, settings)
