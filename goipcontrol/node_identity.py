"""Stable node identity and persisted Node Link epochs (NL-19)."""

from uuid import UUID


MAX_EPOCH = 0xFFFFFFFF


class EpochExhausted(RuntimeError):
    pass


def node_id(db) -> UUID:
    """Return the node UUID, creating it once. Concurrent first calls agree on one value."""
    db.execute('INSERT INTO node_identity(singleton) VALUES (TRUE) ON CONFLICT (singleton) DO NOTHING')
    return db.execute('SELECT node_id FROM node_identity').fetchone()['node_id']


def start_epoch(settings, worker, *, connect):
    """Commit a new epoch before the caller accepts or dials any Node Link channel.

    The identity column only grows, so a restarted process never reuses an epoch
    that a late envelope from its previous run could carry.
    """
    if not isinstance(worker, str) or not 1 <= len(worker) <= 128:
        raise ValueError('Invalid Node Link worker name')
    with connect(settings) as db, db.write_transaction():
        identity = node_id(db)
        try:
            row = db.execute('INSERT INTO node_link_epochs(node_id, worker) VALUES (?, ?) RETURNING epoch',
                             (identity, worker)).fetchone()
        except db.integrity_error as error:
            raise EpochExhausted('The Node Link epoch range is exhausted') from error
    return identity, row['epoch']
