"""Durable local human-review inbox. Review never executes a tool.

python -m review_queue list
python -m review_queue resolve ID --decision reviewed --note "Resubmit during business hours"
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import uuid


def connect():
    path = Path(os.environ.get('REVIEW_QUEUE_PATH', 'data/review_queue.sqlite3'))
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('''CREATE TABLE IF NOT EXISTS review_items (
        id TEXT PRIMARY KEY, session_id TEXT NOT NULL, turn_index INTEGER NOT NULL,
        payload TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL,
        note TEXT, resolved_at TEXT)''')
    return db


def enqueue(record, reason):
    payload = json.dumps({'agent': record.agent_role, 'tool': record.tool_name,
                          'arguments': record.args_raw, 'sim_hour': record.sim_hour,
                          'delegation_source': record.delegation_source, 'reason': reason}, sort_keys=True)
    identity = str(uuid.uuid5(uuid.NAMESPACE_URL, f'{record.session_id}:{record.turn_index}'))
    db = connect()
    try:
        with db:
            db.execute('INSERT OR IGNORE INTO review_items VALUES (?,?,?,?,?,?,?,?)',
                       (identity, record.session_id, record.turn_index, payload,
                        datetime.now(timezone.utc).isoformat(), 'pending', None, None))
            saved = db.execute('SELECT payload FROM review_items WHERE id=?', (identity,)).fetchone()
            if saved['payload'] != payload:
                raise ValueError('Review identity reused with different arguments')
        return identity
    finally:
        db.close()


def list_items():
    db = connect()
    try:
        return [{**dict(row), 'payload': json.loads(row['payload'])}
                for row in db.execute('SELECT * FROM review_items ORDER BY created_at DESC')]
    finally:
        db.close()


def resolve(identity, decision, note):
    if decision not in {'reviewed', 'rejected'} or not note.strip():
        raise ValueError('Decision must be reviewed/rejected and include a note')
    db = connect()
    try:
        with db:
            result = db.execute('UPDATE review_items SET status=?,note=?,resolved_at=? WHERE id=? AND status=?',
                (decision, note, datetime.now(timezone.utc).isoformat(), identity, 'pending'))
            if result.rowcount != 1:
                raise ValueError('Item does not exist or is already resolved')
    finally:
        db.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list')
    action = sub.add_parser('resolve')
    action.add_argument('id')
    action.add_argument('--decision', choices=['reviewed', 'rejected'], required=True)
    action.add_argument('--note', required=True)
    args = parser.parse_args()
    if args.command == 'resolve':
        resolve(args.id, args.decision, args.note)
    print(json.dumps(list_items(), indent=2))
