import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, g


def connect(path):
    if str(path).startswith(("postgresql://", "postgres://")):
        from .postgres import Connection
        return Connection(str(path))
    db = sqlite3.connect(path, timeout=12, isolation_level=None)
    db.row_factory = sqlite3.Row
    # Enforce relationships and restrict functions supplied by the database schema.
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA trusted_schema = OFF")
    return db


def initialize(path, schema):
    db = connect(path)
    try:
        if getattr(db, "postgres", False):
            # Runtime identities have no DDL rights. The offline migrator owns schema setup.
            table = "charges" if schema == "gateway.sql" else "users"
            db.execute(f"SELECT 1 FROM {table} LIMIT 1")
            return
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(Path(__file__).with_name(schema).read_text(encoding="utf-8"))
    finally:
        db.close()


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def transaction(db, write=False):
    # Lock writers before they check stock, coupon usage or order state.
    if getattr(db, "postgres", False):
        db.execute("BEGIN")
        if write:
            # Serialize check-and-write flows just as BEGIN IMMEDIATE does in the SQLite demo.
            db.execute("SELECT pg_advisory_xact_lock(5032026)")
    else:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise

