"""PostgreSQL adapter for the small SQL subset shared by the course application."""
import sqlite3

import psycopg
from psycopg.pq import TransactionStatus


class Row(dict):
    def __getitem__(self, item):
        return tuple(self.values())[item] if type(item) is int else super().__getitem__(item)


def row_factory(cursor):
    names = [column.name for column in cursor.description] if cursor.description else []
    return lambda values: Row(zip(names, values))


def sql_text(sql):
    # Statements come exclusively from source code. Values stay separately bound.
    sql = sql.replace("?", "%s")
    sql = sql.replace("min(hits + 1, %s)", "LEAST(rate_limits.hits + 1, %s)")
    sql = sql.replace("p.name COLLATE NOCASE", "lower(p.name)")
    if sql.startswith("INSERT OR IGNORE INTO "):
        sql = sql.replace("INSERT OR IGNORE INTO ", "INSERT INTO ", 1) + " ON CONFLICT DO NOTHING"
    return sql


class Connection:
    postgres = True

    def __init__(self, dsn):
        self.raw = psycopg.connect(dsn, autocommit=True, row_factory=row_factory,
                                   connect_timeout=5, options="-c statement_timeout=12000 -c lock_timeout=12000 -c search_path=public")

    def execute(self, sql, parameters=()):
        statement = sql_text(sql)
        # SQLite lets the registration flow recover after a unique constraint failure.
        # A PG savepoint gives that same behavior without leaving its transaction aborted.
        recover = statement.startswith("INSERT INTO users(") and self.raw.info.transaction_status == TransactionStatus.INTRANS
        if recover:
            self.raw.execute("SAVEPOINT registration")
        try:
            result = self.raw.execute(statement, parameters)
            if recover:
                self.raw.execute("RELEASE SAVEPOINT registration")
            return result
        except psycopg.IntegrityError as error:
            if recover:
                self.raw.execute("ROLLBACK TO SAVEPOINT registration")
                self.raw.execute("RELEASE SAVEPOINT registration")
            raise sqlite3.IntegrityError("Constraint rejected") from error

    def executemany(self, sql, values):
        cursor = self.raw.cursor()
        cursor.executemany(sql_text(sql), values)
        return cursor

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()

    def close(self):
        self.raw.close()
