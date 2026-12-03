"""One-time PostgreSQL migration. Uses an operator credential, never the runtime role."""
import argparse
from getpass import getpass
from pathlib import Path
import secrets
from urllib.parse import quote

import psycopg
from psycopg import sql

from market.db import connect
from market.nginx import runtime_lock
from market.secret_store import write_protected

GRANTS = {
    "users": "SELECT,INSERT,UPDATE", "sessions": "SELECT,INSERT,DELETE",
    "mfa_credentials": "SELECT,INSERT,UPDATE", "mfa_recovery": "SELECT,INSERT,DELETE",
    "mfa_sessions": "SELECT,INSERT,DELETE",
    "mfa_pending": "SELECT,INSERT,UPDATE,DELETE", "rate_limits": "SELECT,INSERT,UPDATE,DELETE",
    "mfa_enrollment_tickets": "SELECT,DELETE", "mfa_enrollment_grants": "SELECT,INSERT,DELETE",
    "products": "SELECT,INSERT,UPDATE", "product_photos": "SELECT,INSERT,UPDATE,DELETE",
    "coupons": "SELECT,INSERT,UPDATE", "orders": "SELECT,INSERT,UPDATE",
    "order_items": "SELECT,INSERT", "coupon_redemptions": "SELECT,INSERT",
    "payments": "SELECT,INSERT", "seed_metadata": "SELECT",
    "key_state": "SELECT",
    "audit_outbox": "SELECT,INSERT,DELETE",
}
TABLES = ["users", "sessions", "mfa_credentials", "mfa_sessions", "mfa_recovery", "mfa_pending", "mfa_enrollment_tickets", "mfa_enrollment_grants", "rate_limits", "products",
          "product_photos", "seed_metadata", "coupons", "orders", "order_items", "coupon_redemptions", "payments", "audit_outbox"]


def migrate(root, port, admin_password, *, sslmode="verify-full"):
    ca = quote(str((root / "certificates" / "postgres.pem").resolve()), safe="")
    options = f"sslmode={sslmode}" + (f"&sslrootcert={ca}" if sslmode == "verify-full" else "")
    admin_dsn = f"postgresql://postgres:{quote(admin_password, safe='')}@127.0.0.1:{port}/postgres?{options}"
    passwords = {role: secrets.token_urlsafe(40) for role in ("market_app", "market_gateway", "market_catalog")}
    admin = psycopg.connect(admin_dsn, autocommit=True)
    try:
        for owner in ("market_owner", "gateway_owner"):
            admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(owner)))
        for role, password in passwords.items():
            # psycopg.sql.Literal quotes generated secrets without shell or SQL interpolation.
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(password)))
        for database, owner in (("marketplace", "market_owner"), ("market_gateway", "gateway_owner")):
            admin.execute(sql.SQL("CREATE DATABASE {} OWNER {} TEMPLATE template0 ENCODING 'UTF8'").format(
                sql.Identifier(database), sql.Identifier(owner)))
            admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
            permitted = ["market_app", "market_catalog"] if database == "marketplace" else ["market_gateway"]
            for role in permitted:
                admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), sql.Identifier(role)))
            dsn = admin_dsn.replace("/postgres?", "/" + database + "?")
            with psycopg.connect(dsn, autocommit=False) as db:
                db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
                db.execute(sql.SQL("ALTER SCHEMA public OWNER TO {}").format(sql.Identifier(owner)))
                db.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(owner)))
                schema = (root.parent / "market" / ("market.sql" if database == "marketplace" else "gateway.sql"))
                if not schema.exists():
                    schema = Path(__file__).parent / "market" / schema.name
                body = schema.read_text(encoding="utf-8").replace("BLOB", "BYTEA").replace("INTEGER", "BIGINT")
                db.execute(body)
                source = root / "data" / ("marketplace.db" if database == "marketplace" else "gateway.db")
                if source.exists():
                    old = connect(source)
                    try:
                        for table in TABLES if database == "marketplace" else ["charges", "audit_outbox"]:
                            rows = old.execute(f"SELECT * FROM {table}").fetchall()
                            if rows:
                                columns = list(rows[0].keys())
                                statement = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(sql.Identifier(table),
                                    sql.SQL(",").join(map(sql.Identifier, columns)), sql.SQL(",").join(sql.Placeholder() for _ in columns))
                                cursor = db.cursor()
                                cursor.executemany(statement, [tuple(row) for row in rows])
                        if database == "marketplace":
                            state = old.execute("SELECT version FROM key_state WHERE name='lookup'").fetchone()
                            db.execute("UPDATE key_state SET version=%s WHERE name='lookup'", (state[0],))
                    finally:
                        old.close()
                for role in permitted:
                    db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
                if database == "marketplace":
                    for table, permissions in GRANTS.items():
                        db.execute(sql.SQL("GRANT " + permissions + " ON {} TO market_app").format(sql.Identifier(table)))
                    db.execute("CREATE VIEW catalog_public WITH (security_barrier=true) AS "
                               "SELECT p.id,p.name,p.description,p.price_cents,p.stock,u.store_name, "
                               "CASE WHEN EXISTS(SELECT 1 FROM product_photos ph WHERE ph.product_id=p.id) "
                               "THEN '/api/v1/products/' || p.id || '/photo' END AS photo_url "
                               "FROM products p JOIN users u ON p.seller_id=u.id WHERE p.status='Published' AND u.suspended=0")
                    db.execute("GRANT SELECT ON catalog_public TO market_catalog")
                else:
                    db.execute("GRANT SELECT,INSERT ON charges TO market_gateway")
                    db.execute("GRANT SELECT,INSERT,DELETE ON audit_outbox TO market_gateway")
                db.execute("RESET ROLE")
        for role, filename, database in (("market_app", "marketplace_database", "marketplace"),
                                          ("market_gateway", "gateway_database", "market_gateway"),
                                          ("market_catalog", "catalog_database", "marketplace")):
            dsn = f"postgresql://{role}:{passwords[role]}@127.0.0.1:{port}/{database}?{options}"
            # Test the actual login before switching the runtime configuration.
            with psycopg.connect(dsn) as probe:
                probe.execute("SELECT 1")
            write_protected(root / "secrets" / (filename + ".dpapi"), dsn.encode(), filename)
    finally:
        admin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path(__file__).parent / "runtime")
    parser.add_argument("--port", type=int, default=5433)
    args = parser.parse_args()
    with runtime_lock(args.runtime):
        migrate(args.runtime, args.port, getpass("PostgreSQL migration administrator password: "))
    print("Migration complete. Runtime roles have no schema, role-management or server-file privileges.")


if __name__ == "__main__":
    main()
