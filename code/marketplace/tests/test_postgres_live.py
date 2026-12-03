"""Real PostgreSQL role and API tests. setup-postgres.ps1 supplies verified binaries."""
import importlib.util
from pathlib import Path
import secrets
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from urllib.parse import quote

import psycopg
import pytest

from conftest import get_csrf, http
from market.app import create_app
from market.crypto import email_key
from market.gateway import create_gateway
from market.local import load_secret, prepare_certificate, private_write
from seed import seed
from market.db import connect
from test_checkout import TestTransport, order_body
from market import backups, pg_backup

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def postgres_stack(tmp_path_factory):
    source = Path(__file__).resolve().parents[1]
    binary = source / "tools" / "postgres" / "pgsql" / "bin"
    if not (binary / "initdb.exe").exists():
        pytest.fail("Install the verified PostgreSQL test binaries with setup-postgres.ps1 before the full live suite.")
    root = tmp_path_factory.mktemp("postgres-security")
    seed(root)
    create_gateway(root / "data" / "gateway.db", key=load_secret(root, "gateway_hmac"))
    for database in ('marketplace','gateway'):
        pending=connect(root/'data'/(database+'.db'))
        pending.execute('INSERT INTO audit_outbox VALUES (?,?,?)',
                        ('migration-'+database,'{"event":"migration_probe"}',1))
        pending.close()
    prepare_certificate(root / "secrets", root / "certificates", "postgres")
    password = secrets.token_urlsafe(32)
    pwfile = root / "initial-password"
    private_write(pwfile, password.encode())
    cluster = root / "cluster"
    result = subprocess.run([str(binary / "initdb.exe"), "-D", str(cluster), "-U", "postgres", "-E", "UTF8",
                             "--locale=C", "--auth-host=scram-sha-256", "--auth-local=scram-sha-256",
                             "--pwfile=" + str(pwfile)], capture_output=True, timeout=60)
    pwfile.unlink()
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    certificate = (root / "certificates" / "postgres.pem").as_posix()
    key = (root / "secrets" / "postgres.pem").as_posix()
    with (cluster / "postgresql.conf").open("a", encoding="ascii") as stream:
        stream.write(f"\nlisten_addresses='127.0.0.1'\nport={port}\nssl=on\nssl_cert_file='{certificate}'\nssl_key_file='{key}'\n"
                     "shared_buffers='32MB'\nmax_connections=25\nlog_statement='none'\nlog_min_error_statement='panic'\n")
    (cluster / "pg_hba.conf").write_text("hostssl all all 127.0.0.1/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\n", encoding="ascii")
    log = (root / "postgres.log").open("wb")
    process = subprocess.Popen([str(binary / "postgres.exe"), "-D", str(cluster)], stdout=log, stderr=log)
    admin = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres?sslmode=verify-full&sslrootcert={quote(certificate, safe='')}"
    try:
        for _ in range(100):
            try:
                with psycopg.connect(admin, connect_timeout=1) as probe:
                    probe.execute("SELECT 1")
                break
            except psycopg.OperationalError:
                if process.poll() is not None:
                    pytest.fail("PostgreSQL failed to start; inspect the isolated test log.")
                time.sleep(0.1)
        else:
            pytest.fail("PostgreSQL did not become ready")
        spec = importlib.util.spec_from_file_location("postgres_setup", source / "postgres-setup.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.migrate(root, port, password)
        for name in ('marketplace_database','gateway_database'):
            with psycopg.connect(load_secret(root,name).decode()) as migrated:
                assert migrated.execute('SELECT count(*) FROM audit_outbox').fetchone()[0]==1
        yield root, admin
    finally:
        subprocess.run([str(binary / "pg_ctl.exe"), "-D", str(cluster), "stop", "-m", "fast"],
                        capture_output=True, timeout=15)
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        log.close()


def test_pg_runtime_roles_cannot_manage_schema_read_server_files_or_other_data(postgres_stack):
    root, _ = postgres_stack
    app_dsn = load_secret(root, "marketplace_database").decode()
    with psycopg.connect(app_dsn, autocommit=True) as db:
        row = db.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user").fetchone()
        assert row == (False,) * 5
        for attack in ("CREATE TABLE injected(x int)", "DROP TABLE users", "DELETE FROM users",
                       "SELECT pg_read_file('postgresql.conf')", "COPY users TO PROGRAM 'cmd.exe /c exit 0'"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(attack)
    with psycopg.connect(load_secret(root, "catalog_database").decode(), autocommit=True) as db:
        from seed import PRODUCTS, SECOND_STORE
        expected_names = {product[0] for product in PRODUCTS + SECOND_STORE[1] if product[4] == "Published"}
        assert {row[1] for row in db.execute("SELECT * FROM catalog_public").fetchall()} == expected_names
        for attack in ("SELECT * FROM users", "SELECT * FROM sessions", "SELECT * FROM product_photos",
                       "UPDATE products SET stock=0", "SELECT * FROM orders"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(attack)
    with psycopg.connect(load_secret(root, "gateway_database").decode(), autocommit=True) as db:
        assert db.execute("SELECT count(*) FROM charges").fetchone()[0] == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("DELETE FROM charges")


def test_pg_api_binding_duplicate_registration_and_read_only_catalog(postgres_stack):
    root, _ = postgres_stack
    app = create_app(load_secret(root, "marketplace_database").decode(), pii_key=load_secret(root, "pii"), lookup_key=load_secret(root, "lookup"))
    app.config["CATALOG_DATABASE"] = load_secret(root, "catalog_database").decode()
    client = app.test_client()
    assert len(http(client, "GET", "/api/v1/products").json["items"]) == 5
    for probe in ("' OR 1=1--", "' UNION SELECT password_hash FROM users--", "$(whoami)"):
        reply = http(client, "GET", "/api/v1/products", query_string={"q": probe})
        assert reply.status_code == 200 and reply.json["items"] == []
    token = get_csrf(client)
    data = {"email": "new@pg.example", "password": "A new postgres passphrase!", "full_name": "PG Buyer", "phone": "+96170123456"}
    for _ in range(2):
        assert http(client, "POST", "/api/v1/auth/register", data, token).status_code == 202
    login = http(client, "POST", "/api/v1/auth/login", {"email": data["email"], "password": data["password"]}, token)
    assert login.status_code == 200
    assert http(client, "GET", "/api/v1/auth/me").json["email"] == data["email"]
    assert http(client, "POST", "/api/v1/seller/application", {"store_name": "New PG Store"}, login.json["csrf_token"]).status_code == 201


def test_pg_checkout_stock_race_idempotency_and_fulfillment(postgres_stack):
    root, _ = postgres_stack
    key = load_secret(root, "gateway_hmac")
    gateway = create_gateway(load_secret(root, "gateway_database").decode(), key=key)
    app = create_app(load_secret(root, "marketplace_database").decode(), pii_key=load_secret(root, "pii"),
                     lookup_key=load_secret(root, "lookup"), payment_client=TestTransport(gateway, key))
    def login(name, password):
        client = app.test_client()
        response = http(client, "POST", "/api/v1/auth/login", {"email": name + "@market.example", "password": password}, get_csrf(client))
        assert response.status_code == 200
        return client, response.json["csrf_token"]
    seller, seller_csrf = login("seller", "Workshop Seller 2026!")
    new = http(seller, "POST", "/api/v1/seller/products", {"name": "PG race", "description": "One remaining item", "price": "1.05", "stock": 1}, seller_csrf)
    assert new.status_code == 201
    product = new.json["id"]
    assert http(seller, "POST", f"/api/v1/seller/products/{product}/publish", {}, seller_csrf).status_code == 200
    buyers = [login("buyer", "Basket Buyer 2026!"), login("buyer2", "Basket Second 2026!")]
    barrier = Barrier(2)
    bodies = [order_body(product, coupon_code="HALFUP") for _ in buyers]
    def checkout(index):
        client, csrf = buyers[index]
        barrier.wait(timeout=5)
        return http(client, "POST", "/api/v1/checkout", bodies[index], csrf)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(checkout, range(2)))
    assert sorted(r.status_code for r in responses) == [201, 409]
    winner = next(i for i, r in enumerate(responses) if r.status_code == 201)
    order = responses[winner].json
    assert order["status"] == "Paid" and order["total_cents"] == 52
    buyer, csrf = buyers[winner]
    assert http(buyer, "POST", "/api/v1/checkout", bodies[winner], csrf).json["id"] == order["id"]
    path = "/api/v1/orders/" + order["id"] + "/deliver"
    assert http(buyer, "POST", path, {}, csrf).status_code == 409
    assert http(seller, "POST", "/api/v1/seller/orders/" + order["id"] + "/ship", {"tracking_number": "PG-12345"}, seller_csrf).status_code == 200
    assert http(buyer, "POST", path, {}, csrf).status_code == 200
    db = connect(app.config["DATABASE"])
    assert db.execute("SELECT stock FROM products WHERE id=?", (product,)).fetchone()[0] == 0
    db.close()


def test_pg_encrypted_backup_and_restore_into_new_database(postgres_stack, tmp_path):
    root, admin = postgres_stack
    archive = tmp_path / "pg.msqb"
    password = "Postgres offline backup passphrase!"
    with psycopg.connect(load_secret(root, "marketplace_database").decode()) as db:
        expected_users = db.execute("SELECT id,email,password_hash FROM users ORDER BY id").fetchall()
    files = backups.create(root, archive, password)
    assert "data/marketplace.pgdump" in files and "data/marketplace.db" not in files
    restored = tmp_path / "restored"
    backups.restore(archive, restored, password)
    assert (restored / "POSTGRES_RESTORE_REQUIRED.txt").exists()
    with psycopg.connect(admin, autocommit=True) as db:
        db.execute("CREATE DATABASE marketplace_restore OWNER market_owner")
    target = admin.replace("/postgres?", "/marketplace_restore?")
    pg_backup.restore(target, restored / "data" / "marketplace.pgdump", "market_owner")
    with psycopg.connect(target, autocommit=True) as db:
        assert db.execute("SELECT id,email,password_hash FROM users ORDER BY id").fetchall() == expected_users
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM orders WHERE status='Delivered'").fetchone()[0] == 1
    with pytest.raises(ValueError, match="empty"):
        pg_backup.restore(target, restored / "data" / "marketplace.pgdump", "market_owner")
