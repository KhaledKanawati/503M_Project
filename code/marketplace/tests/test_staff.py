from cryptography import x509
from cryptography.hazmat.primitives import serialization
import pytest
import pyotp

from market.local import prepare, prepare_certificate
from staff import StaffClient, StaffError
from test_live import services


def test_marketplace_certificate_upgrades_existing_runtime_and_stays_stable(tmp_path):
    keys, certificates = tmp_path / "secrets", tmp_path / "certificates"
    keys.mkdir()
    certificates.mkdir()
    prepare_certificate(keys, certificates, "marketplace")
    cert_path = certificates / "marketplace.pem"
    legacy = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key_before = (keys / "marketplace.pem").read_bytes()
    assert not legacy.extensions.get_extension_for_class(x509.BasicConstraints).value.ca

    prepare(tmp_path)
    ca = x509.load_pem_x509_certificate(cert_path.read_bytes())
    leaf = x509.load_pem_x509_certificate((certificates / "marketplace-server.pem").read_bytes())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert ca.extensions.get_extension_for_class(x509.NameConstraints).critical
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    leaf.verify_directly_issued_by(ca)
    assert (keys / "marketplace.pem").read_bytes() == key_before
    assert {file.name for file in keys.iterdir()} == {
        "marketplace.pem", "gateway.pem", "pii.dpapi", "lookup.dpapi", "gateway_hmac.dpapi",
    }
    assert (certificates / "marketplace.cer").read_bytes() == ca.public_bytes(serialization.Encoding.DER)
    prepare(tmp_path)
    assert x509.load_pem_x509_certificate(cert_path.read_bytes()) == ca


@pytest.mark.live
def test_staff_terminal_client_with_both_roles_over_verified_https(services, monkeypatch, capsys):
    def authenticator(_prompt):
        secret = capsys.readouterr().out.strip().splitlines()[-1]
        return pyotp.TOTP(secret).now()
    monkeypatch.setattr("staff.getpass", authenticator)
    monkeypatch.setattr("builtins.input", lambda _prompt: "")
    port, certificate, _, _, _ = services
    admin, finance = StaffClient(certificate, port), StaffClient(certificate, port)
    initial = admin.sign_in("admin@market.example", "Compass Admin 2026!", "admin")
    assert initial["bootstrap_required"]
    with pytest.raises(StaffError, match="HTTP 403"):
        admin.call("GET", "/admin/accounts")
    admin.call("POST", "/admin/bootstrap", {
        "current_password": "Compass Admin 2026!",
        "new_email": "terminal-admin@example.com",
        "new_password": "My terminal passphrase 2026!",
    })
    accounts = admin.call("GET", "/admin/accounts")["items"]
    ident = next(item["id"] for item in accounts if item["store_name"] == "Harbor Goods")
    admin.call("POST", f"/admin/accounts/{ident}/verify", {})
    admin.call("PATCH", f"/admin/accounts/{ident}/status", {"suspended": True})
    admin.call("PATCH", f"/admin/accounts/{ident}/status", {"suspended": False})
    finance.sign_in("finance@market.example", "Ledger Finance 2026!", "finance")
    assert finance.call("GET", "/finance/payments")["items"] == []
    status = finance.call("POST", "/finance/coupons", {
        "code": "TERMINALTEST", "kind": "fixed", "value": "1.00", "starts": "2026-01-01",
        "ends": "2027-01-01", "max_uses": 2,
    })
    assert status["code"] == "TERMINALTEST"
    with pytest.raises(StaffError, match="HTTP 403"):
        finance.call("GET", "/admin/accounts")
    with pytest.raises(StaffError, match="HTTP 403"):
        admin.call("GET", "/finance/payments")
    admin.call("POST", "/auth/logout", {})
    finance.call("POST", "/auth/logout", {})
    assert admin.cookie is None and finance.cookie is None

