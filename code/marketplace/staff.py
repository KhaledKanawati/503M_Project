"""Terminal menus for the Admin and Finance Officer API roles."""

import argparse
from datetime import datetime, timedelta, timezone
from getpass import getpass
from http.client import HTTPSConnection, HTTPException
from http.cookies import SimpleCookie
import json
from pathlib import Path
import re
import ssl
import sys

HOST = "127.0.0.1"
DEFAULT_PORT = 8443
DEFAULT_RUNTIME = Path(__file__).resolve().parent / "runtime"
COOKIE = "__Host-market_session"
API = "/api/v1"


class StaffError(Exception):
    pass


class StaffClient:
    def __init__(self, certificate, port=DEFAULT_PORT):
        self.port = port
        try:
            self.tls = ssl.create_default_context(cafile=str(certificate))
        except (OSError, ssl.SSLError) as error:
            raise StaffError("Start the marketplace first and use the certificate in its runtime folder.") from error
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.cookie = None
        self.csrf = None
        self.runtime = Path(certificate).resolve().parent.parent

    def call(self, method, path, body=None):
        headers = {"Accept": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if body is not None:
            headers["Content-Type"] = "application/json"
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        # Use the fixed loopback host and verify the certificate for every request.
        conn = HTTPSConnection(HOST, self.port, context=self.tls, timeout=10)
        try:
            conn.request(method, API + path, body=None if body is None else json.dumps(body), headers=headers)
            response = conn.getresponse()
            raw = response.read(100_001)
            if len(raw) > 100_000:
                raise StaffError("The API returned an unexpectedly large response.")
            result = json.loads(raw) if raw else {}
            if not 200 <= response.status < 300:
                raise StaffError(f"HTTP {response.status}: {result.get('message', 'Request rejected.')}")
            if response.getheader("Set-Cookie"):
                jar = SimpleCookie(response.getheader("Set-Cookie"))
                if COOKIE in jar:
                    value = jar[COOKIE].value
                    self.cookie = f"{COOKIE}={value}" if value else None
            if "csrf_token" in result:
                self.csrf = result["csrf_token"]
            return result
        except (OSError, HTTPException, ValueError) as error:
            raise StaffError("Could not reach the verified HTTPS API. Check that the marketplace is running "
                             "and that its port and runtime folder match this terminal.") from error
        finally:
            conn.close()

    def sign_in(self, email, password, role):
        self.call("GET", "/auth/csrf")
        challenge = self.call("POST", "/auth/login", {"email": email, "password": password})
        if challenge.get("mfa_required"):
            if challenge.get("enrollment_required"):
                from market.secret_store import unprotect
                ticket = None
                for parent in (self.runtime, self.runtime.parent.parent):
                    path = parent / "operator-secrets" / "mfa-tickets.dpapi"
                    if path.exists():
                        ticket = json.loads(unprotect(path.read_bytes())).get(email.strip().lower())
                        if ticket:
                            break
                if ticket is None:
                    ticket = getpass("One-time enrollment ticket from the local operator: ").strip()
                setup = self.call("POST", "/auth/mfa/enroll", {"enrollment_ticket": ticket})
                print("Add a new time-based entry in your authenticator using this key.")
                print("Account:", email, "| Issuer: Market Square")
                print(setup["enrollment_secret"])
            result = self.call("POST", "/auth/mfa/verify", {"code": getpass("Authenticator or recovery code: ").strip()})
            if result.get("recovery_codes"):
                print("Save these single-use recovery codes offline. They will not be shown again.")
                print("\n".join(result["recovery_codes"]))
                input("Press Enter after saving them: ")
        profile = self.call("GET", "/auth/me")
        if role not in profile["roles"]:
            self.call("POST", "/auth/logout", {})
            raise StaffError("This account does not have the role you selected.")
        return profile


def ask(label, example=None):
    prompt = label + (f" [{example}]" if example is not None else "")
    value = input(prompt + ": ").strip()
    return value or example or ""


def account_id():
    value = ask("Account ID from the account list")
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise StaffError("Copy the full 32-character account ID from the list.")
    return value


def show_page(client, path, display):
    page = 1
    while True:
        result = client.call("GET", f"{path}?page={page}")
        if not result["items"]:
            print("No entries to show.")
        for row in result["items"]:
            print(display(row))
        if not result["has_more"] or ask("Enter for next page, or type q to return").lower() == "q":
            return
        page += 1


def account_line(row):
    seller = f" | {row['store_name']} ({row['seller_state']})" if row["store_name"] else ""
    status = "suspended" if row["suspended"] else "active"
    return f"{row['id']} | {row['base_role']} | {status}{seller}"


def payment_line(row):
    usd = f"{row['amount_cents'] // 100}.{row['amount_cents'] % 100:02d}"
    return f"{row['decision']} | {row['currency']} {usd} | order {row['order_id']} | charge {row['charge_id']}"


def change_password(client):
    client.call("POST", "/auth/password", {
        "current_password": getpass("Current password: "),
        "new_password": getpass("New password (14 or more characters): "),
    })
    print("Password changed.")


def admin_menu(client, choice):
    if choice == "1":
        show_page(client, "/admin/accounts", account_line)
    elif choice == "2":
        ident = account_id()
        client.call("POST", f"/admin/accounts/{ident}/verify", {})
        print("Seller verified.")
    elif choice in {"3", "4"}:
        suspended = choice == "3"
        ident = account_id()
        client.call("PATCH", f"/admin/accounts/{ident}/status", {"suspended": suspended})
        print("Account suspended." if suspended else "Account reactivated.")
    elif choice == "5":
        change_password(client)
    else:
        print("Choose one of the menu numbers.")


def finance_menu(client, choice):
    if choice == "1":
        show_page(client, "/finance/payments", payment_line)
    elif choice == "2":
        today = datetime.now(timezone.utc).date()
        draft = {
            "code": ask("Coupon code", "DEMO12"),
            "kind": ask("Type (percentage or fixed)", "percentage"),
            "value": ask("Amount in percent or USD", "12.50"),
            "starts": ask("First day (UTC)", today.isoformat()),
            "ends": ask("Last day (UTC)", (today + timedelta(days=7)).isoformat()),
        }
        try:
            draft["max_uses"] = int(ask("Maximum total uses", "5"))
        except ValueError as error:
            raise StaffError("Maximum total uses must be a whole number.") from error
        result = client.call("POST", "/finance/coupons", draft)
        print(f"Coupon {result['code']} created.")
    elif choice == "3":
        change_password(client)
    else:
        print("Choose one of the menu numbers.")


def main():
    parser = argparse.ArgumentParser(description="Use staff features from the terminal over verified HTTPS.")
    parser.add_argument("role", choices=["admin", "finance"])
    parser.add_argument("--runtime", type=Path, default=DEFAULT_RUNTIME)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    client = None
    try:
        client = StaffClient(args.runtime / "certificates" / "marketplace.pem", args.port)
        email = ask("Email", f"{args.role}@market.example")
        password = getpass("Password: ")
        profile = client.sign_in(email, password, args.role)
        if profile["bootstrap_required"]:
            print("First sign-in. Change the default Admin email and password.")
            client.call("POST", "/admin/bootstrap", {
                "current_password": password, "new_email": ask("New Admin email", "admin-demo@example.com"),
                "new_password": getpass("New Admin password (14 or more characters): "),
            })
            print("Admin credentials updated. Use the new values on your next sign-in.")
        del password
        if args.role == "admin":
            menu = "\n1 List accounts\n2 Verify seller\n3 Suspend account\n4 Reactivate account\n5 Change password\nQ Sign out"
            run = admin_menu
        else:
            menu = "\n1 List payments\n2 Create coupon\n3 Change password\nQ Sign out"
            run = finance_menu
        while True:
            print(menu)
            choice = ask("Choose an option").lower()
            if choice == "q":
                break
            try:
                run(client, choice)
            except StaffError as error:
                print(error, file=sys.stderr)
        return 0
    except (EOFError, KeyboardInterrupt):
        return 0
    except StaffError as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        if client and client.cookie:
            try:
                client.call("POST", "/auth/logout", {})
            except StaffError:
                pass


if __name__ == "__main__":
    sys.exit(main())

