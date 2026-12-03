# Market Square

Package navigation: [top-level README](../../README.md). Application commands and source paths in this guide are relative to `code/marketplace/`; the required security document is in the ZIP root, supporting diagrams/index are in `traceability/`, and supplemental documents are in `extra documentation/` at the ZIP root.

**For grading:** [THREAT_MODEL.docx](../../THREAT_MODEL.docx) is the single security document; the general report and normal demo are in [extra documentation/documents](<../../extra documentation/documents>).


Market Square is the EECE503 M multi-vendor marketplace. Buyers browse products and place orders with test cards. Sellers publish products and ship orders. The Admin and Finance Officer use the API.

For the complete hand-in contents, start with [SUBMISSION.md](SUBMISSION.md).

## Recommended Docker start

With Docker Desktop running Linux containers, open this extracted folder in PowerShell and run `python docker.py start`. The browser store is https://127.0.0.1:8443. Docker includes Nginx and ClamAV; follow DOCKER.md for first-run certificate trust, staff menus, tests and backups. The native Windows option below remains supported and uses a separate store.

## Native Windows software and working folder

Use **64-bit Python 3.11 on Windows**, Nginx and ClamAV. The setup scripts install verified local copies of Nginx and ClamAV inside this project. The supplied hash locks target Python 3.11 on Windows x64. BitLocker and administrator-level native Windows service setup remain deferred. Docker is now provided as the recommended separate deployment. PostgreSQL is an optional tested backend; the existing store continues to use SQLite until you deliberately migrate it.

The browser is the shop. PowerShell starts the server, runs Admin and Finance menus, and executes tests. The code uses Python, Flask, Cheroot, SQL, plain HTML/CSS/JavaScript, Nginx, Pillow, ClamAV, Argon2id and cryptography. You do not need a frontend build command.

The launcher starts a private gateway, image broker and audit collector as well as the marketplace and Nginx. Images load from a separate cookie-free HTTPS origin. [HARDENING.md](<../../extra documentation/technical-notes/HARDENING.md>) explains every selected decision, what runs now, maintenance, and the host controls that remain unactivated.

## Start the native Windows app

Extract the ZIP. Open its `marketplace` folder in File Explorer, right-click empty space and choose **Open in Terminal**. Check that `run.py` is in that folder. Run these commands in PowerShell.

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install --require-hashes -r requirements-test.lock
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-nginx.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-clamav.ps1
& $py run.py
```

The first ClamAV installation downloads its scan engine and signed definitions and can take several minutes. Keep the terminal open while the store runs. Open **https://127.0.0.1:8443** in Chrome or Firefox. Local HTTP port 8080 redirects there. The image origin is `https://localhost:8444`; other service ports are internal and are not shop pages. Use Ctrl+C in the server terminal to stop the complete stack.

For later starts, run `& .\.venv\Scripts\python.exe run.py` from the same folder. Keep signatures current with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-clamav.ps1 -UpdateOnly` while the app is stopped. Uploads fail closed if scanning cannot complete or definitions are older than 72 hours.

To add a photo, sign in as a seller, open **Seller desk**, choose **New product** or **Edit**, select a JPEG/PNG under **Product photo**, then save. Publish the listing for buyers to see it. New products remain drafts until publication. Edit again to replace or remove a photo. A failed replacement preserves the previous saved photo.

Each product has one photo, with limits of 5 MiB, 12 megapixels, 6000 pixels per side and 20 MiB stored per seller. The isolated decoder rebuilds a JPEG and removes metadata. ClamAV scans before and after rebuilding. Source credits for demo images are in `demo-photos/README.md`.

### Trust the marketplace in Chrome and Firefox on Windows

The first run creates demo data, private SQLite databases, DPAPI-wrapped application keys, signed audit storage and local TLS certificates under `runtime/`. Chrome needs to trust the certificate that signs this local site. When upgrading an existing copy, stop the server before starting the new build. From the project folder, run the following once to prepare and trust the public certificate for your Windows account.

```powershell
& .\.venv\Scripts\python.exe run.py --prepare-certificates
Import-Certificate -FilePath (Resolve-Path .\runtime\certificates\marketplace.cer).Path -CertStoreLocation 'Cert:\CurrentUser\Root'
```

The certificate is scoped to localhost and `127.0.0.1`. Start the app and reopen the site after Chrome has restarted. For a custom runtime directory, use that directory for both commands. The `marketplace.pem` file in the same certificate folder is the public certificate in PEM format for API clients. The marketplace verifies the gateway with a separate certificate.

If Firefox still warns after the Windows import, open Firefox **Settings → Privacy & Security → Certificates** and enable **Allow Firefox to automatically trust third-party root certificates you install**. Restart Firefox. You can also import this project certificate directly through **View Certificates → Authorities → Import**. Choose `runtime/certificates/marketplace.cer` from the same project and runtime directory used by the running server, enable trust for identifying websites, and confirm. This is a local certificate trust decision that you must accept on your computer.

Open **https://127.0.0.1:8443** for the store. The gateway now uses an assigned private loopback port and is called only by the marketplace during normal use. The old browser address on 9443 is superseded by this Nginx setup.

Each extracted project copy or new runtime can have a different certificate. Import the certificate belonging to the server you actually start. The app cannot complete browser trust setup without your certificate-install confirmation.

Orders, used coupons and account changes carry over when you restart. To begin a fresh demo, stop the current server and start a new runtime directory.

```sh
python run.py --runtime runtime/fresh-demo
```

Use a new directory name for each clean demo and trust the certificate from that directory. `python seed.py` initializes the default runtime while preserving existing accounts.

## Demo accounts and coupons

These accounts contain sample data for the local demo.

| Account | Email | Password |
| --- | --- | --- |
| Default Admin | `admin@market.example` | `Compass Admin 2026!` |
| Finance Officer | `finance@market.example` | `Ledger Finance 2026!` |
| Second Finance Officer | `finance2@market.example` | `Ledger Audit 2026!` |
| Buyer | `buyer@market.example` | `Basket Buyer 2026!` |
| Second buyer | `buyer2@market.example` | `Basket Second 2026!` |
| Verified seller and buyer | `seller@market.example` | `Workshop Seller 2026!` |
| Unverified seller and buyer | `draft@market.example` | `Workshop Draft 2026!` |
| Second verified seller (Olive Press) and buyer | `maker@market.example` | `Olive Maker 2026!` |

Cedar Workshop and Olive Press both have published products, so a cart mixing the two shows the one-seller-per-order rule from the web UI. The Admin can find any account with `GET /api/v1/admin/accounts?email=<address>`; an Admin cannot suspend its own account (policy SoD).

| Coupon | What you can demonstrate |
| --- | --- |
| `WELCOME10` | 10% discount with up to 100 uses across buyers |
| `EXPIRED5` | An expired $5 discount |
| `SINGLEUSE` | A $5 discount that can be used once across all buyers |
| `HALFUP` | A 50% discount on a $1.05 Pocket notebook rounds to $0.53 and leaves $0.52 due |

Coupon dates are inclusive in UTC. Each buyer can redeem a given coupon once.

## Try a purchase and fulfill it

1. Sign in as the buyer. Open **View details** on the **Pocket notebook** and check its description and stock. Add one to the cart, click **Cart** in the header, enter a sample shipping address, and check `HALFUP`.
2. Place the order with `TEST-DECLINE`. **My orders** shows a Failed order. Try again with `TEST-APPROVE`. The coupon is still available and the new order is Paid.
3. Sign in as the verified seller in a separate browser profile. In **Seller desk**, open the Paid order and mark it shipped with a tracking number such as `TRACK-102`.
4. Return to **My orders** as the buyer and confirm delivery. The order moves to Delivered. The terminal running the app shows the authorization, payment and order events.

## Use Admin and Finance from a terminal

Keep the server terminal open. In a second PowerShell window in the project folder, run either menu.

```powershell
& .\.venv\Scripts\python.exe staff.py admin
& .\.venv\Scripts\python.exe staff.py finance
```

Enter the seeded email and password for your role. Admin and Finance must also use an authenticator. On first enrollment the terminal reads a private local operator ticket, shows the setup key and asks for a current six-digit code. Save the ten single-use recovery codes offline. After MFA, the first Admin sign-in walks you through changing both default credentials. Then the Admin menu can list accounts, verify a seller, and suspend or reactivate an account. Use **List accounts** to find the ID for **Harbor Goods**. The Finance menu lists payments and creates coupons. Each menu calls the same authenticated API over HTTPS. Use `--runtime` or `--port` when you started the server with different settings.

## Use Admin and Finance in Postman

Import the bundled [openapi.json](openapi.json) into Postman. A configured Admin or a Finance Officer can also fetch `/openapi.json` while signed in. Use separate cookie jars for the two roles.

1. Call `GET /api/v1/auth/csrf`. Keep the session cookie and copy the returned `csrf_token`.
2. Call `POST /api/v1/auth/login` with JSON containing `email` and `password`. Send `Content-Type: application/json` and the current token in the `X-CSRF-Token` header. Buyer login returns a new cookie and token. Staff login returns 202 and an anonymous MFA challenge. For first enrollment, redeem a private operator ticket through `POST /api/v1/auth/mfa/enroll` with `{"enrollment_ticket":"..."}`, then add the returned key to an authenticator. Call `POST /api/v1/auth/mfa/verify` with `{"code":"123456"}` using a current code. Keep the newest cookie and CSRF token at each step. Only successful verification grants a staff session. Use the returned recovery codes once each if the authenticator is unavailable.
3. For the seeded Admin, call `POST /api/v1/admin/bootstrap` with `current_password`, `new_email` and `new_password`. Change both credentials and keep the newly returned cookie and token.
4. As Admin, call `GET /api/v1/admin/accounts` to find the unverified seller **Harbor Goods**. Verify that account with `POST /api/v1/admin/accounts/{account_id}/verify` and the body `{}`. Use `PATCH /api/v1/admin/accounts/{account_id}/status` with `{"suspended":true}` or `{"suspended":false}` to change suspension.
5. As Finance Officer, call `GET /api/v1/finance/payments` to see Approved and Declined charges. To create a coupon, call `POST /api/v1/finance/coupons` with a JSON body like the one below. Set `starts` and `ends` so the demo day falls within the UTC date range.

```json
{
  "code": "DEMO12",
  "kind": "percentage",
  "value": "12.50",
  "starts": "2026-11-15",
  "ends": "2026-12-31",
  "max_uses": 5
}
```

For a checkout API retry, reuse the same `idempotency_key` and unchanged inputs. Use a new key for a different purchase.

## Run the tests

The final 1 December 2026 run passed **455 tests**, with no failures, errors or skips. A fresh desktop/mobile Chrome check also passed. See [evidence/final-verification.json](evidence/final-verification.json). Older results are under `evidence/history/`.

```sh
python -m pytest -q
```

Before the full live suite, install the verified PostgreSQL test binaries with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-postgres.ps1`. The real-scanner tests also require the ClamAV installation above. The suite starts with disposable databases. Its live tests start temporary HTTPS listeners on unused local ports, and its Nginx tests start the installed proxy against internal WSGI services. Run `python -m pytest -q -m "not live"` if your environment blocks loopback connections.

Run the attack replay to see the observed responses and state changes from the report.

```sh
python -m pytest -q -s tests/test_showcase.py
```

Look for `EVIDENCE` lines such as `B02` for a tampered price and payment status, `C09` for an oversized request, and `C10` and `C11` for the last-stock and last-coupon races. The codes match the tables in evidence/archive/SECURITY.docx.

For the expanded slide attack suite, run `python -m pytest -v tests`. [ATTACKS.md](<../../extra documentation/technical-notes/ATTACKS.md>) maps each deck to runnable cases and explains which probes check a missing feature.

For the optional browser test, start a fresh marketplace with `python run.py --runtime runtime/browser-test`. Open another terminal in the project folder and run the following with Node.js installed. The test creates a product and places an order in that disposable instance.

```sh
npm install --no-save --no-package-lock playwright@1.62.1
npx playwright install chromium
node tests/browser-smoke.cjs https://127.0.0.1:8443
```

The browser smoke test accepts the local test certificate solely in its isolated context. The live Python tests verify both service certificates.

## Files for the submission

- [THREAT_MODEL.docx](../../THREAT_MODEL.docx) is the single security document: requirements traceability, RBAC/ABAC, OWASP 2025, course 2026 LLM coverage, STRIDE, T01–T24, controls, executable evidence and residual risks.
- [COMPLETE_REPORT.docx](<../../extra documentation/documents/COMPLETE_REPORT.docx>) is the supplemental general project report with the illustrated step-by-step explanation.
- [NORMAL_DEMO.docx](<../../extra documentation/documents/NORMAL_DEMO.docx>) is the supplemental normal demonstration guide.
- [SUBMISSION.md](SUBMISSION.md) maps the hand-in and records the approved four-member team and equal contribution shares.
- [DOCKER.md](DOCKER.md) and [technical notes](<../../extra documentation/technical-notes>) cover deployment, hardening and maintenance.
- [openapi.json](openapi.json) describes all marketplace and gateway operations; [the Postman collection](market-square.postman_collection.json) contains dated response examples.
- `market/`, `deploy/`, `nginx/`, the root Python/PowerShell scripts and `tests/` contain the application, deployment and verification code.
- [evidence/README.md](evidence/README.md) identifies current evidence, historical runs and archived reports. Older security reports are supporting history, not alternate submission documents.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) credits the local password blocklist and points to photograph/library notices.
