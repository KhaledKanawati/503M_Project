# Security additions and operating guide

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.

The Docker deployment supersedes earlier Docker-deferred statements below. Native Windows activation limits remain as dated; Docker roles use their own Linux UIDs, networks and volumes.

The selected protections are implemented in the application and in a separate Windows service setup. The normal launcher works without administrator access. It starts Nginx, the marketplace, gateway, image broker, audit collector and ClamAV locally.

You asked to postpone administrator setup and BitLocker. No Windows service accounts, firewall policy, disk volumes, certificate trust or BitLocker settings were installed during this work. Docker is also deferred. These distinctions matter when discussing the project in the interview.

## What runs now and what still needs activation

| Decision | Implemented protection | Activation and practical limit |
| --- | --- | --- |
| D01 | Hostile image parsing runs in a disposable process behind an authenticated HTTPS broker. The parent assigns a Windows job before sending bytes. Each decoder has a 256 MiB memory limit, three seconds of user CPU, one process and a six-second wall deadline. Input and output are bounded and concurrency is two. | Runs in the normal launcher. Its own Windows identity is part of the deferred service installation. A process boundary alone does not isolate the current user's files. |
| D02 | ClamAV scans raw bytes before decoding and the reconstructed JPEG before publication. Outages, stale signatures, malformed replies and oversized scans reject the upload. Definitions older than 72 hours are refused. Existing photos are rescanned at startup and every 12 hours. Confirmed detections withdraw the unchanged photo and put its listing in Draft. | Runs now. Run `setup-clamav.ps1 -UpdateOnly` regularly. The separate updater service is prepared for later. In the native service configuration, the broker also verifies the established scanner connection's Windows account to prevent a local fake scanner. |
| D03 | Native installer provisions fixed 256 MiB temp and audit volumes and puts writable buffers there. Memory, body, queue, connection and time limits also apply. | Hard disk bounds await administrator installation. Normal runtime folders are private but are not filesystem quotas. |
| D04 | Seven virtual service accounts, separate role roots, read-only code and keys, role-specific database access and execution denial on data files. The collector signing key is absent from the app's root. New private files also receive explicit Windows ACLs. | Prepared and not installed. The normal launcher shares the operator identity. Execution denial does not prevent an interpreter reading a script; uploaded bytes are never passed to an interpreter or executable handler. |
| D05 | Windows jobs provide process, memory and CPU bounds. Long-running native services have a 30 percent CPU hard cap and finite process counts. The image worker has the tighter limits above. | Decoder and local scanner jobs run now. Service-wide jobs await native activation. No container isolation is claimed. |
| D06 | Windows Service Hardening uses default block rules and explicit loopback destinations. Only the definition updater gets a separate DNS and HTTPS mirror exception. Application clients also use fixed HTTPS destinations, pins, timeouts and no proxy environment. | OS rules are prepared and not active. Their service-identity egress behavior must be checked after installation. Mirror addresses must be refreshed if the CDN changes. |
| D07 | Images use `https://localhost:8444`, while the store uses `https://127.0.0.1:8443`. Host-only app cookies do not accompany image requests. The media proxy strips cookies and authorization, refuses non-image routes and applies a sandbox CSP and nosniff. Signed URLs expire after 60 seconds. Private previews also need a still-active owner session. | Runs now. Main-origin media routes are blocked at Nginx. Public photos are still checked for publication and seller suspension on every fetch. |
| D11 | Authenticated HTTPS append API, collector-assigned sequence and time, Ed25519 signatures, a chained digest, flushed records and signed checkpoints. Restart verification detects edits, missing segments and truncated tails. Collector outages block authorization. Business success events commit to a bounded outbox and keep a stable delivery ID until delivered. A failure after commit leaves an event for replay and an ambiguous client response; retry idempotent operations with the same key. Duplicate deliveries carry the same delivery ID. | Runs now. Strong separation against a compromised app requires the deferred service accounts. Keep an external checkpoint/archive; a local administrator or an attacker controlling the collector and signing key remains trusted by this design. |
| D12 | Eight MiB log segments, a 128 MiB active-history limit, disk-pressure checks and signed local alerts for repeated denials, rate limiting and internal failures. The response owner is the local operator unless configured otherwise. Service failures also go to Windows Event Log in the native setup. | Local alerts run now. They do not send email or messages. The operator must review `runtime/audit/alert.json`, preserve evidence and archive history. Capacity exhaustion fails closed instead of silently deleting history. |
| D13 | Mandatory TOTP for Admin and Finance, private one-use operator enrollment tickets, five attempts per challenge, five-minute expiry, CSRF, session rotation, replay prevention and ten hashed single-use recovery codes. No staff session exists after password proof alone. | Runs now in both browser and staff terminal. Use an authenticator app and save recovery codes offline. Seed passwords are demonstration credentials; change them before using real data. |
| D14 | Argon2id, 64 MiB memory, three iterations, one lane, fresh salts. Existing accepted scrypt/PBKDF2 hashes upgrade only after successful password verification. Unicode and whitespace are preserved. | Runs now. Hash costs are explicit in `market/crypto.py`; the native worker and memory limits must be considered when changing them. |
| D22 | DPAPI wraps new application keys, enrollment tickets, versioned PII keys, collector signing keys and retired key material. Windows file ACLs restrict private files. Rotation retains recoverable versions and offers no application purge endpoint. Portable encrypted backups rewrap DPAPI on restore. | Runs now. Machine-scope DPAPI requires filesystem access control; any account able to read a blob on the same machine could otherwise unwrap it. Native role isolation and Windows audit policy need the deferred setup. TLS PEM files are protected by ACLs because Nginx loads PEM keys. |
| D23 | Versioned AEAD ciphertext, transactional PII re-encryption, retained previous keys, session invalidation, service HMAC rotation and offline TLS identity rotation. Rotation tools refuse to work through the normal stack's runtime lock. | Tools are supplied. Stop the entire stack and make a verified encrypted backup first. TLS rotation changes the local CA, so review and replace browser trust manually. Coordinate every copy of shared service keys in a native deployment. |
| D24 | Argon2id-derived backup keys, AES-256-GCM, bounded archives, database integrity checks, tamper/password rejection, new-directory restores and portable DPAPI rewrapping. SQLite and PostgreSQL dump/restore were exercised. Restore invalidates old sessions and recovery codes. | Available now. Choose your own separate backup passphrase and store it outside this computer. BitLocker was explicitly deferred. PostgreSQL restoration needs fresh databases, restored restricted grants and new connection strings before startup. |
| D25 | Optional PostgreSQL backend, separate non-login schema owners, restricted app/gateway logins and a separate catalog login with SELECT on a security-barrier view only. Runtime identities cannot perform DDL, manage roles or read server files. SQLite migration preserves the data and keys. | Tested against a disposable real PostgreSQL server. The existing app remains on SQLite until you deliberately provision and migrate PostgreSQL. SQLite has no server-role security. |
| D26 | Complete Windows/Python 3.11 wheel hash locks, a CycloneDX SBOM, dated advisory reports, a source/credential scan and a repeatable check script. Nginx and ClamAV downloads are checksum-pinned; the ClamAV release signature was verified with Talos's published key. The PostgreSQL executable publisher signature was verified. | Files and scans supplied. Recheck advisories when dependencies change. The local source scan is a limited pattern gate, not proof that every possible secret or vulnerability is absent. |

## Run the store without administrator setup

Use 64-bit CPython 3.11 on Windows. The supplied wheel locks target that environment. The scan engine can need several GiB of available memory when loading definitions.

Open PowerShell in the `marketplace` folder. The browser is the shop interface. PowerShell starts and stops the servers and runs the staff menus and tests.

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install --require-hashes -r requirements-test.lock
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-nginx.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-clamav.ps1
& $py run.py
```

Open **https://127.0.0.1:8443** in the browser. Keep this PowerShell window open. Press Ctrl+C there to stop the complete stack. Internal services get private loopback ports automatically; do not browse to those ports. Nginx and the image origin use the same project CA. The certificate trust instructions in README.md still require your explicit local trust decision.

In a second PowerShell window in this folder, run either staff menu.

```powershell
& .\.venv\Scripts\python.exe staff.py admin
& .\.venv\Scripts\python.exe staff.py finance
```

For first enrollment, the terminal reads a private operator ticket from `runtime/operator-secrets/mfa-tickets.dpapi`. It displays an authenticator setup key. Add a **time-based** account named Market Square in your authenticator and enter its current code. Save the ten recovery codes offline. Later logins ask only for the password and authenticator/recovery code. The Admin still has to change the default email and password before privileged actions are allowed.

The browser staff flow asks for an operator ticket because it cannot read local secret files. If enrollment was interrupted, stop the stack and restart it to renew an uncompleted enrollment ticket. A local operator can also issue a fresh ticket with `manage.py issue-mfa-ticket EMAIL` while the stack is stopped. PostgreSQL ticket issuance prompts for a separately privileged operator connection; the runtime app role deliberately cannot create tickets.

## Run and interpret the tests

The ordinary application tests use independent disposable databases. The complete live suite also needs Nginx, ClamAV definitions and the PostgreSQL test binaries. It creates and stops its own test services and never uses the real runtime data.

```powershell
# Fast application and operational checks, including negative attacks
& .\.venv\Scripts\python.exe -m pytest -q -m 'not live'

# Install verified PostgreSQL test binaries without installing a database/service
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-postgres.ps1

# All automated Python tests, including actual services, ClamAV and PostgreSQL
& .\.venv\Scripts\python.exe -m pytest -q --junitxml=evidence\pytest.xml

# Full advisory, inventory, source and test check
& .\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-security.lock
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\security-check.ps1 -IncludeLiveTests
```

`tests/test_secure_stack.py` exercises the real scanner, HTTPS image broker, signed collector and separate Nginx image origin. It sends a clean upload and the harmless standard EICAR antivirus test bytes through the API. It tests rejected tampering, private preview revocation, staff MFA and unavailable services. The old attack suites still cover SQL/command injection probes, XSS, CSRF, traversal, upload tricks, role/object access, coupon abuse, arithmetic, state transitions and checkout races. `tests/test_postgres_live.py` repeats important API and business cases against real restricted database roles and restores an encrypted database backup.

`tests/browser-smoke.cjs` is the additional Playwright walkthrough. It needs Node.js, Playwright and Chrome/Chromium as test tools. It checks loaded images, product editing, cart, checkout, fulfillment, account panels and inert XSS. The complete-stack walkthrough also exercises browser MFA and checks that media requests contain no cookies or authorization. The browser test accepts local certificates only inside its isolated test contexts; API tests separately validate TLS pins.

The course's slide families are mapped in ATTACKS.md and COURSE_SECURITY_REVIEW.md. A missing feature such as OAuth, XML uploads, arbitrary URL fetching or an LLM is tested as absent where applicable. That is different from having implemented that feature's whole protocol. Native account/firewall/volume checks remain a separate deferred host audit.

## Back up and recover

Stop the complete app first. Use a new filename and a passphrase you can recover independently. The passphrase is prompted privately and never appears in command arguments.

```powershell
& .\.venv\Scripts\python.exe manage.py backup C:\Backups\market-2026-11-19.msqb
& .\.venv\Scripts\python.exe manage.py verify-backup C:\Backups\market-2026-11-19.msqb
& .\.venv\Scripts\python.exe manage.py restore C:\Backups\market-2026-11-19.msqb .\runtime-restored
```

Create `C:\Backups` yourself or choose another existing private folder. Copy the encrypted backup and its passphrase to separate protected locations. Test a restore regularly. A SQLite restore is ready for `run.py --runtime .\runtime-restored`; active sessions and old recovery codes are invalidated. Renew staff recovery material through a trusted operator before relying on it.

PostgreSQL backups contain custom-format dumps and encrypted portable key material. Restoring the archive produces a `POSTGRES_RESTORE_REQUIRED.txt` marker and the launcher refuses to start. Restore each dump with the supplied bounded `market.pg_backup.restore` helper into a **new empty database**, restore the exact owner/runtime grants from `postgres-setup.py`, update the protected database connection strings and validate them. Remove the marker only after that independent database restore succeeds. The live tests demonstrate the new-database round trip. Never point a restored runtime at the old live database merely by reusing its old connection string.

## Key maintenance and incident response

Keep a verified encrypted backup first. Stop the whole stack, including native services if installed.

```powershell
& .\.venv\Scripts\python.exe manage.py protect-secrets
& .\.venv\Scripts\python.exe manage.py rotate-pii
& .\.venv\Scripts\python.exe manage.py rotate-lookup
& .\.venv\Scripts\python.exe manage.py rotate-service-keys
& .\.venv\Scripts\python.exe manage.py rotate-tls
& .\.venv\Scripts\python.exe manage.py verify-logs
```

These are separate maintenance actions, not commands to run on every startup. PII rotation first persists a recoverable keyring, then rewrites encrypted fields in one database transaction and invalidates sessions. Old ciphertext can still be read with its retained key version. Retired TLS and service keys remain DPAPI-wrapped for operator recovery. There is no automatic purge. The email lookup key also participates in checkout fingerprints. `rotate-lookup` reindexes decrypted email values and reconstructs and verifies stored checkout fingerprints before replacing them in one transaction. The database selects the committed key version, so a failed migration keeps its previous version usable. Previous keys remain protected in the lookup keyring. Never replace a key file manually with random bytes.

TLS rotation generates new private keys and certificates. Restart every service and API client using the new pins. Check the new CA fingerprint and explicitly remove obsolete local-root trust when appropriate. No browser trust changes are automatic. A real public domain/ACME certificate is still a separate deployment decision.

If an application compromise is suspected, stop traffic, copy the signed log checkpoint and affected backup metadata to protected external storage, preserve the runtime for investigation, rotate affected keys, revoke sessions, reset compromised account credentials and restore from a verified clean backup as needed. Use `rotate-lookup` for the coordinated reindex/fingerprint migration. Use `manage.py reset-account EMAIL` for a compromised or lost account factor; it prompts for a new passphrase, invalidates existing sessions and pending challenges, removes old MFA material and issues a new private enrollment ticket for staff. PostgreSQL maintenance that needs elevated grants prompts for the migration administrator password and does not store it. Do not delete the active audit chain to hide errors.

The local operator reviews `runtime/audit/alert.json` and service status daily and after a demonstration. At 128 MiB the active log refuses new app traffic. Stop services, verify and archive the **whole** chain with its public key and signed head, keep an external checkpoint, then initialize a separately identified new history under operator control. Keep archived histories according to the team's chosen retention policy. A crash between an event flush and checkpoint replacement causes a startup refusal and needs operator review; it is not silently repaired.

## Native Windows setup for later

You deferred this setup. Previewing it is safe and makes no operating-system changes.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-services.ps1
```

The actual `-Install` path is prepared for an administrator and deliberately leaves services stopped. It uses the fresh directory `C:\ProgramData\MarketSquare`, refuses an existing installation, builds a separate Python runtime, splits role directories, creates service identities and job limits, provisions two fixed NTFS VHD volumes and adds Windows Service Hardening rules. It does not enable BitLocker, install certificate trust or deploy Docker.

Before activation, an administrator must review and test the installation on this Windows host. Verify each service's identity, actual allowed and denied filesystem access, external and forbidden-loopback egress from inside that identity, legitimate gateway/scanner/collector connections, disk-volume bounds, signature freshness and restart behavior. The unactivated installer was syntax checked and its layout/runtime can be prepared without starting Windows services. Actual service enforcement is not claimed as tested while administrator setup is deferred. Do not describe this deployment as hardened until those checks pass.

The optional PostgreSQL migration is a separate explicit action with a migration administrator password prompted locally by `postgres-setup.py`. Runtime secrets never contain that administrator credential. Configure PostgreSQL to listen only on loopback, require verified TLS and SCRAM, restrict database/role combinations in `pg_hba.conf`, put its service under its own identity and protect its files. The provided tests build a disposable TLS cluster to exercise the backend; they do not install PostgreSQL for the live store.

## Dependency provenance and limitations

Talos release key fingerprint used for the ClamAV signature check was `5BADCA2665EF59DCF8A23D8B707F0DB480836771`, obtained from the official ClamAV download page. The engine archive hash and PostgreSQL archive hash are pinned in their setup scripts. PostgreSQL's Windows executable had a valid EnterpriseDB publisher signature. Python package hashes cover the downloaded Windows wheels, including transitive dependencies. Advisory results are dated evidence and must be rerun for future releases.

The selected protections reduce specific risks and have runnable tests. They do not prove the absence of every exploit. The operator account, host administrator, browser trust, optional PostgreSQL deployment and external copies of audit checkpoints remain explicit trust boundaries. The previously documented gateway/database crash window, D34, also remains outside these selected additions.
