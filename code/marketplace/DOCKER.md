# Run Market Square with Docker

You can start the complete server directly with `docker compose up --build -d --wait --wait-timeout 1200`. This includes Nginx, the API services, storage, image processing, audit collector and scanner. The Python launcher is a convenience for operator commands. Use `python docker.py verify --comprehensive --browser` for the full main request journey and additional course scenarios. See HTTP_REVIEW.md for current results.

Docker runs the same shop and APIs in separate Linux containers. Nginx is the entry point; the marketplace, gateway, image services and audit collector stay private. The frontend is still ordinary HTML, CSS and JavaScript served by Flask, so there is no frontend build step.

The Docker store has its own named volumes. It starts with the README's demo accounts, products and coupons and keeps changes between restarts. It does **not** import the existing Windows store or its DPAPI keys. The native Windows launcher remains available; stop one deployment before starting the other because they use the same browser ports.

## First start on Windows

Install [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) with the WSL 2 backend and Linux containers. Complete any requested Windows restart. Open Docker Desktop and wait until its engine is running. Python 3.11 is sufficient for the host commands below; no host pip installation, Nginx installation or ClamAV installation is needed for Docker.

Open PowerShell in the extracted `marketplace` folder. Check that `docker.py` and `compose.yaml` are there, then run:

```powershell
docker info
docker compose version
python docker.py start
```

The first start downloads pinned images, builds the application and downloads signed malware definitions. It can take several minutes. ClamAV needs substantial memory; the scanner and updater each have a 3 GiB maximum, and other services have smaller limits. Allow about 10 GiB for the Docker VM when your machine has sufficient RAM. The tested machine has 32 GiB physical RAM and about 16 GiB available to Docker. [ClamAV documents its memory requirements](https://docs.clamav.net/manual/Installing/Docker.html).

The scanner waits for the main, daily and bytecode databases to finish downloading and validating before accepting uploads.

Open **https://127.0.0.1:8443**. The terminal can be closed after the start command finishes because containers run in the background. Port 8080 redirects HTTP to HTTPS; `https://localhost:8444` is the separate image origin, not another store. Backend ports are not published.

### Trust the correct local certificate

The start command exports only the public browser certificates into `docker-runtime/market-square/certificates`. The Docker certificate differs from the native runtime's certificate. To trust this local CA for your Windows account, run:

```powershell
Import-Certificate -FilePath (Resolve-Path .\docker-runtime\market-square\certificates\marketplace.cer).Path -CertStoreLocation 'Cert:\CurrentUser\Root'
```

Restart Chrome after importing it. Firefox may also require its setting to trust third-party roots installed in Windows, or a direct Authorities import of this same certificate. The CA is constrained to localhost and 127.0.0.1; its signing key is discarded during generation. Do not disable certificate verification. When using `--project NAME`, the export folder contains that project name instead. TLS rotation requires exporting and trusting the new certificate again.

## Use the shop and staff APIs

Use the README's seeded Buyer and Seller accounts in the browser. Product details, stock, photos, cart, account settings, coupons, checkout and fulfillment work through the same API code in both deployments. Test-card labels are exactly `TEST-APPROVE` and `TEST-DECLINE`.

Admin and Finance business actions remain API-only. You can use Postman with `openapi.json` and the exported `marketplace.pem` as the CA certificate. For guided terminal menus, install the Windows client dependencies once and run:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
& .\.venv\Scripts\python.exe staff.py admin --runtime .\docker-runtime\market-square
& .\.venv\Scripts\python.exe staff.py finance --runtime .\docker-runtime\market-square
```

For initial staff authenticator enrollment, retrieve a private one-use ticket in a separate operator terminal:

```powershell
python docker.py tickets
```

This renews tickets only for staff who have not enrolled. Paste the matching ticket into the terminal client's private prompt or the staff authentication screen. Do not put tickets in the report, screenshots or shared logs. Admin must change both default email and password before business operations. Save the ten recovery codes privately.

## Stop and restart

```powershell
python docker.py status
python docker.py logs
python docker.py stop
python docker.py start
```

Stop removes this project's containers and networks while preserving all store volumes. Start verifies the existing key/configuration checkpoint and keeps the existing accounts and orders. Do not delete the volumes or run a general Docker prune to reset the demonstration.

## Test the deployment

Stop the normal store before the disposable live verifier so its ports and fixed private subnets are free:

```powershell
python docker.py stop
python docker.py unit-tests
python docker.py verify
python docker.py start
```

`unit-tests` builds a separate Linux verification image and runs the selected cross-platform functional and attack suites without network access. Windows-only DPAPI, native service and Windows PostgreSQL tests belong to the separate full Windows suite described in README.md.

`verify` creates its own randomly named check project, verifies real UIDs/capabilities/seccomp/cgroup limits/read-only mounts, tests denied backend egress and cross-service access, then runs actual HTTPS buyer/seller/staff/photo/checkout/fulfillment and negative cases. It also checks scanner rejection and scanner outage behavior. It removes only that fresh check project's volumes afterwards. The normal store is not reseeded. Results are saved under `docker-runtime/verification/`.

For the additional Chrome walkthrough, install Node.js and Playwright as described in README.md, then run `python docker.py verify --browser`. Browser acceptance of the local certificate is limited to the isolated test contexts; the Python verifier checks the exported CA normally. Staff MFA is also exercised by the HTTPS verifier.

The archived release evidence is in `evidence/history/docker-verification.json`, its referenced JUnit files and advisory records. Successful tests establish the tested behaviors, not immunity to every possible attack.

## Back up and recover

Stop the store first. Choose an existing private folder and a new filename. The passphrase is prompted privately and is not passed on the command line.

```powershell
python docker.py stop
python docker.py backup --file C:\Backups\market-docker.msqb
python docker.py verify-backup --file C:\Backups\market-docker.msqb
python docker.py restore --project market-square-restored --file C:\Backups\market-docker.msqb
python docker.py start --project market-square-restored
```

Docker backups use Argon2id and authenticated AES-GCM encryption. They contain the databases, private keys, operator material and signed audit history, with a 512 MiB plaintext limit. They omit malware definitions, which are downloaded and verified again. Backups never overwrite an existing file; restore requires a new project with empty volumes. A restore invalidates sessions, pending challenges, old enrollment tickets and recovery codes. Existing staff TOTP remains usable; use the offline account recovery command below if the factor is lost.

Keep the encrypted archive and passphrase in separate protected places. Test a restore before relying on a backup. Native `.msqb` and Docker `.msqb` archives have different authenticated formats and restore commands; they are not interchangeable.

## Offline maintenance

Keep a verified encrypted backup before changing keys. Stop the entire store first. Run only the maintenance operation you need, then restart all services.

```powershell
python docker.py rotate-pii
python docker.py rotate-lookup
python docker.py rotate-service-keys
python docker.py rotate-tls
python docker.py verify-logs
python docker.py reset-account --email finance@market.example
```

PII rotation keeps a versioned private keyring, reencrypts customer fields in a transaction and revokes sessions. Lookup rotation reindexes email digests and checks/rebuilds checkout fingerprints in one transaction. Previous PII/lookup versions remain recoverable in their keyrings. Service-key rotation updates each legitimate participant and the proxy configuration offline. Preserve a backup to recover retired TLS and service identities; they are not automatically published or purged.

Account recovery prompts for a new passphrase and removes the old sessions, TOTP and recovery codes for that account. Staff can enroll again with `python docker.py tickets`. This is a local operator capability, not a public reset API and not an Admin business permission.

When a source update changes the edge rules or topology, startup refuses the stale configuration. After stopping the store and reviewing/building the update, run `python docker.py refresh-edge`, then start it again. Review image/dependency pins, build, scan and rerun the tests for each security update. A digest pin prevents an unreviewed tag change; it does not make an old image safe indefinitely.

## Security boundaries

The long-running containers use distinct numeric users, read-only root filesystems, dropped capabilities, no-new-privileges, finite CPU/memory/process/file limits and bounded temporary storage. [Compose documents these controls](https://docs.docker.com/reference/compose-file/services/). No container mounts the Docker socket or a host directory. Only Nginx publishes local ports. Each database and collector signing key has a separate volume, and services mount only their own secrets.

Six [`internal` networks](https://docs.docker.com/reference/compose-file/networks/#internal) limit which services share a link. HTTPS certificate checks, exact peer addresses and separate request MACs still apply on those links. Marketplace and gateway audit channels use different credentials; the collector sets the producer identity. The decoder reaches ClamAV through a separate TLS relay. Only the relay and scanner share a network namespace; the raw ClamAV port is loopback-only, and their files, keys and processes remain separate. The signature updater has an outbound-only role and no application/database network.

The initialization and maintenance profiles are short-lived, networkless trusted operator tools with access to private state. The Docker daemon and host administrator remain trusted: Docker administration is stronger than an application Admin account. The containers share the Linux kernel, and a container escape is still a host risk. Keep Docker Desktop, WSL and the host patched.

Persistent named volumes share the Docker VM disk; Compose does not enforce a portable per-volume disk quota here. Photo quotas, body/temporary/log bounds, backlog limits and disk-pressure refusal reduce growth, but the operator must monitor the VM disk and archive verified audit history. A complete rollback by a trusted host/collector administrator needs an external audit checkpoint to detect it. Distributed paid-stock hoarding, stolen live bearer capabilities, full cross-database payment-crash reconciliation (D34) and the customer-data retention/deletion policy (D31) retain the documented limits.

## If startup fails

- **Docker is not installed or not running:** start Docker Desktop, complete WSL setup/restart, then check `docker info`. The host command does not install or reconfigure Windows automatically.
- **Port or subnet is occupied:** stop the other native/Docker demo first. Do not stop an unrelated application automatically. Fixed subnets must match topology.py and compose.yaml if an operator changes them.
- **Definitions are unavailable/stale:** inspect `python docker.py logs` and the updater state. Fresh signatures are required; the stack does not treat scanner failure as clean.
- **Low memory or unhealthy container:** check Docker resources and logs. Do not remove limits or bypass scanning to make startup green.
- **Key/configuration checkpoint mismatch:** retain the volumes and backup. Restore the matching state or review the stopped update; do not delete a key and let a new one be generated against existing encrypted data.
- **Certificate warning:** export and import the certificate belonging to this exact project. An old native or restored project's CA will not establish trust in a different runtime.
