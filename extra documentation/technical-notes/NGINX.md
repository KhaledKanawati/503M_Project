# Running Market Square behind Nginx

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.

The Docker deployment supersedes earlier Docker-deferred statements below. Native Windows activation limits remain as dated; Docker roles use their own Linux UIDs, networks and volumes.

The Windows setup uses Nginx as the entry point, Cheroot for private HTTPS services, ClamAV and the existing SQLite databases. The image broker and signed audit collector are separate services. An optional PostgreSQL backend is supplied. Docker and administrator setup remain deferred. Read HARDENING.md for the current controls and activation limits.

## First start on Windows

Stop any older `run.py` process with Ctrl+C. Extract the current ZIP, open PowerShell in its `marketplace` folder, and run the following.

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-test.lock
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-nginx.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-clamav.ps1
& .\.venv\Scripts\python.exe run.py --prepare-certificates
```

The execution-policy setting applies to that installer process. The script downloads the pinned official Windows Nginx archive and checks its checksum before installing it locally. It requests no administrator access.

Trust `runtime/certificates/marketplace.cer` as described in README.md. Firefox can import it through Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import. Trust the certificate from this extracted project's actual runtime folder. Nginx uses that same local site certificate, so browser trust is still a required one-time step.

Start the application.

```powershell
& .\.venv\Scripts\python.exe run.py
```

Open **https://127.0.0.1:8443**. Port 8080 provides an HTTP-to-HTTPS redirect. The browser app, API requests, Postman requests and staff terminal all use the Nginx address. The normal site remains local to this computer.

## Later starts

```powershell
& .\.venv\Scripts\python.exe run.py
```

The launcher creates fresh proxy credentials, starts ClamAV, the signed collector, image broker, private gateway and marketplace, validates Nginx configuration, then starts Nginx. Ctrl+C stops the stack. If a child process exits, the launcher shuts down the remaining stack. The existing account and order data remains in the runtime directory.

For another fresh demo, use a distinct runtime directory and trust its certificate.

```powershell
& .\.venv\Scripts\python.exe run.py --runtime runtime/demo-two --port 18443 --http-port 18080
```

An existing Nginx installation can be selected with `--nginx C:\path\to\nginx.exe` or the `MARKET_NGINX` environment variable. Linux installations can use an installed `nginx` executable. A separate Linux deployment with dedicated service accounts or containers remains a decision item in the review.

## Traffic and trust boundaries

```text
Browser or staff terminal
        |
        | HTTPS, local port 8443
        v
Nginx
        |
        | certificate-verified HTTPS plus private proxy credential
        v
Marketplace on 127.0.0.1 and an assigned internal port
        |
        | pinned HTTPS plus timestamped request and response HMAC
        v
Gateway on 127.0.0.1 and an assigned internal port
```

The Python listeners have no LAN-facing bind address. A direct marketplace call also fails without the proxy credential. Nginx overwrites the client-IP field used by rate limits and strips ordinary forwarding headers. The gateway exposes only its authenticated charge API. Its port is assigned internally by default, so the old browser URL on 9443 is no longer part of normal use.

Local processes running as the operator can still read files that operator owns. Dedicated identities, containers and OS network restrictions would add another isolation boundary and appear as D04–D06 in the review.

## Configuration and limits

The reviewed source template is `nginx/nginx.conf.template`. The generated `runtime/nginx/nginx.conf` contains a launch-specific secret and stays out of the submission ZIP and source control. Keep this generated file private. Use `nginx -t` for configuration checks. Avoid `nginx -T` in shared logs because it prints the secret configuration.

| Control | Value |
| --- | --- |
| Ordinary request body | 16 KiB at Nginx and Flask |
| Product photo body | 5 MiB at Nginx and Flask |
| Decoded image | 12 megapixels and 6000 pixels per side |
| Stored image edge | At most 1600 pixels |
| Seller stored-photo quota | 20 MiB |
| Upload attempts | 20 per account per five minutes |
| Client body read gap | 15 seconds |
| Client header timeout | 10 seconds |
| Connections per IP | 32 |
| Keep-alive | 15 seconds, 100 requests |
| Nginx upstream connect/read | 5 seconds / 30 seconds |
| WSGI worker threads per service | 8 minimum, 16 maximum |
| TLS | 1.2 and 1.3 |

Nginx buffers request bodies before passing them upstream, adds security headers even on its own errors, verifies upstream TLS and disables automatic upstream retries. There are no filesystem storage aliases or executable-file handlers. The legacy upload/file paths are denied, and photos are read through their guarded database routes.

Temporary directories and logs sit under `runtime/nginx`. They are unreachable from the website. A dedicated bounded partition and log retention are still deployment decisions, D03 and D12. Timeouts limit gaps between operations and upstream waits. They do not impose a hard CPU execution deadline on an image decoder.

## Testing the proxy

```powershell
& .\.venv\Scripts\python.exe -m pytest -q
& .\.venv\Scripts\python.exe -m pytest -v tests/test_nginx.py tests/test_proxy.py
& .\.venv\Scripts\python.exe -m pytest -q -s tests/test_nginx.py -k showcase
```

The Nginx tests launch temporary proxy and WSGI processes with disposable databases. They require the Nginx executable and localhost socket access. The main suite also includes the existing application-level security tests.

With a fresh demo running, the browser test in README.md uses `https://127.0.0.1:8443`. The storefront, product-photo prompt, photo replacement/removal, checkout and order fulfillment were exercised through Nginx during this update.

## Logs and troubleshooting

The application prints structured authorization and business events in the server terminal. `runtime/nginx/logs/access.log` records edge statuses, method, byte count and request IDs without query strings, bodies or cookies. Nginx diagnostics are in `runtime/nginx/logs/error.log`. Server version numbers and application stack traces are excluded from responses.

If startup asks for Nginx, run the installer command above. If a port is already occupied, stop the older demo or select distinct `--port` and `--http-port` values. A browser certificate warning requires trusting the matching local CA. It cannot be resolved by installing Nginx alone. A generic 502 can mean the proxy could not verify or reach the backend, and is intentionally a denial rather than an unverified connection.

Nginx's upstream documentation describes the Windows build as having platform limitations, including limited worker scalability. The packaged configuration is for the local course demonstration. A public deployment needs a reviewed host/domain, trusted certificate lifecycle, identities, network rules and operational monitoring.

Official references are [Nginx for Windows](https://nginx.org/en/docs/windows.html), [Nginx request limits](https://nginx.org/en/docs/http/ngx_http_core_module.html), [Nginx proxy controls](https://nginx.org/en/docs/http/ngx_http_proxy_module.html), and [Cheroot TLS support](https://cheroot.cherrypy.dev/en/latest/pkg/cheroot.ssl.builtin/).

## Separate image origin

The store uses 127.0.0.1 and image URLs use localhost on port 8444. Different hostnames keep host-only session cookies off image requests. Nginx strips Cookie and Authorization at the media listener and hides Set-Cookie responses. It serves only signed `/media/` URLs there, with restrictive headers and no filesystem alias. The storefront listener refuses `/media/` routes. Public and owner preview URLs expire after 60 seconds, and private previews require the original owner session to remain active.

Use `--media-port` if 8444 is occupied. The app generates its CSP and signed URLs for that exact port. Do not use the localhost spelling as the storefront address; Nginx redirects it to 127.0.0.1 to preserve the cookie separation.

## Planner review on 24 November 2026

The edge now adds request budgets: login 5 requests/second with burst 20, checkout/quote 10/second with burst 40, and public product routes 20/second with burst 80. These supplement connection limits and durable application budgets. Edge rejections return 429 JSON; normal traffic resumes as tokens refill. The app separately shares 180 catalog list/detail reads per trusted client IP per 60 seconds. The new live edge test verifies rejection and recovery. These are course-demo bounds, not a distributed-denial-of-service guarantee.
