# Course security review and implementation choices

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.

The Docker deployment supersedes earlier Docker-deferred statements below. Native Windows activation limits remain as dated; Docker roles use their own Linux UIDs, networks and volumes.

Course material reviewed on 19 November 2026 and selected hardening updated on 20 November 2026 against the supplied course folder and the current photo-enabled Market Square source. Nginx now provides the storefront entry point. Both Python services use loopback-only Cheroot WSGI listeners with TLS. The marketplace also checks a private credential supplied by Nginx before accepting a request.

The review found additional practices in the slides that require a product or deployment decision. They appear with decision IDs below. Existing defenses and equivalent designs are recorded separately so you can see exactly what the application enforces. Passing tests establish the observed behavior of those scenarios. They cannot establish immunity to every attack or certify an operating system, third-party library, or future configuration.


## Selected decisions and current activation

The team selected D01–D07, D11–D14 and D22–D26. Docker was deferred. The operator also deferred administrator service/firewall/volume installation and BitLocker. HARDENING.md is the current per-decision implementation and operating record. It distinguishes running application controls, the tested optional PostgreSQL backend and prepared host configuration that has not been activated. The original decision descriptions below retain their course page references.

Implemented code includes a bounded external image decoder, authenticated broker, fail-closed ClamAV scanning, stored-photo rescans, separate signed media URLs, signed audit chains and local alerts, durable audit delivery, staff MFA with operator enrollment tickets, Argon2id migration, DPAPI, versioned key rotation, encrypted backups and dependency hash locks/advisory scans. Running processes still share the operator identity until the deferred native setup is reviewed and activated. The normal store continues to use SQLite unless migrated.

## Materials reviewed

References below use PDF page numbers, which sometimes differ from the number printed inside a slide. The review processed all 618 PDF pages, including the six-page project brief, and the Rolla Word exercise. Low-text pages were also rendered and inspected, including the command-injection diagrams and shell testing examples. Repeated practices are consolidated in this document.

| Supplied document | Pages | Review focus |
| --- | --- | --- |
| Access_Control_Attacks.pdf | 47 | All eight access attacks, eleven authorization recommendations, RBAC and ABAC examples, fail-closed handling and tests |
| API_security_OWASP_Top10_Flask.pdf | 43 | Object, authentication, property and function authorization, resource consumption, sensitive flows and SSRF |
| Authentication.pdf | 57 | Sessions, JWT, OAuth, OIDC, credential attacks and authentication and recovery cheat sheets |
| Business_Logic_Vulnerabilities_illustrated.pdf | 36 | Nine illustrated cases, workflow, money, derived totals, races, automated purchases and AI refunds |
| check point 1.pdf | 38 | SQL, web and GenAI inventory, upload and path handling, Nginx and file defense recap |
| Command Injection.pdf | 22 | In-band, blind, delay, output redirection and outbound probes, safe APIs and argument lists |
| Cryptographic_failures_revised.pdf | 61 | Hashes, encryption, randomness, keys, vaults, TLS, Nginx and library failures |
| CSRF_revised.pdf | 27 | Cookie and token storage, origin, session-bound CSRF, SameSite and XSS interactions |
| File_security.pdf | 79 | Request handling, traversal, execution handlers, all five resource limits, quarantine, image rebuilding, scanning and downloads |
| Software_Security_OWASP_Top10_2025.pdf | 27 | All ten web categories and all ten GenAI categories |
| SQL_Injection.pdf | 48 | In-band, inference, timing, OOB, stacked and second-order variants, parameters and least privilege |
| SSRF.pdf | 29 | Internal targets, parser tricks, redirects, DNS rebinding, fixed destinations, egress and isolated fetchers |
| Threat Modeling Lecture 1 PDF | 61 | DFDs, scope, actors, assumptions, STRIDE, attack trees, abuse cases, LINDDUN and threat register |
| XSS.pdf | 37 | Reflected, stored and DOM cases, contexts, sinks, sanitizers, cookie protection and CSP |
| Project_2026.pdf | 6 | Role matrix, P1–P4, money, order states, concurrent checkout, gateway, logs and submission |
| Threat Modeling Exercise Rolla E-Scooters.docx | Word handout | Identity, payment callbacks, device trust, claims, telemetry, staff privileges, retention and threat-model exercises |

## Nginx controls implemented in this update

| Practice from the slides | Current implementation | Source |
| --- | --- | --- |
| Front-facing reverse proxy and internal WSGI service | `run.py` starts Nginx, marketplace and gateway. Only Nginx is the intended browser/API entry point. | File Security pp. 24–27, 41, 48, 54 and Check Point pp. 24–27 |
| Bind the app to loopback | Both WSGI servers bind exclusively to `127.0.0.1`, with ephemeral ports by default. | File Security pp. 41, 54 |
| Prevent a caller bypassing edge controls | Marketplace requests also require Nginx's launch-specific secret header. A direct request with a guessed header receives 403. The gateway requires its existing timestamped HMAC. | File Security p. 54 and API Security pp. 9, 14 |
| Use a WSGI server for deployment | Cheroot supplies bounded worker pools and HTTPS on Windows. The slides' Gunicorn example targets Unix. This is a platform-specific implementation choice. | File Security pp. 24–25 and Check Point p. 24 |
| Validate before applying server configuration | The launcher invokes `nginx -t` before starting the proxy. | File Security p. 26 and Crypto p. 59 |
| TLS 1.2 and 1.3, modern TLS 1.2 ciphers | Explicit protocols and ECDHE/AEAD suites for the EC certificate, HSTS, tickets disabled, and private-key files in runtime storage. | Crypto pp. 7, 53, 55, 58–59 |
| HTTPS between components and verify certificates | Nginx verifies the marketplace certificate against its local CA. The marketplace pins the gateway certificate and authenticates messages. Wrong upstream trust produces a generic 502. | Crypto pp. 2, 5, 38 and Threat Modeling pp. 29–33 |
| HTTP to HTTPS navigation | Local port 8080 redirects to a fixed HTTPS destination on 8443. The client cannot choose the destination with a forged Host header. | Crypto pp. 7, 58 |
| Bound bytes at the edge and in Flask | Nginx allows 16 KiB for normal bodies and 5 MiB for the product-photo route. Flask retains the corresponding limits. | File Security pp. 40, 42, 54–55 and API Security pp. 23, 26–27 |
| Bound slow uploads and connections | Header, body, keep-alive, send and upstream timeouts, a per-IP connection cap, bounded WSGI workers, and request buffering. Body timeout measures the gap between reads. | File Security pp. 54–55 and API Security pp. 23, 27 |
| Keep temp data unreachable | Nginx body and proxy directories remain under private runtime storage, without a served filesystem mapping. Dedicated disk quotas remain decision D03. | File Security pp. 55, 58 |
| Avoid upload-handler and alias traps | Nginx has no PHP/CGI/FastCGI execution location or storage alias. `^~` blocks deny legacy `/files/`, `/uploads/`, `/runtime/` and `/nginx/` paths. Photos continue through authorized database routes. | File Security pp. 28–39, 47–52 and Check Point pp. 25–26 |
| Security headers on error responses | Edge and upstream responses receive CSP, nosniff, frame denial, referrer policy, permissions policy, HSTS and no-store. Generic JSON errors preserve usable UI messages. | File Security pp. 51, 56 and XSS pp. 31, 34 |
| Preserve the real client IP safely | Nginx overwrites private forwarding fields. The backend accepts the client IP only after checking its proxy credential and loopback peer, and strips ordinary forwarding headers. | Access Control pp. 20, 30 and API Security pp. 26–27 |
| Log decisions without secrets | Edge access records contain time, request ID, method, status and byte count. They omit URI, query, body, credentials and cookies. Backend policy logs remain active. | File Security p. 56, Access Control p. 21 and Web Top 10 p. 13 |
| Verify package integrity | The Windows installer downloads Nginx from its official HTTPS distribution and checks a pinned SHA-256 before extraction. Version updates require reviewing that pin. | Web Top 10 pp. 7, 12 |

The native Windows deployment shares the user's operating-system account. Loopback binding and the proxy credential protect network entry. Dedicated service identities, containers, OS egress controls and hard resource isolation remain choices D04–D06. Nginx for Windows has upstream platform limitations and is suited here to the local course demonstration.

## Existing application controls rechecked

| Area and slide practice | Current code and behavior | Evidence |
| --- | --- | --- |
| Least privilege, explicit grants and separation of duties | `market/policy.json` lists each action's roles. Admin and Finance retain separate powers. Buyer/seller dual membership follows the brief. | `test_accounts.py`, `test_slide_access.py`, live showcase |
| Deny by default | Unknown routes are rejected. Startup refuses an unbound Flask route. Missing or malformed policy data denies access. | `test_surface.py` and `test_catalog.py` |
| Authorization on every verb and step | `guard()` wraps every marketplace handler. Wrong verbs and method-override headers do not grant access. | `test_slide_access.py` and Nginx live showcase |
| Attribute checks after role checks | P1 ownership, P2 verification, P3 self-dealing and P4 order state use database/session values in the operation transaction. | `market/policy.py` and policy tests |
| Resource-scoped lists and details | Seller products, orders and preview photos are scoped to their owner. Buyers access their own orders. Random IDs supplement these checks. | Catalog, account, order and photo tests |
| Permission failure and safe rollback | Missing resources, bad policy evaluation and failed state transitions fail closed. Business writes roll back on exceptions. | `test_surface.py`, `test_checkout.py`, `test_slide_flows.py` |
| Server-side authority | Cookies, role fields, Referer and routing headers cannot supply trusted roles, owners or order states. | `test_slide_access.py` |
| Opaque random sessions | CSPRNG tokens identify records stored by digest, with server expiry and rotation at login. | `market/accounts.py`, `test_accounts.py` |
| Session termination | Logout, suspension and credential changes revoke server sessions. Suspension is reread per request. | Account and access tests |
| Cookie protection | Host-only `__Host-` session cookie uses Secure, HttpOnly, SameSite=Lax and `/`. Browser code does not store a session token in localStorage. | Account tests and browser walkthrough |
| CSRF | Every marketplace write requires the session's unpredictable token. Origin and fetch-site checks add protection, including photo PUT and DELETE. | Account, surface, photo and Nginx tests |
| Reauthentication | Changing a password and initial Admin credentials requires the current password. Checkout-specific reauthentication remains D16. | Account and slide-access tests |
| Password policy | 14–128 characters, Unicode and spaces allowed, no composition rules, and a 30,000-entry leaked-password blocklist that also rejects padded and repeated forms (D15 partly closed on 30 November; no online breach lookup). | `password_value()` and account tests |
| Password storage | Salted Argon2id with 64 MiB, three iterations and one lane. Legacy hashes upgrade only after successful login, implementing D14. | `market/crypto.py`, crypto p. 11 |
| Generic account errors | Invalid login and suspended or unknown accounts share a message. Registration returns a generic outcome and performs password hashing. | `test_accounts.py` |
| Automated guessing | Per-IP and per-account login counters, bounded JSON, no batched-login API, plus per-account quote and checkout limits. | Account and slide-flow tests |
| Data minimization | Explicit serializers expose chosen fields. Sellers do not receive private coupon codes or failed-order shipping addresses. Finance receives payment fields. | Catalog, checkout and access tests |
| Request field allowlists | Extra fields, duplicate JSON keys, bad types, nonfinite numbers, unbounded arrays, malformed IDs and invalid dates are rejected. | `market/http.py` and input suites |
| Parameterized SQL | Values are bound, including values stored earlier. Search wildcards are escaped as literals. | SQL probe and second-order tests |
| Safe SQL identifiers | Sorting uses a fixed mapping of SQL fragments. Client text never becomes a column or sort-direction expression. | `test_photos.py` catalog filter test |
| Command execution | Request handlers use platform APIs and never invoke a shell. Nginx lifecycle commands receive fixed argument lists from the operator launcher. | Slide-input tests and source review |
| Fixed outbound destination | Payment client connects only to the configured loopback gateway, without redirects, proxy environment use or client-selected URLs. | Gateway, SSRF and input tests |
| Output handling | UI user data is inserted through textContent and value properties. Product image URLs are built from validated IDs. No rich-text HTML is accepted. | Surface tests and browser XSS checks |
| CSP | Only same-origin scripts, styles, images and connections are allowed. Inline scripts, framing, base changes and off-origin form actions are restricted. | Surface and Nginx header tests |
| Encryption | PII and addresses use AES-256-GCM with fresh nonces and record/field binding. Session digests and lookup keys have separate purposes. | `market/crypto.py`, ciphertext-swap tests |
| Key generation and storage | CSPRNG keys live outside web assets and databases. The ZIP excludes runtime and keys. Vaults, rotation and stronger OS separation remain choices. | `market/local.py`, packaging checks |
| Signed payments | Request and response HMACs bind exact bytes, purpose, method, path and timestamp. Response validation binds amount, currency, key, request digest and decision. | `test_gateway.py`, live tests |
| Server-calculated money | Integer cents and half-up discounts are calculated from database prices and the final cart. Client totals and approval flags are rejected. | Checkout, coupon and showcase tests |
| Valid purchase inputs | Positive quantities, stock bounds, one seller, public active products, supported cards and bounded inputs are checked at checkout. | Checkout and slide-flow tests |
| Atomic stock and coupon updates | Serialized write transactions, conditional updates and uniqueness constraints stop last-item, last-use and repeat-buyer races. | Concurrent tests through direct HTTPS and Nginx |
| Idempotency | Buyer retry keys bind their original inputs. Gateway keys are scoped and charge IDs cannot attach to two orders. | Checkout, gateway and live tests |
| Workflow | Paid or Failed comes from verified payment. Only the owning seller ships Paid, and only the owning buyer confirms Shipped. | Order and live showcase tests |
| Declines | A declined charge records Failed while stock and coupon usage stay unchanged. | Checkout and live showcase tests |
| Safe exceptions | Browser-facing errors omit stack traces, SQL, paths and secrets. Nginx does not automatically retry state-changing upstream requests. | Surface, failure and Nginx tests |
| Required audit events | Login outcomes, authorization decisions and deciding policies, Admin actions, payment outcomes and order changes are recorded. | Account and showcase evidence |
| Threat model | Existing DFD, trust boundaries, assets, actors, assumptions, STRIDE register and attack tree remain in THREAT_MODEL.docx Part I. This update adds the proxy boundary. | THREAT_MODEL.docx and this review |

## Product photo controls and differences from the file-server example

| Practice | Current result | Evidence or decision |
| --- | --- | --- |
| Authenticated upload owner | Owner comes from the session and product row. Other sellers cannot upload, remove or preview that product's photo. | `test_photos.py` and Nginx tests |
| Declared type treated as a claim | Only JPEG and PNG decoder formats are enabled and must agree with the declared MIME type. Header-only disguises fail. | File spoof and malformed-image tests |
| Filename cannot select storage | The raw-byte API ignores Content-Disposition filenames entirely. A product UUID selects a database row. There is no user-selected disk filename. | Traversal filenames in upload tests |
| Filename-extension checks | The slides' multipart extension checks are replaced by a raw-byte interface without a filename field, format-restricted decoding and fixed JPEG output. This does not claim to enforce original extensions. | Equivalent design, File Security pp. 46–47, 59–64, 70 |
| Quarantine before publication | Raw bytes are decoded in private memory. Only complete rebuilt bytes enter SQLite in the guarded transaction. They have no served location while unvalidated. | Equivalent design, File Security pp. 58, 61, 67 |
| Atomic publication and replacement | Commit exposes the complete new JPEG. Rejection retains the previous photo. No half-written public file or orphan disk file is created. | Rewrite, replacement and quota tests |
| Pixel-only reconstruction | Verify, reopen, fully load, orient, resize, copy onto a fresh RGB canvas, and save JPEG. Tails, metadata and EXIF do not survive. | Metadata and trailing-byte tests |
| Five resource limits | Nginx bytes and timeout, Flask bytes, decoded pixel and dimension limits, and per-seller stored-byte quota are enforced. | Nginx, pixel, size and quota tests |
| Animation and active formats | Animated PNG, SVG, HTML, GIF, PDF and unsupported formats are rejected. Only still JPEG/PNG input is supported. | `test_photos.py` |
| Public versus private read policy | Published photos from active sellers are public. Draft preview needs the owner session. Unpublishing and suspension remove public access. | Visibility, publication and suspension tests |
| Fixed output media and nosniff | Generated output is image/jpeg with nosniff. Source scripts, filenames and MIME guesses never choose an execution handler. | Photo and Nginx tests |
| Inline photo display | Rebuilt raster images display inside the store. The slides' general attachment-only download pattern would change this browsing feature. Separate-origin media now implements D07 and optional original-file downloads are D09. | Intentional feature-specific design |
| No direct storage URL | Nginx serves no SQLite or upload directory. Authorized API handlers fetch the stored bytes. | Private-path and traversal probes |
| Parser sandbox | Decoding runs in a killable external process behind an authenticated HTTPS broker. Job limits precede hostile input. Separate OS identity awaits deferred activation. | D01 |
| Malware scanner | ClamAV scans raw and reconstructed bytes and existing stored images. Outages and stale definitions fail closed. Host antivirus remains a separate product. | D02 |
| Detailed upload rejection events | Authorization and rate-limit denials are logged. Accepted writes log product/action. Byte size, detected format and a structured content-rejection reason are additional work. | D10 |
| Temp filesystem containment | Temporary paths are private, with byte/time/connection bounds. Dedicated partition or hard aggregate temp quota has not been provisioned. | D03 |

## Course decision inventory

These changes are extracted from the supplied material. They have not been silently added. Each ID can be approved individually. Where a slide gives an example, its exact value or technology is recorded as an example rather than made into a new project requirement.

| ID | Practice and slide source | Current gap and what implementation would add |
| --- | --- | --- |
| D01 | Separate unprivileged image decoder with hard CPU/memory/time bounds. File Security pp. 63–65, 77 and API Security pp. 23, 27 | **Current status — Implemented with external decoder/job limits; OS identity deferred.** Move hostile image decoding out of the marketplace process, with a bounded worker and a timeout. The separate Windows service identity remains deferred; the decoder process and resource bounds now run. |
| D02 | ClamAV daemon, scan in quarantine, fail closed if unavailable, update signatures and rescan stored data. File Security pp. 48, 59, 66, 76 | **Current status — Implemented with ClamAV and stored-image rescans.** Add an AV service and operational updates. Signature scanning supplements rebuilding and does not replace it. |
| D03 | Dedicated bounded temp/quarantine storage. File Security pp. 55, 58 | **Current status — Prepared; bounded Windows volumes not activated.** Provision a separate volume or OS-enforced quota so buffered bodies and logs cannot fill the database disk. Private directories alone do not provide this resource isolation. |
| D04 | Dedicated service accounts, minimum filesystem rights and non-executable storage. File Security pp. 48, 52, 67, 77 and SQL pp. 46–47 | **Current status — Prepared; service identities/ACL deployment not activated.** Separate Nginx, marketplace, gateway and decoder identities and restrict each key/database. Current processes run as the local operator. Windows POSIX mode arguments alone do not prove restrictive Windows ACLs. |
| D05 | Containers or equivalent hard process and resource limits. API Security pp. 23, 27 | **Current status — Decoder/scanner jobs implemented; Docker deferred; service-wide jobs pending activation.** Add Docker/Linux deployment with private networks, no backend host-port publication, CPU/memory/PID/file-descriptor limits, bounded writable volumes and restart limits. |
| D06 | Default-deny OS/network egress. SSRF pp. 21, 23, 28 | **Current status — Prepared OS service restrictions; not activated.** Enforce outbound reachability independently of application validation. Current code fixes the gateway target, but the OS has no project-specific egress policy. |
| D07 | Separate media origin and sandbox policy. File Security pp. 71, 73, 76 | **Current status — Implemented separate cookie-free signed image origin.** Serve product images through a dedicated origin with no marketplace cookies and a restrictive media response policy. Private previews would need scoped authorization or signed URLs. |
| D08 | Authorized Nginx file streaming through internal locations and X-Accel-Redirect. File Security pp. 38–39, 44, 49–53, 71–74 | Migrate photo BLOBs to staged disk/object storage if large-file throughput warrants it. It also needs containment, matching alias slashes, permissions and cleanup. The current DB design avoids that filesystem surface. |
| D09 | Attachment-only arbitrary document downloads. File Security pp. 51, 53, 57, 65 | Add a separate download feature using octet-stream, attachment and nosniff if PDFs or other original files become necessary. Applying attachment-only handling to all catalog images would change the requested photo browsing. |
| D10 | Richer structured file audit events. File Security p. 56 | Add accepted byte count, actual decoded type, rejection stage and owner/product identifiers. Keep raw names, image contents and secrets out of logs. |
| D11 | Central append-only or tamper-evident audit storage. Access Control p. 21, Web Top 10 p. 13 and Threat Modeling pp. 36, 38 | **Current status — Implemented signed collector and durable delivery; OS account separation deferred.** Send events to a separately controlled log service or restricted collector so a compromised app cannot rewrite its history. |
| D12 | Monitoring, alerts, retention limits and a response owner. Access Control p. 21, Web Top 10 p. 13, Threat Modeling p. 38 | **Current status — Implemented local alerts and bounded segmented history; operator review required.** Add operational alerts for repeated denials, login abuse, abnormal volume, disk pressure and service failures, plus log rotation and incident handling. |
| D13 | MFA for sensitive accounts. Authentication p. 49, API Security p. 14 and Rolla staff example | **Current status — Implemented mandatory staff TOTP, operator ticket enrollment and one-use recovery.** Add a second factor and its enrollment, recovery and verification flow, particularly for staff. |
| D14 | Upgrade password hashing and rehash old accounts. Crypto pp. 11, 15–16 | **Current status — Implemented Argon2id and successful-login legacy rehash.** The slide recommends Argon2id first or scrypt N=2^17,r=8,p=1. The old baseline used scrypt N=2^15,r=8,p=3. New hashes now use Argon2id with 64 MiB, three iterations and one lane. Successful legacy logins migrate the stored hash. |
| D15 | Stronger weak/breached-password detection and optional pepper. API Security p. 14 and Crypto pp. 11–13 | Replace the small local weak-password set with a maintained blocklist or privacy-preserving breach check. A pepper requires secure storage and a rotation strategy. |
| D16 | Fresh proof of identity for sensitive transactions. Authentication p. 45 and CSRF pp. 26–27 | Require password/MFA or a recent-authentication window before selected checkout/address or staff actions. Current password changes already require the old password. |
| D17 | CAPTCHA, behavioral challenges, device signals, Tor/proxy restrictions. Authentication p. 49, API Security pp. 36–37, Business Logic pp. 29–30 | Add bot defenses and their usability/privacy tradeoffs. A User-Agent denylist by itself is easily forged. |
| D18 | Lifetime per-customer/product purchase caps and real-identity limits. API Security pp. 34–37 and Business Logic pp. 29–30 | Stop purchases spread across requests or throwaway accounts. Current stock checks and per-account rate limits do not enforce identity-based allocation. |
| D19 | Verified phone/card identity, fair queues or lotteries for scarce goods. Business Logic pp. 29–30 and Threat Modeling pp. 51, 60 | Add product-specific allocation rules and verification. The simulator has test labels shared by everyone, so real card identity requires a different integration. |
| D20 | Broader per-user operation quotas. API Security pp. 23, 27 | Add account, listing, publication and other durable-state quotas where needed. Current image bytes and sensitive-flow rates are bounded, but successful registrations and product creation can grow the database over time. |
| D21 | Runtime response-schema validation. API Security pp. 20–21 | Validate every serializer output against an enforced schema before sending it. Current responses are explicitly serialized and tested, with documented OpenAPI schemas. |
| D22 | Secret vault/HSM, least-privilege key identities and access audit. Crypto pp. 22–27 and Rolla internal design | **Current status — Implemented DPAPI and private-file ACLs; service separation/host audit activation deferred.** Move raw keys from operator-readable runtime files into a key service or OS secure store. Include soft-delete/purge protection and backup/recovery controls. |
| D23 | Key/certificate rotation and compromise response. Crypto pp. 16, 23, 61 | **Current status — Implemented versioned PII and lookup rotation, TLS/HMAC rotation and operator recovery.** Add versioned encryption keys, re-encryption, planned certificate rotation, revocation/reissue and incident-driven password/session reset procedures. Current local certificates regenerate near expiry, which requires renewed browser trust. |
| D24 | Encrypted backups and whole-disk protection. Crypto pp. 18–19 and Threat Modeling pp. 22, 49 | **Current status — Implemented verified encrypted backup/restore; BitLocker deferred.** Add encrypted backup/restore verification and host disk protection. Field encryption already protects selected PII but does not configure backups or BitLocker. |
| D25 | Database role/view least privilege. SQL pp. 46–47 and Check Point p. 19 | **Current status — Implemented and tested optional PostgreSQL roles/view; live SQLite migration deferred.** SQLite has no server-role permissions. A PostgreSQL deployment could separate schema migration, read/write roles, table grants and restricted views. |
| D26 | Supply-chain inventory, advisories, automated scanning and build integrity. Web Top 10 pp. 7, 12 and Access Control p. 19 | **Current status — Implemented hash locks, SBOM, advisory/source checks and repeatable check script.** Add an SBOM, dependency/security checks, locked hashes for Python packages, trusted build workflows, secret scanning and an update owner. Version pins and the Nginx archive checksum provide part of this. |
| D27 | WAF as an additional detection layer. SQL pp. 39, 47 and Check Point pp. 19, 37 | Add reviewed WAF rules and evaluate false positives. Parameter binding, encoding and authorization remain the primary defenses. |
| D28 | Browser-trusted public certificate and renewal. Crypto pp. 37–38, 58–59 | A real domain and CA/ACME deployment would remove per-machine local trust setup. The current localhost CA must be explicitly trusted by the operator's browser. |
| D29 | Post-quantum migration planning. Crypto pp. 3, 56 | Inventory long-lived confidentiality needs, assess hybrid key-exchange support in deployed TLS libraries, and test interoperability. No explicit hybrid group policy is configured. |
| D30 | Mutual TLS identities between services. Threat Modeling pp. 29–33 and Rolla internal design | Add client certificates as another service-authentication layer. Current transport verifies servers and uses the proxy secret or signed gateway messages for client authentication. |
| D31 | LINDDUN review and data-retention controls. Threat Modeling pp. 19–22, 35, 55–57 and Rolla history/receipt example | Define retention, privacy notices, user access/deletion and minimization for contact data, addresses and audit records. Current threat modeling focuses on security and existing access restrictions. |
| D32 | Scheduled permission reviews and assumption ownership. Access Control p. 18 and Threat Modeling pp. 19, 22 | Assign people and dates for privilege-creep reviews, certificate checks, key backup and validating deployment assumptions. Current report lists assumptions but cannot perform an ongoing team process. |
| D33 | Additional attack trees and explicit abuse-case acceptance criteria. Threat Modeling pp. 39–54 and Rolla Parts D/E | **Current status — Documentation expanded on 21 November in the threat model (now THREAT_MODEL.docx Part I); unresolved product/host controls remain explicit.** Expand the existing underpayment tree to account takeover, bulk data theft, media compromise and staff misuse, with named acceptance criteria and threat IDs. |
| D34 | Durable payment reconciliation after a crash between services. Web Top 10 p. 14 and Threat Modeling payment interactions | Add an outbox/reconciliation process to resolve a gateway approval followed by a marketplace crash, including changed-cart cases. Existing retry recovery and rollback tests cover a narrower case. The project explicitly scopes out gateway network failure. |
| D35 | Additional Linux deployment and worker supervision. File Security pp. 24–25, 41, 48 and API Security p. 27 | Add a Linux service/container setup using Gunicorn workers, dedicated users and restart policies. Native Nginx/Windows has upstream platform limitations. The current launcher shuts the stack down if a child exits. |

## Conditional practices for features outside the brief

| Feature or slide example | Practices extracted | Current applicability |
| --- | --- | --- |
| Password recovery, Authentication pp. 50–57 | Generic messages and timing, side-channel delivery, CSPRNG single-use expiring securely stored tokens or PINs, limited reset session, rate/CAPTCHA protection, confirm the new password, notify the user, ordinary login afterwards, and no security-question-only reset | No reset/SMS route. Adding recovery requires selecting a delivery channel and implementing these controls together. |
| OAuth/OIDC/JWT, Authentication pp. 12–19, 27–42 | Verify signatures and expiry, pin accepted algorithms, strong keys, short lifetimes, protect refresh tokens, avoid secrets in JWT claims and bind identity to verified provider responses | The application uses opaque revocable server sessions. JWT-shaped inputs are rejected. A nonexistent OAuth endpoint is a boundary test, not an OAuth implementation audit. |
| Paid SMS/e-mail/LLM/provider APIs, API Security pp. 23–27 | Per-identity operation caps, provider spending limits or billing alerts, timeouts and bounded inputs/outputs | None is connected. Simulated card labels do not generate a provider bill. |
| URL imports/webhooks, SSRF pp. 18–29 and API Security pp. 42–43 | Small business-key inputs, scheme/host/port/media allowlists, validate IPv4/IPv6 resolved addresses, resolve once and pin the connection, disable redirects/proxies, bound reads/timeouts, never echo raw upstream bodies, authenticate callbacks and isolate fetchers | No client-selected fetch target exists. Fixed gateway networking is tested. OS egress hardening is D06. |
| Rich text, XSS pp. 28–30 | Context-specific output encoding and a maintained allowlist sanitizer such as DOMPurify or nh3 if markup is a real requirement | Descriptions and other user fields render as plain text. Rich-text sanitization is unnecessary for the present interface. |
| Model prompt injection and disclosure, Web Top 10 pp. 17–18, 23 and Check Point p. 38 | Treat retrieved/user instructions as untrusted, external authorization, no secrets in prompts, restrict accessible data and encode model output | No model or prompt runtime exists. Stored prompt-like text is inert application content. |
| Model and plug-in supply chain, Web Top 10 p. 19 | Verify artifact provenance and integrity, use maintained models/tools and restrict plug-in powers | No model/plugin loader exists. Ordinary package supply-chain work is D26. |
| Training/RAG poisoning, Web Top 10 p. 20 | Trusted ingestion, provenance, validation and dataset/change controls | No training or retrieval ingestion exists. |
| Unsafe model output and excessive agency, Web Top 10 pp. 21–22 and Business Logic pp. 35–36 | Validate output at downstream sinks, scope tools to the user, enforce business rules in code, require human approval for high-impact actions, cap operations and log tool calls | No agent, refund capability or model-executed code exists. |
| Vector isolation, Web Top 10 p. 24 | Tenant access enforcement, data separation and trusted indexing/embedding inputs | No vector store exists. |
| Misinformation, Web Top 10 p. 25 | Verify against sources, represent uncertainty and keep human review for consequential answers | No generated-answer feature exists. |
| Model cost/extraction, Web Top 10 p. 26 | Per-user request/token/output budgets, rate limits and abnormal-usage monitoring | No model inference endpoint exists. |
| Refunds and transfers, Business Logic pp. 13–16, 35–36 and Threat Modeling pp. 36–37 | Positive bounded amounts, explicit direction, cumulative limits, correct owner, refund window, cap by amount paid, original payment destination, second approval and audit | No refunds, bank transfers or cash-out features exist. Money and authorization principles are applied to checkout. |
| Scooter fleet, Rolla exercise | Unique device identities, MQTT topic authorization, signed firmware, physical/service-port restrictions, safe lock behavior, trusted telemetry, expiring charger claims, bounded payouts and private receipts | Market Square has no devices, MQTT, ride routes, charger claims, firmware or physical actuators. Equivalent payment, privacy, privilege and rate risks appear in the threat model. |

## Verification result

The final full run on 19 November 2026 passed **294 tests**, with zero failed, skipped or errored cases. Two expected Python deprecation warnings came from the negative test that deliberately attempts TLS 1.1. The complete Chrome storefront walkthrough passed through Nginx. The normal launcher, installer checksum, second-launch refusal and Ctrl+C shutdown were also checked.

## Test interpretation and rerun commands

The original fixtures exercise application logic directly, live Python tests use real HTTPS, and `tests/test_nginx.py` adds real Nginx requests and production WSGI services. Its live demonstrations rerun role separation, bootstrap, suspension, IDOR, workflow skipping, underpayment, coupon reuse, races, replay and gateway signatures through the proxy. It also replays the SQL, command and SSRF search probes and the slide upload cases against the photo route.

The browser walkthrough covers product creation with the photo prompt, photo upload/removal/replacement, text rendering, stored/reflected/fragment XSS markers, product details, cart, account panels, payment and fulfillment. Its isolated browser context accepts the local test certificate. Python and Nginx network tests verify certificate chains, including a deliberately untrusted upstream certificate.

The probes use controlled fixtures and inert execution markers. Missing-feature probes prove that the tested entry point is absent or rejected. They do not run a real OAuth provider, an LLM, a scooter fleet, a database engine other than SQLite, a historical OpenSSL exploit, or a live malware scanner.

From the project folder after installing Python dependencies and Nginx, run the full suite.

```powershell
& .\.venv\Scripts\python.exe -m pytest -q
```

For the Nginx layer and the displayed attack transcript, use the following commands.

```powershell
& .\.venv\Scripts\python.exe -m pytest -v tests/test_nginx.py tests/test_proxy.py
& .\.venv\Scripts\python.exe -m pytest -q -s tests/test_nginx.py -k showcase
```

Start the real application with `run.py` before running `node tests/browser-smoke.cjs https://127.0.0.1:8443`. Use the Playwright setup in README.md. Boundary tests target only disposable local services and do not change the demo database you use in the browser.

## Final verification on 20 November 2026

The complete suite passed **336 tests**, with no failures, errors or skips. Two expected warnings belong to the negative TLS 1.1 test. The complete Chrome walkthrough and actual launcher checks passed. The real ClamAV and PostgreSQL integration tests passed. Current application, test and security-tool dependency advisories reported no known vulnerabilities. Machine-readable results are in `evidence/history/verification.json`, `evidence/history/pytest.xml`, advisory reports and the CycloneDX SBOM. Deferred host activation is excluded from this result.
