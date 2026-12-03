# Market Square submission guide

Package navigation: [top-level README](../../README.md). Application commands and source paths in this guide are relative to `code/marketplace/`; the required security document is in the ZIP root, supporting diagrams/index are in `traceability/`, and supplemental documents are in `extra documentation/` at the ZIP root.

**For grading:** [THREAT_MODEL.docx](../../THREAT_MODEL.docx) is the single security document; [COMPLETE_REPORT.docx](<../../extra documentation/documents/COMPLETE_REPORT.docx>) and [NORMAL_DEMO.docx](<../../extra documentation/documents/NORMAL_DEMO.docx>) are supplemental documents in `extra documentation/documents/`.

This is the final 1 December 2026 package. The full Windows source/live-service suite passed **455 tests**, with zero failures, errors or skips. The fresh desktop/mobile Chrome walkthrough passed. The current records are [final-verification.json](evidence/final-verification.json), [pytest-final.xml](evidence/pytest-final.xml) and [browser-final.json](evidence/browser-final.json). Earlier runs remain dated history and are not additional unique tests.

## Read and run

1. Read the security document for the 39-item brief checklist, threat model with traceability, OWASP 2025 A01–A10, course 2026 LLM row, all 26 STRIDE interactions, attack trees, controls and remaining risks.
2. Follow [README.md](README.md) for accounts, passwords, coupon cases, native setup and normal actions, or [DOCKER.md](DOCKER.md) for the recommended Docker deployment.
3. Run `python docker.py start` after the Docker one-time setup. The store is `https://127.0.0.1:8443`. `python run.py` starts the native Windows deployment after its one-time setup. Both deployments start the marketplace, separate gateway and hardening services through one command.
4. Use the normal demo guide for the presentation. The complete report preserves the detailed step-by-step explanation and the dated screenshots.

## Hand-in contents

| Required item | Location |
| --- | --- |
| Flask marketplace and gateway, each with its own database | `market/`, schemas, `run.py`, `compose.yaml` |
| Buyer and Seller web interface | `market/assets/` |
| Admin and Finance APIs only | `staff.py`, account/coupon/payment routes and `openapi.json` |
| Central configurable RBAC then ABAC P1–P4 | `market/policy.py`, `market/policy.json`; allow/deny tests in `tests/` |
| Secure checkout, coupons, money, stock, retries and workflow | `market/checkout.py`, `coupons.py`, `payment.py`, `gateway.py`, `orders.py` and schemas |
| Seed script, credentials and coupon cases | `seed.py`, Docker bootstrap and README tables |
| OpenAPI for every marketplace/gateway endpoint | `openapi.json`: 37 paths and 60 operations including HEAD |
| One security document with threat model and traceability | `THREAT_MODEL.docx`; machine-readable counterpart `evidence/threat-model.json` |
| Requirement-by-requirement audit | `THREAT_MODEL.docx` section 0.1; `evidence/requirements-checklist.json` |
| General report and normal demonstration | `extra documentation/documents/COMPLETE_REPORT.docx`, `NORMAL_DEMO.docx` |
| Supporting technical notes | `extra documentation/technical-notes/` |
| Current verification and historical evidence | `evidence/README.md`; current results are separate from `evidence/history/` and `evidence/archive/` |

## Team contribution allocation

The instructor has approved a four-member team; this approval was confirmed on 1 December 2026. It is the approved exception to the brief’s default five-or-six-person team size. Each member has an equal **25%** share (**100% total**).

| Member | Share | Contribution |
| --- | --- | --- |
| Khaled Kanawati | 25% | Accounts, sessions, staff MFA, central authorization and related security tests. |
| Hasan Zuelghina | 25% | Catalog, buyer and seller interfaces, product photos and browser workflow tests. |
| Mohammad Zuelghina | 25% | Checkout, coupons, stock, order transitions, gateway integration and concurrency tests. |
| Taha Ramadan | 25% | Deployment, service isolation, threat modeling, project reports and integration verification. |

## Verify the extracted ZIP

From the extracted `marketplace` directory, run:

```powershell
python verify-submission.py
```

This checks the supplied file hashes, Python syntax, Word package integrity and API inventory. The manifest detects accidental changes; it is not a publisher signature. After installing the README’s test dependencies and native test binaries, run `python -m pytest -q`. Use `python -m pytest -q -m "not live"` for source checks without the live-service cases.

## Final fixes and remaining scope

The latest input’s Admin self-status denial, email account lookup, second Finance Officer, second verified store, order-card summaries and local password blocklist are retained. The final audit also fixed the signed audit collector’s account-lookup field contract, refreshed backup/catalog assertions for the expanded seed, and corrected live-test marking and the edge burst probe. The hero photo has a tighter crop and staff guidance appears before the sign-in email field. Generic coupon errors intentionally limit enumeration.

The final run exercised real native HTTPS, Nginx, current signed ClamAV definitions, the isolated image/audit services and PostgreSQL. The final clean package was also built and started in Docker: all eight services were healthy, the storefront returned verified HTTPS 200 and 56 API acceptance check records passed (evidence/docker-final-launch.json). Older image-scan evidence remains dated; no fresh image/advisory scan is claimed. Native administrator-level service/volume/firewall activation and BitLocker remain deferred. D31 data retention/deletion, external audit rollback checkpoints and full D34 cross-database crash reconciliation retain their documented limits. No finite passing suite guarantees that every possible attack is impossible.

Runtime keys, databases, installed binaries, virtual environments, dependency caches and workstation files are excluded from the ZIP. First-run setup creates a private store locally.
