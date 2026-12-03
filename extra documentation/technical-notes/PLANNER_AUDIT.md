# Planner review and attack validation

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.


The Docker deployment supersedes earlier Docker-deferred statements below. Native Windows activation limits remain as dated; Docker roles use their own Linux UIDs, networks and volumes.

Reviewed on 24 November 2026. Both supplied documents describe a proposed design. This reconciliation preserves their identifiers, maps all rows to the real code/tests, and distinguishes active defenses, Windows equivalents, absent optional features and remaining decisions. The original course brief and the operator’s earlier explicit deferrals remain the scope authority.

A passed assertion means its response and relevant protected-state checks passed. It does not prove immunity to all future attacks. A harmless attack-shaped string can receive 200 while staying literal; a normal TEST-DECLINE checkout returns 201 with a Failed order.

## Current results

{"cases": 372, "failures": 0, "errors": 0, "skips": 0}

The final browser and maintenance results are recorded in evidence/history/planner-verification.json. Historical before-fix or stale-definition results are labelled separately. Run verify-submission.py to check the packaged file hashes and API inventory after extraction.

## Changes in this review

- Added Nginx request budgets for login, checkout and catalog, alongside existing connection/body/time limits.
- Added shared catalog list/detail counters: 180 reads per trusted client IP per 60 seconds, including rejected inputs. A window-expiry test confirms recovery.
- Added opaque object IDs to object-policy audit events, committed product-change events and a coupon_redemption event with subject/order correlation, excluding private fields and coupon codes.
- Added 24 contextual status/normal-workflow cases, catalogue/audit checks, a live edge-throttling recovery test, six 20-contender SQLite/PostgreSQL purchase races and two 20-contender order-transition races.
- Documented contextual JSON errors in OpenAPI without changing the endpoint inventory.

## HTTP response contract

| Status | Appropriate use |
| --- | --- |
| 200/201 | Normal reads/writes and safe literal text. Declined test payment creates a Failed order with 201; identical checkout replay returns 200. |
| 400 | Malformed JSON, duplicate keys, extra protected fields or invalid business input. |
| 401 | Missing/invalid/expired/revoked session or incorrect login. Suspended identity is no longer authenticated. |
| 403 | Authenticated wrong role, P2/P3 denial, invalid CSRF or failed current-password proof. RBAC precedes object lookup. |
| 404 | Unknown resource or deliberately concealed foreign/private/draft resource. |
| 405 | Unsupported method; Allow header is retained. |
| 409 | Workflow, stock, coupon, repeated application/publication or changed-idempotency-body conflict. |
| 413/415 | Oversized body / unsupported request MIME. |
| 429 | Edge/application budget exceeded. App counters return Retry-After. |
| 500 | Unexpected server failure with generic JSON and no stack trace. |
| 502/503 | Unverifiable upstream gateway result / required security or dependency service unavailable. |

## Scope and architecture decisions

Nginx, loopback HTTPS Cheroot, SQLite default and optional TLS PostgreSQL remain the supported Windows deployment. Gunicorn, Compose, PostgreSQL as the default, Redis, Jinja and X-Accel-Redirect are proposed mechanisms, not prerequisites for the original brief. Uploaded images were previously requested and are already implemented with a scan/rebuild pipeline and separate origin. No reset-email, CSV export, remote importer, LLM or OAuth feature is added merely to create an attack surface.

Native service/ACL/firewall/volume activation, Docker and BitLocker remain deferred. D34 still lacks full cross-database reconciliation; D31 privacy retention/deletion remains open. Live bearer cookies and short-lived preview capabilities have the documented theft/copy limitations. Staff/customer-data isolation is not claimed against the trusted local operator.

## Feature inventory

| Planner ID | Item | Result | Assessment |
| --- | --- | --- | --- |
| R01 | Register Buyer (name, email, phone, password) | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_accounts.py::test_registration_allowlist_and_duplicate_generic`. |
| R02 | Login, logout, change own password | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_accounts.py::test_password_reauth_changes_only_self_and_revokes_sessions`. |
| R03 | Buyer applies for Seller; Unverified initially | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_catalog.py::test_buyer_can_apply_once_and_keeps_buyer_role`. |
| R04 | Seeded admin first-login forced email/password change | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`. |
| R05 | Verify sellers; suspend / reactivate accounts | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`. |
| R06 | Finance Officer seeded, never self-registers | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`. |
| R07 | Public browse/search Published products | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_planner_contract.py::test_catalog_read_budget_resists_forwarding_spoof_and_recovers`. |
| R08 | Seller creates/edits Draft and Published products | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_catalog.py::test_p1_and_p2_draft_ownership_and_publish_fail_closed`. |
| R09 | Single-seller cart with shipping address | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_checkout_p3_mixed_sellers_draft_and_suspension`. |
| R10 | Preview one optional coupon and discounted total | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`. |
| R11 | Immediate charged checkout; Paid or Failed order | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`. |
| R12 | Separate gateway simulator: exact TEST labels | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_gateway.py::test_gateway_validates_signed_request`. |
| R13 | Idempotent charge and verified amount/currency | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_gateway.py::test_gateway_idempotency_concurrent_replay_and_payload_binding`. |
| R14 | Update stock only on approved payment | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`. |
| R15 | Finance creates percent/fixed coupons, dates, max usage | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`. |
| R16 | Atomic one-per-user and global coupon usage | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`. |
| R17 | Buyer views own orders, confirms Delivered | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`. |
| R18 | Seller views own product orders; marks Shipped | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`. |
| R19 | RBAC matrix + P1-P4 ABAC in central module | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`. |
| R20 | Log all auth attempts, authorization decisions, payments, order transitions, admin changes | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`. |
| R21 | OpenAPI for every endpoint; staff API-only | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_surface.py::test_complete_openapi_inventory_and_policy_bindings`. |
| R22 | One-command Compose + seed/test scenarios | Verified | Docker now launches through `python docker.py start`, with initialization, demo fixtures and tested private services. Evidence: `test_docker.py::test_compose_enforces_layered_isolation_and_bounded_resources`; `evidence/docker-live.json`. |
| H01 | Nginx HTTPS reverse proxy to Gunicorn loopback/private network | Equivalent | Nginx fronts bounded loopback HTTPS Cheroot on Windows; Linux Gunicorn is not required. Nginx request and app budgets now both apply. Evidence: `test_nginx.py::test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers`. |
| H02 | Server-side opaque sessions in Redis/DB | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_accounts.py::test_auth_cookie_fixation_expiry_logout_and_forgery`. |
| H03 | Structured audit logs + alerts + correlation IDs | Verified | Implemented collector/alerts or purpose-separated HMAC and offline rotation; account isolation, external checkpoints and online overlapping-key IDs remain explicit limits. Evidence: `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`. |
| H04 | HMAC request+response auth for gateway, key rotation plan | Verified | Implemented collector/alerts or purpose-separated HMAC and offline rotation; account isolation, external checkpoints and online overlapping-key IDs remain explicit limits. Evidence: `test_maintenance.py::test_tls_and_hmac_rotation_change_identities_and_keep_wrapped_recovery`. |
| H05 | CSP, HSTS, CSRF, prepared SQL, limits, scanning | Verified | Implemented in the existing application; mapped functional/security tests and browser/terminal evidence cover the behavior. Evidence: `test_surface.py::test_secure_headers_and_host_validation`. |
| O01 | Product image upload + secure download | Verified | Previously requested image feature is implemented: authorise, scan, isolated re-encode, scan, atomic DB replacement and signed cookie-free raster reads. Evidence: `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`. |
| O02 | Password reset and verification emails | Not applicable | Not implemented or required. No public placeholder route is exposed; do not add a reset/import/export/AI surface merely to test it. Evidence: `Absent-capability probes and actual route inventory`. |
| O03 | Analytics/CSV export for seller/finance | Not applicable | Not implemented or required. No public placeholder route is exposed; do not add a reset/import/export/AI surface merely to test it. Evidence: `Absent-capability probes and actual route inventory`. |
| O04 | Remote product-image URL importer / webhooks | Not applicable | Not implemented or required. No public placeholder route is exposed; do not add a reset/import/export/AI surface merely to test it. Evidence: `Absent-capability probes and actual route inventory`. |
| O05 | AI product assistant / agent | Not applicable | Not implemented or required. No public placeholder route is exposed; do not add a reset/import/export/AI surface merely to test it. Evidence: `Absent-capability probes and actual route inventory`. |

## Control inventory

| Planner ID | Item | Result | Assessment |
| --- | --- | --- | --- |
| C01 | Central deny-by-default RBAC+ABAC | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C02 | Session revocation & active-account check | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C03 | Argon2id + session hygiene | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C04 | CSRF defense | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C05 | HTML escaping + CSP | Equivalent | Static HTML and safe DOM textContent replace Jinja rendering; restrictive CSP and browser XSS assertions remain active. |
| C06 | Input schemas and object property allowlists | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C07 | Parameterized SQL + DB least privilege | Equivalent | Bound DB-API SQL and fixed identifiers replace SQLAlchemy. Optional restricted PostgreSQL roles tested; SQLite has no runtime server-role grants. |
| C08 | Authoritative pricing and numeric rules | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C09 | DB-atomic inventory and coupon commit | Equivalent | SQLite BEGIN IMMEDIATE / PostgreSQL advisory transaction lock serializes checks and guarded writes, rather than per-row SELECT FOR UPDATE. Both backends now have 20-contender coverage. |
| C10 | End-to-end checkout idempotency | Partial | Completed checkout key/fingerprint and charge uniqueness are tested; full durable changed-cart crash reconciliation remains D34. |
| C11 | Signed gateway messages | Equivalent | HMAC signs exact canonical JSON plus versioned purpose/path/timestamp; binds key/amount/USD/digest/decision. Exact authenticated replay is intentionally idempotent. Offline rotation replaces active keys; no online key-ID/nonce schema is claimed. |
| C12 | Server-side order state machine | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C13 | Coupon constraints | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C14 | Rate limits in edge + app | Verified | Nginx auth/checkout/catalog request budgets now supplement durable app IP/account budgets, including catalog. Registration/password limits remain app-enforced. |
| C15 | Nginx edge hardening | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C16 | Private networks / DB separation | Partial | Private loopback listeners, proxy proof and separate databases are active. Docker/native service identity/egress controls remain deferred; optional PostgreSQL grants are tested but not default. |
| C17 | Safe secrets and key rotation | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C18 | Structured audit and alerts | Partial | Signed structured history, local alerts, object IDs and coupon-redemption events are active; strong separate account isolation and external anti-rollback checkpoints are operator dependencies. |
| C19 | Strong stateful DB constraints | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C20 | Robust exceptions and safe errors | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C21 | Minimal container + supply chain | Partial | Hash locks, artifact checks and dated advisory/SBOM/source reports are supplied. Containers, nonroot/read-only container enforcement and Linux Gunicorn health setup are deferred. |
| C22 | SSRF prevention by design | Partial | Fixed gateway/broker destinations and absence of arbitrary URL fetch are enforced; host-wide default-deny egress still awaits native activation. |
| C23 | No shell interpretation | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C24 | Safe optional image pipeline | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C25 | Safe optional file download | Equivalent | No original-file/download feature. Opaque signed raster reads with publication/owning-session checks, sandbox/nosniff and separate origin replace filesystem/X-Accel-Redirect/attachment-only serving. |
| C26 | OpenAPI and privacy minimization | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C27 | MFA for privileged accounts (optional) | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |
| C28 | No LLM/OAuth/remote fetching by default | Verified | Implemented by the current guardrail inventory; see related threat/test rows. |

## Security invariants

| Planner ID | Item | Result | Assessment |
| --- | --- | --- | --- |
| I01 | Only central policy determines access; RBAC then P1-P4 ABAC, deny overrides and default deny. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I02 | Principal role/status/ownership/order state are loaded server-side, not taken from request fields. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I03 | Suspended accounts cannot authenticate or reuse an active session. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I04 | Only Verified Sellers publish; only owner modifies a product; public sees Published only. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I05 | A Buyer+Seller cannot purchase their own products and all cart lines share one seller. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I06 | Server calculates money as cents; all quantities positive/within stock; half-up percentage round. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I07 | Previews do not spend coupon quota, and at most one eligible coupon applies per order. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I08 | Coupon global use cap and buyer-once cap are atomic, even under concurrent requests. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I09 | On a Decline no stock or coupon mutation occurs; Failed order is the only order outcome. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I10 | Paid order requires a verified signed Approved gateway result matching cents/USD/key/charge. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I11 | A checkout idempotency key maps to one immutable request fingerprint and one decision. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I12 | Last-stock concurrent checkout never causes negative inventory or double sale. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I13 | Transitions are only Checkout→Paid/Failed, Paid→Shipped, Shipped→Delivered. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I14 | Only owning Seller ships Paid orders; only owning Buyer confirms Shipped orders. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I15 | Every decision and money/state/admin change is logged with redaction and protected from app DB modification. | Partial | Correlated signed audit and private services are active; independent OS identities and external anti-rollback checkpoints remain deployment dependencies. |
| I16 | Only Nginx is publicly reachable; data stores/simulator are private and independently credentialed. | Partial | Nginx fronts loopback HTTPS services with proxy proof and separate credentials. SQLite exposes no network port; optional PostgreSQL role/TLS isolation is tested. Independent Windows service identities and host egress enforcement remain deferred. |
| I17 | Every sensitive browser mutation needs session verification and CSRF token. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |
| I18 | If files are added, only authenticated/authorized validated inert content is released by safe ID. | Verified | Mapped through the corresponding feature/control/threat tests; existing architecture preserves this invariant. |

## Release gates

| Planner gate | Result | Assessment |
| --- | --- | --- |
| G1 | Equivalent | run.py is the one-command Windows equivalent; Docker remains deferred. |
| G2 | Verified | Covered by the full functional/adversarial suite and accompanying reports. |
| G3 | Verified | Covered by the full functional/adversarial suite and accompanying reports. |
| G4 | Verified | Covered by the full functional/adversarial suite and accompanying reports. |
| G5 | Verified | Covered by the full functional/adversarial suite and accompanying reports. |
| G6 | Verified | 20 simultaneous contenders for stock, final coupon use and same-key replay on SQLite and TLS PostgreSQL; throttled same-key overflow returns 429 without extra charge. |
| G7 | Verified | Covered by the full functional/adversarial suite and accompanying reports. |
| G8 | Partial | Correlated structured signed events are present; shared host identity and external checkpoint remain limitations. |
| G9 | Verified | Routes/errors and real browser/staff flows tested. The four-member roster and equal 25% contribution allocation were updated on 29 November 2026 in both reports. |
| G10 | Verified | All 108 threat rows, all 28 controls, 32 feature rows and 18 invariants are reconciled here, with explicit partial/open scope. |

## All 108 threat scenarios

Status counts: Verified 91, Partial 11, Not applicable 2, Equivalent 3, Open 1.

### T001 Verified

Bot guesses passwords or stuffs reused credentials to take over Buyer/Seller accounts

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C03,C14,C18. Exact evidence: `test_accounts.py::test_credential_guessing_limits_shared_across_clients_and_spoofed_ips`, `test_accounts.py::test_registration_allowlist_and_duplicate_generic`, `test_accounts.py::test_auth_payload_parsing_limits`.

### T002 Verified

Attacker exploits default seeded Admin login before credentials are rotated to gain Admin privileges

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C02,C03,C21. Exact evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`, `test_accounts.py::test_password_reauth_changes_only_self_and_revokes_sessions`.

### T003 Partial

Stolen session cookie is replayed to impersonate a legitimate user

Stolen live bearer cookies remain usable until expiry/revocation. Fixation/forgery/logout/suspension replay are blocked; the design does not claim device binding.

Controls: C02,C03,C04. Exact evidence: `test_accounts.py::test_auth_cookie_fixation_expiry_logout_and_forgery`.

### T004 Verified

Session fixation allows attacker to keep a known session after the victim logs in

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C02,C03. Exact evidence: `test_accounts.py::test_auth_cookie_fixation_expiry_logout_and_forgery`.

### T005 Verified

Suspended user keeps using a previously issued session to act after account suspension

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C02,C01. Exact evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`, `test_accounts.py::test_password_reauth_changes_only_self_and_revokes_sessions`.

### T006 Verified

Client edits role or verification flag in request/cookie to become Finance/Admin/Verified Seller

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C06. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T007 Verified

Weak password hashing allows offline guesses following a database breach

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C03,C17. Exact evidence: `test_accounts.py::test_credential_guessing_limits_shared_across_clients_and_spoofed_ips`, `test_accounts.py::test_registration_allowlist_and_duplicate_generic`, `test_accounts.py::test_auth_payload_parsing_limits`.

### T008 Verified

User disputes login or security-sensitive change because events omit actor and request context

Authorization logs now include opaque object IDs for object decisions; login, admin, payment and transition events retain actor/policy/request correlation without private values.

Controls: C18. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T009 Partial

Attacker floods login/registration endpoint to exhaust workers or fill user tables

IP throttles and size/worker limits bound local bursts. A global durable account-growth quota and distributed anti-bot protection are not implemented (D17/D20).

Controls: C14,C15. Exact evidence: `test_accounts.py::test_credential_guessing_limits_shared_across_clients_and_spoofed_ips`, `test_accounts.py::test_registration_allowlist_and_duplicate_generic`, `test_accounts.py::test_auth_payload_parsing_limits`.

### T010 Verified

Verbose login errors disclose account existence or secrets to credential attackers

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C03,C20. Exact evidence: `test_accounts.py::test_credential_guessing_limits_shared_across_clients_and_spoofed_ips`, `test_accounts.py::test_registration_allowlist_and_duplicate_generic`, `test_accounts.py::test_auth_payload_parsing_limits`.

### T011 Verified

Admin attempts self-assigning another role or converting Finance account into Buyer, defeating separation of duties

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C19. Exact evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`, `test_accounts.py::test_password_reauth_changes_only_self_and_revokes_sessions`.

### T012 Not applicable

Password-reset token is guessed, replayed or leaked to seize an account (only if reset feature added)

No public password-reset or verification-email route exists. Offline trusted-operator recovery is implemented and tested separately.

Controls: C03,C14,C28. Exact evidence: `test_slide_access.py::test_slide_absent_feature_attack_boundary`.

### T013 Verified

Buyer directly invokes hidden Finance coupon API or Admin suspension API

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T014 Verified

Buyer changes order ID to read another buyer's order and shipping address (BOLA/IDOR)

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T015 Verified

Seller changes a product ID to edit rival seller's price or inventory

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C19. Exact evidence: `test_catalog.py::test_p1_and_p2_draft_ownership_and_publish_fail_closed`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T016 Verified

Anonymous user accesses a Draft product by guessing its URL or using search filters

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_catalog.py::test_p1_and_p2_draft_ownership_and_publish_fail_closed`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T017 Verified

Unverified seller bypasses publish button and calls publish endpoint directly

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C19. Exact evidence: `test_catalog.py::test_p1_and_p2_draft_ownership_and_publish_fail_closed`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T018 Verified

Dual-role Buyer+Seller purchases their own products because one of two role permissions wins

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C08. Exact evidence: `test_checkout.py::test_checkout_p3_mixed_sellers_draft_and_suspension`.

### T019 Verified

Malformed attributes trigger policy exception and fallback allow instead of deny

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C20. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T020 Verified

HTTP method variation or alternate route bypasses central policy on a sensitive action

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T021 Verified

Seller/Buyer invokes Finance all-payments list and sees platform-wide financial records

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T022 Verified

Buyer or other seller marks an unrelated order Shipped or Delivered

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C12. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T023 Verified

API mass assignment exposes password hash, internal flags or full user object in a response

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C26. Exact evidence: `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T024 Verified

Mass assignment permits client to submit is_admin, verified, paid or seller_id fields

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C01. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T025 Verified

Authorization uses Referer or hidden UI rather than actual session/record ownership

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T026 Verified

Attacker supplies a negative price, stock count or invalid product state during product creation

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C19. Exact evidence: `test_catalog.py::test_catalog_rejects_mass_assignment_and_invalid_values`.

### T027 Verified

Search response or product detail leaks private seller identity/address fields or Draft products

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T028 Verified

Attacker submits unbounded search/pagination inputs to exhaust DB CPU or memory

Added shared catalog list/detail budget: 180 requests/IP/60 seconds plus Nginx request throttles. Bounded filters and pagination still work; denied attempts count and windows recover.

Controls: C14,C15,C20. Exact evidence: `test_planner_contract.py::test_catalog_read_budget_resists_forwarding_spoof_and_recovers`, `test_catalog.py::test_catalog_pagination_literal_search_and_second_order_injection`, `test_planner_edge.py::test_edge_request_budget_returns_json_and_normal_routes_recover`.

### T029 Verified

Seller changes product price after checkout preview to exploit stale client subtotal

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08,C09. Exact evidence: `test_checkout.py::test_checkout_server_reprices_after_quote_and_preserves_snapshot`.

### T030 Verified

Buyer submits fabricated unit prices, subtotals or total in JSON to pay less

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C08. Exact evidence: `test_checkout.py::test_checkout_attack_payloads_never_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T031 Verified

Buyer supplies zero, negative, decimal or huge quantity to gain credit, bypass stock or overflow

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C08,C19. Exact evidence: `test_checkout.py::test_checkout_attack_payloads_never_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T032 Verified

Buyer constructs a cart containing products from different sellers to violate one-seller rule

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08,C19. Exact evidence: `test_checkout.py::test_checkout_p3_mixed_sellers_draft_and_suspension`.

### T033 Verified

Buyer requests unpublished, deleted or unavailable product by known ID

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C08. Exact evidence: `test_checkout.py::test_checkout_p3_mixed_sellers_draft_and_suspension`.

### T034 Verified

Attacker makes two concurrent purchases of the final item, selling stock below zero

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C19. Exact evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`, `test_checkout.py::test_parallel_checkout_serializes_stock_coupon_and_idempotency`.

### T035 Verified

A declined payment consumes inventory or a coupon because mutations happen before approval

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C20. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T036 Verified

Buyer replays checkout with same idempotency key and changes items or quantities to get inconsistent results

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C10,C19. Exact evidence: `test_gateway.py::test_gateway_idempotency_concurrent_replay_and_payload_binding`, `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`.

### T037 Verified

Double click or concurrent retries with distinct/duplicate keys produce duplicate charges or orders

Same buyer/key yields one order/charge; changed body conflicts. Distinct fresh keys are intentionally separate purchase intents, subject to stock/coupon limits; they cannot be deduplicated merely by matching cart text.

Controls: C10,C11,C19. Exact evidence: `test_gateway.py::test_gateway_idempotency_concurrent_replay_and_payload_binding`, `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`.

### T038 Verified

Attacker exploits floating-point rounding to shave cents from discounts or totals

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T039 Verified

Buyer submits coupon preview total as authoritative discounted price rather than recomputing at purchase

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C08. Exact evidence: `test_checkout.py::test_checkout_server_reprices_after_quote_and_preserves_snapshot`.

### T040 Verified

Client directly calls order creation/status API to set Paid without gateway approval

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C11,C12,C01. Exact evidence: `test_checkout.py::test_checkout_attack_payloads_never_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T041 Verified

Parallel checkout requests race on coupon limit and inventory within separate non-atomic updates

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C13,C19. Exact evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`, `test_checkout.py::test_parallel_checkout_serializes_stock_coupon_and_idempotency`.

### T042 Partial

Automated buyer drains catalog stock using repeated permitted paid checkouts or excessive requests

Per-account/IP checkout limits and stock integrity work. Paid purchases spread across distinct identities are not globally prevented; lifetime/identity fairness remains D18/D19.

Controls: C14,C08. Exact evidence: `test_checkout.py::test_coupon_and_checkout_rate_limits_are_per_account`, `test_slide_flows.py::test_slide_automated_checkout_burst_respects_account_limit`.

### T043 Verified

Cart item appears twice and double-count logic results in stock deduction/charge mismatch

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08,C19. Exact evidence: `test_checkout.py::test_checkout_attack_payloads_never_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T044 Partial

Unexpected DB exception leaves stock reserved, coupon used or order Paid with no verified charge

Local rollback, stock/coupon invariants and a matching valid retry are tested. D34 still lacks durable changed-cart/abandoned-charge reconciliation across independent databases.

Controls: C09,C20,C10. Exact evidence: `test_slide_flows.py::test_slide_interrupted_commit_rolls_back_then_replays_same_charge`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T045 Verified

Attacker impersonates the gateway and returns Approved to mint an unpaid Paid order

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C11,C16. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T046 Verified

Man-in-the-middle modifies response Approved/Declined, amount or currency in transit

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C11,C15. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T047 Verified

Valid signed response for one checkout is replayed on a different order or idempotency key

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C10,C11,C19. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T048 Verified

Gateway responds with mismatched amount or currency yet marketplace marks the order Paid

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08,C11. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T049 Verified

Single gateway charge ID is attached to more than one order

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C10,C19. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T050 Verified

Outsider directly invokes gateway Charge endpoint with fake card label or bypasses marketplace policy

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C11,C16. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T051 Verified

No immutable payment decision trail lets buyer or operator deny a charge or invent a payment

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C18,C19. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T052 Verified

Card labels, secret signing key or sensitive order data leak into HTTP/access logs

Audit/access projections omit test-card labels, signatures, passwords and raw addresses. The simulator receives only the minimum signed test-payment fields.

Controls: C17,C18. Exact evidence: `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T053 Verified

Weak signature construction omits idempotency key or amount and allows field substitution

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C11. Exact evidence: `test_gateway.py::test_gateway_rejects_unsigned_forged_wrong_purpose_and_stale`, `test_gateway.py::test_gateway_reply_bound_to_amount_currency_key_request_and_decision`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`.

### T054 Verified

Gateway does not bind same idempotency key to the original payload and double charges changed requests

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C10,C11,C19. Exact evidence: `test_gateway.py::test_gateway_idempotency_concurrent_replay_and_payload_binding`, `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`.

### T055 Verified

Caller alters gateway URL from client input to send privileged signed request to other target

Gateway IP/method/path are fixed and TLS-verified; caller-supplied target fields are rejected. There is no arbitrary URL fetch.

Controls: C22,C16. Exact evidence: `test_slide_inputs.py::test_slide_ssrf_payload_cannot_trigger_dns_or_egress`, `test_slide_inputs.py::test_slide_xxe_and_client_selected_destination_are_rejected`.

### T056 Partial

Unbounded Charge requests saturate gateway simulator or its ledger

Private signed gateway calls, bounded bytes/workers/timeouts and marketplace checkout budgets constrain normal callers. No separate durable per-principal gateway request budget or host egress isolation is claimed.

Controls: C11,C14. Exact evidence: `test_nginx.py::test_nginx_tls_versions_and_slow_request_timeout`, `test_planner_edge.py::test_edge_request_budget_returns_json_and_normal_routes_recover`, `test_gateway.py::test_gateway_validates_signed_request`.

### T057 Verified

Buyer redeems the same coupon twice across orders in violation of one-use-per-buyer

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C13,C19. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T058 Verified

Two buyers simultaneously consume the final globally available coupon use

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C13,C19. Exact evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`, `test_checkout.py::test_parallel_checkout_serializes_stock_coupon_and_idempotency`.

### T059 Verified

Expired or not-yet-valid coupon is accepted at actual checkout

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C13. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T060 Verified

Buyer stacks multiple coupons or splits coupon fields to receive excessive discount

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C13. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T061 Verified

Fixed discount exceeds subtotal or percentage exceeds 100 and makes total negative

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C08,C13,C19. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T062 Verified

Coupon validation oracle enables attackers to enumerate private campaign codes

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C14,C20. Exact evidence: `test_checkout.py::test_coupon_and_checkout_rate_limits_are_per_account`, `test_slide_flows.py::test_slide_automated_checkout_burst_respects_account_limit`.

### T063 Verified

Buyer impersonates Finance Officer to create unlimited 100% discount coupons

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C06. Exact evidence: `test_slide_access.py::test_slide_force_browse_and_role_escalation_matrix`, `test_slide_access.py::test_slide_role_cookie_jwt_forgery_and_weak_secret_attempts`, `test_surface.py::test_malformed_role_configuration_fails_closed`, `test_slide_access.py::test_slide_method_override_cannot_reach_mutation`.

### T064 Verified

Preview operation unexpectedly increments coupon usage or invalidates single-use code

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C13. Exact evidence: `test_checkout.py::test_decline_does_not_consume_then_signed_approval_and_no_reuse`, `test_checkout.py::test_coupon_scope_expiry_once_per_buyer_and_cap`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T065 Verified

Missing redemption audit lets dishonest actors dispute who consumed quota

Added committed coupon_redemption audit event with subject/order correlation, excluding campaign codes. Preview does not spend or log a successful redemption.

Controls: C18,C13. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T066 Verified

Coupon validity is checked before checkout but not revalidated atomically at commit

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C09,C13. Exact evidence: `test_planner_contention.py::test_twenty_concurrent_stock_coupon_and_retry_contenders`, `test_checkout.py::test_parallel_checkout_serializes_stock_coupon_and_idempotency`.

### T067 Verified

Seller ships a Failed or already Shipped order by skipping workflow steps

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C12. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T068 Verified

Buyer confirms delivery of Paid but not Shipped order

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C12. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T069 Verified

Tracking number is missing, malformed or used to change financial data on an existing order

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C06,C12. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T070 Verified

Seller denies shipping or buyer denies confirming delivery when transitions lack actor identity

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C18,C12. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T071 Verified

Order export or nested serialization exposes a seller's unrelated buyers or hidden payment fields

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C26. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T072 Verified

Attacker repeats ship/deliver action concurrently to create duplicate state transitions

Ownership/state checks run in serialized writes; retries cannot repeat the same state transition. Existing replay/state tests cover this separately from payment retry.

Controls: C12,C19. Exact evidence: `test_checkout.py::test_order_state_machine_and_all_order_views_are_scoped`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`, `test_planner_contention.py::test_twenty_simultaneous_order_transitions_have_one_winner`.

### T073 Verified

Cross-site form submission makes authenticated staff verify seller or suspend account without intent

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C04,C03. Exact evidence: `test_slide_access.py::test_slide_csrf_cross_site_form_and_sibling_origin`, `test_surface.py::test_xml_multipart_cross_site_and_unauthorized_verbs_are_rejected`.

### T074 Verified

CSRF checkout silently purchases items using buyer's authenticated session

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C04,C03. Exact evidence: `test_slide_access.py::test_slide_csrf_cross_site_form_and_sibling_origin`, `test_surface.py::test_xml_multipart_cross_site_and_unauthorized_verbs_are_rejected`.

### T075 Verified

Stored script in product description executes when buyer views catalog and steals data/actions

Dynamic fields use safe textContent/DOM operations with restrictive CSP; Chrome additionally checks literal rendering and an execution marker. Jinja is not used for user-generated markup.

Controls: C05,C26. Exact evidence: `test_slide_inputs.py::test_slide_xss_payloads_are_stored_as_text`, `test_surface.py::test_xss_remains_json_text_and_client_has_safe_dom_sinks`.

### T076 Verified

Reflected XSS via search query executes in victim browser

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C05. Exact evidence: `test_slide_inputs.py::test_slide_xss_payloads_are_stored_as_text`, `test_surface.py::test_xss_remains_json_text_and_client_has_safe_dom_sinks`.

### T077 Verified

DOM-based XSS through unsafe client-side innerHTML calls privileged APIs as signed-in victim

No dynamic innerHTML sink is used. Both source-surface checks and rendered Chrome probes cover the frontend.

Controls: C05,C04. Exact evidence: `test_slide_inputs.py::test_slide_xss_payloads_are_stored_as_text`, `test_surface.py::test_xss_remains_json_text_and_client_has_safe_dom_sinks`.

### T078 Verified

Over-permissive CORS exposes credentialed private API responses to attacker origin

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C04,C15. Exact evidence: `test_slide_access.py::test_slide_csrf_cross_site_form_and_sibling_origin`, `test_surface.py::test_xml_multipart_cross_site_and_unauthorized_verbs_are_rejected`.

### T079 Verified

HTTP or incorrectly configured proxy leaks session over network or lets attacker hijack it

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C03,C15. Exact evidence: `test_nginx.py::test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers`, `test_nginx.py::test_nginx_rejects_untrusted_upstream_certificate`, `test_nginx.py::test_nginx_http_redirect_has_fixed_https_destination`.

### T080 Verified

Spoofed X-Forwarded-For/Host bypasses rate limits or generates malicious absolute links

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C15,C14. Exact evidence: `test_nginx.py::test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers`, `test_nginx.py::test_nginx_rejects_untrusted_upstream_certificate`, `test_nginx.py::test_nginx_http_redirect_has_fixed_https_destination`.

### T081 Verified

SQL injection in product search returns private Draft rows or credentials

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C07. Exact evidence: `test_slide_inputs.py::test_slide_sql_payload_remains_search_text`, `test_slide_inputs.py::test_slide_sql_stored_payload_stays_literal_on_reuse`, `test_accounts.py::test_login_rejects_sql_authentication_bypass`, `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`.

### T082 Verified

SQL injection in coupon/order ID edits orders, stock or redemptions

IDs/coupon codes are validated before bound SQL. Malformed path IDs are hidden with 404; invalid coupon text gets 400; no write is interpolated.

Controls: C07,C19. Exact evidence: `test_slide_inputs.py::test_slide_sql_payload_remains_search_text`, `test_slide_inputs.py::test_slide_sql_stored_payload_stays_literal_on_reuse`, `test_accounts.py::test_login_rejects_sql_authentication_bypass`, `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`.

### T083 Verified

Stored second-order SQL input later interpolated in reporting or a filtering query

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C07. Exact evidence: `test_slide_inputs.py::test_slide_sql_payload_remains_search_text`, `test_slide_inputs.py::test_slide_sql_stored_payload_stays_literal_on_reuse`, `test_accounts.py::test_login_rejects_sql_authentication_bypass`, `test_checkout.py::test_finance_and_admin_matrix_and_coupon_bounds`.

### T084 Verified

Unsafely constructed shell command to resize image executes attacker-provided OS commands (optional)

Image decoding uses fixed-argument Python processes and bounded pipes; user text/filenames never reach a shell. Tests intercept shell/network effects.

Controls: C23,C24. Exact evidence: `test_slide_inputs.py::test_slide_command_payload_cannot_spawn_process`, `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`.

### T085 Not applicable

Gateway adapter fetches attacker-supplied remote image/URL and accesses internal metadata (feature only if added)

Remote image import/webhooks are absent. SSRF-shaped strings and extra URL fields are rejected or stay literal without DNS/network effects.

Controls: C22. Exact evidence: `test_slide_inputs.py::test_slide_ssrf_payload_cannot_trigger_dns_or_egress`, `test_slide_inputs.py::test_slide_xxe_and_client_selected_destination_are_rejected`.

### T086 Verified

Path traversal in file download accesses private keys, config or other users' uploads (optional)

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C24,C25. Exact evidence: `test_slide_inputs.py::test_slide_file_traversal_and_disclosure_probes`, `test_surface.py::test_static_allowlist_denies_traversal_device_names_and_unintended_inventory`, `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`.

### T087 Verified

Audit logs containing passwords, full addresses or signature secrets expose confidential data

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C18,C17. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T088 Partial

Compromised app DB credential deletes/modifies authorization/payment history to cover fraud

Collector signatures/chaining and durable event delivery detect edits and tail damage; DB credentials do not write the audit interface. Shared operator identity and whole-history rollback still require native separation/external checkpoints.

Controls: C18,C16. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T089 Verified

Oversized bodies, burst requests or poorly configured Gunicorn workers exhaust resources

Added real Nginx request throttles alongside connection/byte/time/worker bounds; edge 429 JSON and normal request recovery are tested.

Controls: C14,C15,C20. Exact evidence: `test_nginx.py::test_nginx_tls_versions_and_slow_request_timeout`, `test_planner_edge.py::test_edge_request_budget_returns_json_and_normal_routes_recover`, `test_gateway.py::test_gateway_validates_signed_request`.

### T090 Equivalent

Publicly exposed Gunicorn debugger or Flask development mode bypasses Nginx and leaks secrets

Windows uses bounded Cheroot rather than Linux Gunicorn. Both services bind loopback, debug is off, and the app requires the Nginx launch credential. Native account separation is still deferred.

Controls: C16,C21. Exact evidence: `test_nginx.py::test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers`, `test_nginx.py::test_nginx_rejects_untrusted_upstream_certificate`, `test_nginx.py::test_nginx_http_redirect_has_fixed_https_destination`.

### T091 Equivalent

Database ports open to Internet permit direct attacks and exfiltration

Default SQLite databases expose no network port. Optional PostgreSQL is loopback TLS and restricted-role tested; it is not silently activated or Internet-published.

Controls: C16,C17. Exact evidence: `test_postgres_live.py::test_pg_runtime_roles_cannot_manage_schema_read_server_files_or_other_data`, `test_postgres_live.py::test_pg_api_binding_duplicate_registration_and_read_only_catalog`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T092 Partial

Incorrect TLS certificate validation or weak protocols enable network impersonation

TLS downgrade/wrong-peer verification tests pass. Browser trust for a generated local CA still needs the operator import/confirmation; public-domain ACME is not deployed.

Controls: C15. Exact evidence: `test_nginx.py::test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers`, `test_nginx.py::test_nginx_rejects_untrusted_upstream_certificate`, `test_nginx.py::test_nginx_http_redirect_has_fixed_https_destination`.

### T093 Partial

Marketplace DB credential also accesses gateway ledger, enabling charge forgery

Separate databases and optional PostgreSQL runtime grants are tested. Default SQLite files and normal processes still share the operator Windows identity; no claim of effective host-level cross-service isolation.

Controls: C16,C19. Exact evidence: `test_postgres_live.py::test_pg_runtime_roles_cannot_manage_schema_read_server_files_or_other_data`, `test_postgres_live.py::test_pg_api_binding_duplicate_registration_and_read_only_catalog`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T094 Partial

Compromised dependency or unsafe image supply chain executes untrusted code in containers

Hash-locked packages, verified tool artifacts, SBOM and dated advisory/pattern scans are supplied. Docker/read-only container enforcement is deferred; these checks cannot rule out all malicious dependencies.

Controls: C21. Exact evidence: `test_surface.py::test_complete_openapi_inventory_and_policy_bindings`.

### T095 Verified

Hard-coded HMAC key or secret checked into repo exposes gateway authentication

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C17,C21. Exact evidence: `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T096 Verified

Unhandled exception returns 500 stack trace and leaves inconsistent marketplace state

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C20,C09. Exact evidence: `test_slide_flows.py::test_slide_interrupted_commit_rolls_back_then_replays_same_charge`, `test_checkout.py::test_marketplace_rolls_back_unsigned_mismatched_and_reused_charge`, `test_planner_contract.py::test_contextual_error_contract_and_normal_actions`.

### T097 Verified

Stale role cache remains authorized after admin suspends or removes permission

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C01,C02. Exact evidence: `test_accounts.py::test_bootstrap_gate_role_separation_and_suspension`, `test_accounts.py::test_password_reauth_changes_only_self_and_revokes_sessions`.

### T098 Verified

Logs accept attacker-controlled newlines, forged event IDs or misleading actors

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C18. Exact evidence: `test_planner_contract.py::test_policy_target_and_committed_coupon_audit`, `test_operational_security.py::test_signed_audit_detects_edits_tail_truncation_and_restarts`, `test_slide_flows.py::test_slide_log_injection_and_secret_disclosure`, `test_audit_delivery.py::test_committed_event_survives_delivery_outage_and_replays_with_stable_id`.

### T099 Verified

Attacker uploads executable PHP/server script, then accesses it as runnable content

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C24,C25,C15. Exact evidence: `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`, `test_photos.py::test_photo_rejects_unsafe_files_and_keeps_previous_photo`, `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`.

### T100 Verified

Attacker uploads active SVG/HTML posing as image and runs same-origin JavaScript

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C24,C25. Exact evidence: `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`, `test_photos.py::test_photo_rejects_unsafe_files_and_keeps_previous_photo`, `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`.

### T101 Partial

Malformed huge image causes decompression bomb or disk exhaustion

Byte/pixel/parser-job/concurrency/photo-storage limits are enforced. Dedicated hard temp/audit volumes and general database-growth quotas remain unactivated/unselected.

Controls: C24,C15. Exact evidence: `test_photos.py::test_photo_decompression_bomb_and_animation_are_rejected`, `test_operational_security.py::test_windows_job_enforces_limits_before_untrusted_work`, `test_photos.py::test_photo_quota_and_suspended_seller_visibility`.

### T102 Verified

Guessable attachment ID bypasses authorization for a competitor's private product file

Draft media links require an active owning session bound in a short-lived signed token. Public published photos are intentionally available anonymously; file IDs alone grant no private preview.

Controls: C01,C25. Exact evidence: `test_media.py::test_signed_media_expiry_publication_owner_and_session_binding`, `test_media.py::test_media_rejects_signature_encoding_aliases_and_changed_signature`.

### T103 Verified

Original filename containing ../ overwrites another file or escapes upload storage

No upload filename is used as a storage path. Raw JPEG/PNG bytes are reconstructed and stored in DB BLOBs, avoiding filename overwrite and path-alias handling.

Controls: C24,C25. Exact evidence: `test_slide_inputs.py::test_slide_file_traversal_and_disclosure_probes`, `test_surface.py::test_static_allowlist_denies_traversal_device_names_and_unintended_inventory`, `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`.

### T104 Verified

Quarantine skipped so unvalidated file becomes accessible during scanning

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C24. Exact evidence: `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`, `test_photos.py::test_photo_rejects_unsafe_files_and_keeps_previous_photo`, `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`.

### T105 Verified

Image content-type mismatch or polyglot bypasses extension-only checks

Guarded by current server policy/validation, transaction or safe output handling; mapped positive/negative tests assert status and relevant state.

Controls: C24. Exact evidence: `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`, `test_photos.py::test_photo_rejects_unsafe_files_and_keeps_previous_photo`, `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`.

### T106 Equivalent

Direct file download serves inline malicious content from the app origin

No general original-document downloads are offered. Rebuilt raster media is served through signed, cookie-free localhost origin with sandbox/nosniff; no filesystem alias/X-Accel-Redirect is needed.

Controls: C25. Exact evidence: `test_photos.py::test_slide_upload_payloads_against_real_photo_endpoint`, `test_photos.py::test_photo_rejects_unsafe_files_and_keeps_previous_photo`, `test_secure_stack.py::test_full_upload_scan_media_and_staff_mfa_through_https`.

### T107 Partial

An insider queries all shipping addresses with an over-privileged DB account

Customer addresses are encrypted and API projections are scoped. Optional PostgreSQL grants reduce table/DDL access, but a compromised trusted app/operator with both keys and DB remains a residual risk.

Controls: C16,C26,C18. Exact evidence: `test_postgres_live.py::test_pg_runtime_roles_cannot_manage_schema_read_server_files_or_other_data`, `test_postgres_live.py::test_pg_api_binding_duplicate_registration_and_read_only_catalog`, `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`.

### T108 Open

Logs and backups retain PII indefinitely with no documented retention/deletion policy

No complete customer-data retention/deletion schedule or privacy-notice workflow is implemented (D31). Bounded active audit history and encryption do not substitute for that policy.

Controls: C18,C26. Exact evidence: `test_accounts.py::test_at_rest_keys_are_separate_and_material_is_not_plaintext`, `test_operational_security.py::test_audit_rejects_secret_fields_and_enforces_capacity`.

