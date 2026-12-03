# Course attack replay

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.


Run the suite from the `marketplace` folder using the virtual environment from [README.md](../../code/marketplace/README.md).

```sh
python -m pytest -v tests
```

Pytest prints a name for each payload or scenario. To run just the expanded slide cases, use:

```sh
python -m pytest -v tests/test_slide_inputs.py tests/test_slide_access.py tests/test_slide_flows.py
```

The full command also runs the original checkout, gateway, authorization, and live attack transcript. To print the HTTP responses and state changes used in evidence/archive/SECURITY.docx, run `python -m pytest -q -s tests/test_showcase.py`. The optional browser command in the README runs the rendered XSS tests and the purchase workflow.

The tests make requests against disposable Flask fixtures and local HTTPS listeners. Shell and SSRF tests intercept process creation, DNS resolution, and socket connections. Hostnames in payloads are test markers. Each test identifies which marketplace boundary it exercises.

The photo-enabled storefront adds `test_photos.py` for the real upload endpoint, including all upload payloads from the slide suite, metadata removal, resource limits, ownership, CSRF, draft visibility, suspension, and replacement failures. The Chromium test also uploads, removes, and replaces a photo before completing the purchase flow.

Dated results (including the earlier 20 and 21 November runs) are listed in section 0.2 of THREAT_MODEL.docx; the JUnit records are in `evidence/`.

## Slide to test map

The page ranges refer to the original PDF page numbers. Several decks teach the same attack, so the same executable test appears in more than one row.

| Course material | Attack cases in the suite |
| --- | --- |
| **Access Control Attacks**, pp. 3–16, 25–46 | Forced browsing, forged role cookies, HTTP method override, horizontal and vertical escalation, IDOR, forged Referer and routing headers, workflow bypass, and malformed policy configuration. Run `test_slide_access.py`, `test_catalog.py`, and `test_order_state_machine_and_all_order_views_are_scoped`. |
| **API Security OWASP Top 10 Flask**, pp. 2–43 | Object and function authorization, unauthorized role assignment and invitation, email or password changes without reauthentication, private fields in responses, overwriting price and status, batched login and password spraying, oversized bodies, SMS reset abuse, checkout hoarding, profile-fetch and webhook SSRF. Run `test_slide_access.py`, `test_slide_inputs.py`, `test_slide_flows.py`, `test_surface.py`, and `test_checkout.py`. |
| **Authentication**, pp. 20–57 | Cookie guessing and editing, session fixation, expiry, stolen-cookie replay after logout or suspension, unsigned and weak-key-signed JWTs, role-claim edits, generic credential failures, credential stuffing and password spraying, OAuth or OIDC callback manipulation, and reset-code guessing. Run `test_slide_access.py` and `test_accounts.py`. The browser check confirms JavaScript cannot read the session cookie. |
| **Business Logic Vulnerabilities Illustrated**, pp. 6–36 | Drop the current password, target another account, skip payment, supply negative or malformed quantities, change a quoted bundle, reuse one coupon concurrently, automate purchases, or invoke an agent refund. Run `test_slide_access.py`, `test_slide_flows.py`, `test_checkout.py`, and `test_showcase.py`. The refund-agent example probes an absent capability. |
| **Check Point 1**, pp. 1–38 | SQL extraction and inference, command chaining, path traversal, disguised and executable uploads, MIME and extension confusion, malformed input, log leakage, and the model-specific cases below. Run `test_slide_inputs.py`, `test_slide_access.py`, and `test_slide_flows.py`. |
| **Command Injection**, pp. 7–22 | In-band separators for Unix and Windows, pipes, substitution, argument injection, and blind delay, redirection, DNS, and HTTP variants. `test_slide_command_payload_cannot_spawn_process` checks that the search probe never calls the intercepted shell or network APIs. |
| **Cryptographic Failures Revised**, pp. 4–28, 38–61 | Plaintext transport, TLS downgrade, an untrusted gateway certificate, exposed key and database paths, weak or unsalted password storage, encrypted field substitution, and stale or forged gateway signatures. Run `test_slide_tls_downgrade_is_rejected_by_both_services`, `test_full_flow_over_verified_tls`, `test_slide_ciphertext_swapping_is_detected`, `test_accounts.py`, and `test_gateway.py`. |
| **CSRF Revised**, pp. 3–27 | Cross-site form posts, a wrong origin including a sibling-origin simulation, absent and another session's tokens, a forged navigation using GET, and cross-origin preflights. Run `test_slide_csrf_cross_site_form_and_sibling_origin`, `test_accounts.py`, `test_surface.py`, and the live checkout replay. The browser checks HttpOnly and the suite checks cookie scope and flags. |
| **File Security**, pp. 3–12, 37–79 | Relative, absolute, encoded, Windows and null-byte traversal, private key fetch, internal or path-info aliases, another file ID, executable and disguised uploads, SVG, image polyglots and unsafe names. Run `test_slide_file_traversal_and_disclosure_probes`, `test_slide_upload_probe_cannot_write_to_assets`, `test_photos.py` against the real upload endpoint, and `test_static_allowlist_denies_traversal_device_names_and_unintended_inventory`. |
| **Software Security OWASP Top 10 2025**, pp. 4–26 | Web access control, host and debug misconfiguration, dependency and update boundaries, secret exposure, injection, insecure workflows, session attacks, forged data, log injection, and transaction failure. Model-specific probes cover prompt or instruction injection, attempted tool calls, model or plug-in install, poisoning, prompt extraction, retrieval and token limits. Run all three slide files and the original suite. |
| **SQL Injection**, pp. 17–48 | Hidden rows, numeric and quoted predicates, comments, login bypass, UNION variants and metadata reads, column-count discovery, Boolean, SQL-error, delay-shaped and DNS-shaped blind injection, stacked writes, and second-order storage and use. Run `test_slide_sql_payload_remains_search_text`, `test_slide_sql_stored_payload_stays_literal_on_reuse`, and `test_login_rejects_sql_authentication_bypass`. |
| **SSRF**, pp. 4–29 | Loopback, private IP, metadata, IPv6, alternate IP notation, userinfo and hostname-suffix tricks, DNS rebinding and redirect-shaped URLs, blind callbacks, non-HTTP schemes, request headers, a forged checkout callback target, and XXE. Run `test_slide_ssrf_payload_cannot_trigger_dns_or_egress`, `test_slide_xxe_and_client_selected_destination_are_rejected`, `test_surface.py`, and the gateway tests. |
| **Threat Modeling Lecture 1**, pp. 24–56, and **Rolla E-Scooters exercise** | Marketplace equivalents include forged PSP status, changing the paid amount, account takeover, private order and address access, fake fulfillment, unauthorized refunds, and denial through automated purchases. Run `test_slide_access.py`, `test_slide_flows.py`, `test_showcase.py`, and `test_gateway.py`. Scooter device and telemetry probes exercise absent routes in Market Square. |
| **XSS**, pp. 11–35 | Stored, reflected and fragment-based DOM injection. Inputs include script, event-handler, SVG, quote breakout, script-context breakout, mixed case, and JavaScript-scheme text. Run `test_slide_xss_payloads_are_stored_as_text`, `test_surface.py`, and the Chromium smoke test. |

## Reading the results

- When an input reaches an implemented route, the test checks the response and relevant effects, such as stock, coupon redemption, payment count, session state, a browser execution marker, or intercepted process and network calls.
- When a slide requires an endpoint or feature outside this project, the test reports the reachable boundary. Remote fetch, webhook, OAuth, reset/SMS, agent, and fleet examples fall here. Photo uploads use the implemented endpoint and are covered in `test_photos.py`. External products, build pipelines, scanners, LLMs, device firmware, and historical TLS library exploits do not execute in these fixtures.
- The transaction-failure case deliberately interrupts the marketplace after the gateway approves a simulated charge. It checks rollback and confirms that an identical retry recovers the order using the existing gateway charge. A failed recovery after the underlying cart has changed still requires reconciliation.
- A burst test exercises 12 purchase attempts against the configured per-account limit. The browser evidence uses Chromium. These checks give course-demo evidence within those environments.


## Additional hardening attacks and recovery tests

| Boundary | Runnable checks |
| --- | --- |
| Staff MFA | `test_mfa.py` checks password-only and legacy cookie denial, private enrollment tickets, CSRF, expiry, five-attempt exhaustion, code replay, one-use recovery, suspension and another cookie. `test_staff.py` checks the real staff terminal over verified TLS. |
| Hostile decoder | `test_operational_security.py` runs memory exhaustion, CPU loops and attempted child spawning inside actual Windows jobs. `test_photos.py` repeats the slide upload cases against the external decoder. |
| Scanner and broker | `test_secure_stack.py` sends clean and EICAR test bytes through the real upload API and tests unauthenticated internal calls and broker outages. `verify-scanner.py` checks a running scanner. `test_rescan.py` verifies withdrawal and replacement races. |
| Media origin | `test_secure_stack.py` checks signed URLs, tampering, draft previews, session revocation, publication and restrictive responses. The Chrome walkthrough verifies loaded images and that media requests omit cookies and authorization. |
| Audit history | `test_operational_security.py` checks signed records, rotation, restart validation, edits, tail truncation, secret-field rejection and capacity exhaustion. `test_audit_delivery.py` checks durable delivery after a commit and fail-closed authorization outages. |
| Keys and backups | `test_operational_security.py` checks DPAPI tampering, version/record/field binding, encrypted backup tampering and restore path constraints. `test_maintenance.py` checks TLS/HMAC/lookup rotation, retained recovery material, checkout retries and operator credential recovery. |
| Database least privilege | `test_postgres_live.py` starts a real disposable TLS PostgreSQL server and checks forbidden DDL, server file/program access, table reads, read-only catalog, SQL probes, registration, checkout races, retry and fulfillment, then encrypted dump/restore. |
| Supply chain | `security-check.ps1`, the three hash lock files, `security-scan.py` and `evidence` contain reproducible checks and dated advisory/inventory results. |

Administrator-only firewall, per-service filesystem isolation and bounded-volume enforcement have not been exercised on this host because activation was deferred. They must not be counted as passed attack tests. Unknown exploits, a compromised host administrator and future dependency changes are not covered by a finite test suite.
