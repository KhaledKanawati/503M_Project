# Threat model traceability

The authoritative security document is [THREAT_MODEL.docx](../THREAT_MODEL.docx). Part I section 5 is the threat register; section 8 resolves V01–V41 to exact test functions. Appendix A defines G01–G55. Sections 0.1 and 0.5–0.7 provide requirement, OWASP and interaction cross-checks.

**Trace chain:** threat ID → affected data flow → controls and implementation → test evidence → acceptance criteria and residual risk.

For example, T01 follows F01–F04 through G09–G15 to account/session/MFA code and V01, V25 and V26. The links below open the submitted source files; the second table identifies the exact test functions.

T20 (retention/deletion) and T21 (native host isolation) explicitly retain design or activation limits. Their missing capabilities are not represented as passing tests.

| Threat | STRIDE and flows | Controls and implementation | Evidence |
| --- | --- | --- | --- |
| T01 Account and session impersonation | S E; F01 F02 F03 F04 | G09–G15: Argon2id, opaque digest-stored cookies, rotation/expiry/revocation, generic failures and staff MFA. [market/accounts.py](../code/marketplace/market/accounts.py); [mfa.py](../code/marketplace/market/mfa.py). | [V01](#v01), [V25](#v25), [V26](#v26) |
| T02 Cross site request forgery | S T; F01 F02 F03 F04 | G16–G18: session-bound CSRF, Origin/Fetch Metadata, JSON writes and cookie flags. [market/accounts.py](../code/marketplace/market/accounts.py); [policy.py](../code/marketplace/market/policy.py); [http.py](../code/marketplace/market/http.py). | [V05](#v05) |
| T03 Object and role escalation | E I; F02 F03 F04 F05 | G01–G08: bound central policy, stored roles, P1 ownership/P2 verification, bootstrap and suspension. [market/policy.py](../code/marketplace/market/policy.py); [policy.json](../code/marketplace/market/policy.json). | [V02](#v02), [V03](#v03), [V04](#v04) |
| T04 Order workflow bypass | T E; F01 F02 F04 F05 | G03 G06: stored owner/state checked within guarded writes. [market/orders.py](../code/marketplace/market/orders.py); [policy.py](../code/marketplace/market/policy.py). | [V04](#v04) |
| T05 Underpayment and invalid baskets | T; F01 F04 F05 F06 | G05 G20–G24: allowlists, true integers, bound SQL and current server prices. [market/checkout.py](../code/marketplace/market/checkout.py); [coupons.py](../code/marketplace/market/coupons.py); [http.py](../code/marketplace/market/http.py). | [V10](#v10), [V13](#v13) |
| T06 Stock and coupon race | T D; F04 F05 F06 | G25–G27: serialized business checks, guarded updates and unique redemption constraints. [market/checkout.py](../code/marketplace/market/checkout.py); [db.py](../code/marketplace/market/db.py); [market.sql](../code/marketplace/market/market.sql). | [V11](#v11), [V12](#v12) |
| T07 Forged payment decision | S T R; F06 F07 | G28 G38: pinned TLS; request/response purpose, time and HMAC; bind amount, USD, key and request digest. [market/payment.py](../code/marketplace/market/payment.py); [gateway.py](../code/marketplace/market/gateway.py). | [V14](#v14), [V23](#v23) |
| T08 Duplicate charge or changed retry | T; F04 F05 F06 F07 | G27–G28: buyer/key uniqueness, keyed original-input fingerprint and gateway replay persistence. [market/checkout.py](../code/marketplace/market/checkout.py); [gateway.py](../code/marketplace/market/gateway.py). | [V12](#v12), [V15](#v15) |
| T09 Injection and private file disclosure | T I E; F01 F02 F04 F05 | G17 G20–G23 G40: parameter binding, fixed query choices/assets, safe DOM and no arbitrary fetch/shell sink. [market/catalog.py](../code/marketplace/market/catalog.py); [web.py](../code/marketplace/market/web.py); assets/app.js. | [V06](#v06), [V07](#v07), [V08](#v08), [V09](#v09) |
| T10 Sensitive data exposure | I T; F05 F07 F18 F20 F22 | G29 G48–G50: explicit projections, field/record-bound AES-GCM, separate lookup key and private DPAPI files. [market/crypto.py](../code/marketplace/market/crypto.py); [secret_store.py](../code/marketplace/market/secret_store.py). | [V29](#v29), [V37](#v37) |
| T11 Default credentials and suspension bypass | S E; F03 F04 F05 | G07 G08 G15: first Admin email/password rotation, active-account rechecks and session/pending-proof revocation. [market/accounts.py](../code/marketplace/market/accounts.py). | [V02](#v02), [V31](#v31) |
| T12 Resource exhaustion | D; F01 F02 F04 F10 F11 F12 | G33 G39 G42: byte/time/connection/worker limits, durable rate counters and decoder jobs. [market/server.py](../code/marketplace/market/server.py); [process_limits.py](../code/marketplace/market/process_limits.py); nginx templates. | [V17](#v17), [V18](#v18), [V33](#v33), [V36](#v36) |
| T13 Audit deletion or event loss | R I T; F15 F16 F17 F05 | G44–G47: field allowlist, signed chain/head and bounded durable success outbox. [market/audit_store.py](../code/marketplace/market/audit_store.py); [audit_outbox.py](../code/marketplace/market/audit_outbox.py). | [V27](#v27), [V28](#v28) |
| T14 Configuration and supply chain compromise | S T E; F04 F13 F18 F24 F25 F26 | G01 G40 G54–G55: startup inventory checks, fixed assets, hash locks, verified downloads, SBOM and dated scans. [market/app.py](../code/marketplace/market/app.py); [security-check.ps1](../code/marketplace/security-check.ps1). | [V35](#v35) |
| T15 Hostile image execution and malware | T E D; F02 F10 F11 F12 F13 | G30–G35: owner/CSRF first, JPEG/PNG checks, two ClamAV scans, fresh signatures and reconstruction inside a Windows job. [market/upload_security.py](../code/marketplace/market/upload_security.py); [decoder_worker.py](../code/marketplace/market/decoder_worker.py). | [V16](#v16), [V17](#v17), [V18](#v18), [V19](#v19) |
| T16 Private image token misuse | S I T; F08 F09 F05 | G19 G36: timed signed product/session scope, active publication/owner check and canonical signature encoding. [market/media.py](../code/marketplace/market/media.py); [nginx/media.conf.template](../code/marketplace/nginx/media.conf.template). | [V20](#v20), [V21](#v21), [V19](#v19) |
| T17 Proxy or internal service impersonation | S E T; F04 F06 F10 F14 F15 F16 | G37 G38 G41: loopback peer, per-launch proxy secret, verified TLS and purpose/time/nonce/body-bound MAC. [market/proxy.py](../code/marketplace/market/proxy.py); [internal.py](../code/marketplace/market/internal.py). | [V22](#v22), [V23](#v23), [V24](#v24) |
| T18 Backup or recovery corruption | T I E; F19 F20 F21 F22 F23 | G50–G52: authenticated bounded archive, allowlisted paths, fresh restore, DPAPI rewrap and credential revocation. [market/backups.py](../code/marketplace/market/backups.py); [pg_backup.py](../code/marketplace/market/pg_backup.py); [manage.py](../code/marketplace/manage.py). | [V30](#v30), [V31](#v31) |
| T19 Scarce goods abuse across identities | D T; F01 F04 F05 | G25 G26 G42 provide stock/coupon integrity and per-account throttles; they do not establish person-level allocation. Decisions D17–D20. | [V33](#v33) |
| T20 Unbounded privacy retention | I; F05 F17 F23 | G29 G44 G48 and bounded active audit files reduce exposure; response scoping is implemented. Decision D31 remains a separate retention/deletion policy. | Design/activation review; see documented limitation |
| T21 Shared Windows identity compromise | E I T D; F18 F17 F20 F22 | Private ACLs, loopback authentication and decoder jobs reduce exposure. Native service accounts/ACL/firewall/volume tools are prepared, not installed. | Design/activation review; see documented limitation |
| T22 Gateway approval before marketplace crash | T R; F05 F06 F07 | G27 G28 retain gateway idempotency and matching-retry recovery. D34 records the missing full reconciliation mechanism. | [V34](#v34) |
| T23 Admin self-lockout and duty bypass | D E; F03 F04 F05 | Central ABAC policy SoD ([market/policy.py](../code/marketplace/market/policy.py) not_self, bound to account_status in [market/policy.json](../code/marketplace/market/policy.json)) denies any status change whose target is the caller, logs the deny with policy SoD and fails closed. | [V38](#v38) |
| T24 Leaked or padded passphrases | S; F01 F02 F03 | password_value() and weak_password() in [market/accounts.py](../code/marketplace/market/accounts.py) reject a new password whose normalized form or core is in a 29,974-entry normalized local password blocklist (market/common-passwords.txt, zxcvbn, MIT), a repeated short unit, or fewer than four distinct characters. Applies to registration, password change and Admin bootstrap. Argon2id and login limits still apply. | [V40](#v40) |

## Exact test references

| ID | Submitted test file | Exact function or functions |
| --- | --- | --- |
| <a id="v01"></a>V01 | [test_accounts.py](../code/marketplace/tests/test_accounts.py) | `test_auth_cookie_fixation_expiry_logout_and_forgery` |
| <a id="v02"></a>V02 | [test_accounts.py](../code/marketplace/tests/test_accounts.py) | `test_bootstrap_gate_role_separation_and_suspension` |
| <a id="v03"></a>V03 | [test_catalog.py](../code/marketplace/tests/test_catalog.py) | `test_p1_and_p2_draft_ownership_and_publish_fail_closed` |
| <a id="v04"></a>V04 | [test_checkout.py](../code/marketplace/tests/test_checkout.py) | `test_order_state_machine_and_all_order_views_are_scoped` |
| <a id="v05"></a>V05 | [test_slide_access.py](../code/marketplace/tests/test_slide_access.py) | `test_slide_csrf_cross_site_form_and_sibling_origin` |
| <a id="v06"></a>V06 | [test_slide_inputs.py](../code/marketplace/tests/test_slide_inputs.py) | `test_slide_sql_payload_remains_search_text` |
| <a id="v07"></a>V07 | [test_slide_inputs.py](../code/marketplace/tests/test_slide_inputs.py) | `test_slide_command_payload_cannot_spawn_process` |
| <a id="v08"></a>V08 | [test_slide_inputs.py](../code/marketplace/tests/test_slide_inputs.py) | `test_slide_ssrf_payload_cannot_trigger_dns_or_egress` |
| <a id="v09"></a>V09 | [test_surface.py](../code/marketplace/tests/test_surface.py) | `test_xss_remains_json_text_and_client_has_safe_dom_sinks` |
| <a id="v10"></a>V10 | [test_checkout.py](../code/marketplace/tests/test_checkout.py) | `test_checkout_attack_payloads_never_charge` |
| <a id="v11"></a>V11 | [test_checkout.py](../code/marketplace/tests/test_checkout.py) | `test_coupon_scope_expiry_once_per_buyer_and_cap` |
| <a id="v12"></a>V12 | [test_checkout.py](../code/marketplace/tests/test_checkout.py) | `test_parallel_checkout_serializes_stock_coupon_and_idempotency` |
| <a id="v13"></a>V13 | [test_checkout.py](../code/marketplace/tests/test_checkout.py) | `test_decline_does_not_consume_then_signed_approval_and_no_reuse` |
| <a id="v14"></a>V14 | [test_gateway.py](../code/marketplace/tests/test_gateway.py) | `test_gateway_reply_bound_to_amount_currency_key_request_and_decision` |
| <a id="v15"></a>V15 | [test_gateway.py](../code/marketplace/tests/test_gateway.py) | `test_gateway_idempotency_concurrent_replay_and_payload_binding` |
| <a id="v16"></a>V16 | [test_photos.py](../code/marketplace/tests/test_photos.py) | `test_slide_upload_payloads_against_real_photo_endpoint` |
| <a id="v17"></a>V17 | [test_photos.py](../code/marketplace/tests/test_photos.py) | `test_photo_decompression_bomb_and_animation_are_rejected` |
| <a id="v18"></a>V18 | [test_operational_security.py](../code/marketplace/tests/test_operational_security.py) | `test_windows_job_enforces_limits_before_untrusted_work` |
| <a id="v19"></a>V19 | [test_secure_stack.py](../code/marketplace/tests/test_secure_stack.py) | `test_full_upload_scan_media_and_staff_mfa_through_https` |
| <a id="v20"></a>V20 | [test_media.py](../code/marketplace/tests/test_media.py) | `test_signed_media_expiry_publication_owner_and_session_binding` |
| <a id="v21"></a>V21 | [test_media.py](../code/marketplace/tests/test_media.py) | `test_media_rejects_signature_encoding_aliases_and_changed_signature` |
| <a id="v22"></a>V22 | [test_nginx.py](../code/marketplace/tests/test_nginx.py) | `test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers` |
| <a id="v23"></a>V23 | [test_nginx.py](../code/marketplace/tests/test_nginx.py) | `test_nginx_rejects_untrusted_upstream_certificate` |
| <a id="v24"></a>V24 | [test_operational_security.py](../code/marketplace/tests/test_operational_security.py) | `test_internal_authentication_rejects_replay_body_changes_and_expiry` |
| <a id="v25"></a>V25 | [test_mfa.py](../code/marketplace/tests/test_mfa.py) | `test_known_password_cannot_enroll_without_private_operator_ticket` |
| <a id="v26"></a>V26 | [test_mfa.py](../code/marketplace/tests/test_mfa.py) | `test_replayed_totp_and_recovery_codes_are_rejected` |
| <a id="v27"></a>V27 | [test_audit_delivery.py](../code/marketplace/tests/test_audit_delivery.py) | `test_committed_event_survives_delivery_outage_and_replays_with_stable_id` |
| <a id="v28"></a>V28 | [test_operational_security.py](../code/marketplace/tests/test_operational_security.py) | `test_signed_audit_detects_edits_tail_truncation_and_restarts` |
| <a id="v29"></a>V29 | [test_operational_security.py](../code/marketplace/tests/test_operational_security.py) | `test_versioned_keys_bind_version_field_and_record` |
| <a id="v30"></a>V30 | [test_operational_security.py](../code/marketplace/tests/test_operational_security.py) | `test_encrypted_backup_is_portable_authenticated_and_never_overwrites` |
| <a id="v31"></a>V31 | [test_maintenance.py](../code/marketplace/tests/test_maintenance.py) | `test_operator_recovery_resets_password_revokes_sessions_and_requires_new_staff_mfa` |
| <a id="v32"></a>V32 | [test_postgres_live.py](../code/marketplace/tests/test_postgres_live.py) | `test_pg_runtime_roles_cannot_manage_schema_read_server_files_or_other_data` |
| <a id="v33"></a>V33 | [test_slide_flows.py](../code/marketplace/tests/test_slide_flows.py) | `test_slide_automated_checkout_burst_respects_account_limit` |
| <a id="v34"></a>V34 | [test_slide_flows.py](../code/marketplace/tests/test_slide_flows.py) | `test_slide_interrupted_commit_rolls_back_then_replays_same_charge` |
| <a id="v35"></a>V35 | [test_surface.py](../code/marketplace/tests/test_surface.py) | `test_complete_openapi_inventory_and_policy_bindings` |
| <a id="v36"></a>V36 | [test_nginx.py](../code/marketplace/tests/test_nginx.py) | `test_nginx_tls_versions_and_slow_request_timeout` |
| <a id="v37"></a>V37 | [test_accounts.py](../code/marketplace/tests/test_accounts.py) | `test_at_rest_keys_are_separate_and_material_is_not_plaintext` |
| <a id="v38"></a>V38 | [test_audit_fixes.py](../code/marketplace/tests/test_audit_fixes.py) | `test_sod_policy_denies_admin_self_suspension_and_allows_others` |
| <a id="v39"></a>V39 | [test_audit_fixes.py](../code/marketplace/tests/test_audit_fixes.py) | `test_admin_can_find_account_by_email_and_others_cannot; test_admin_account_lookup_reaches_signed_collector_without_private_fields` |
| <a id="v40"></a>V40 | [test_audit_fixes.py](../code/marketplace/tests/test_audit_fixes.py) | `test_leaked_or_padded_passwords_are_rejected; test_reasonable_passphrases_are_accepted` |
| <a id="v41"></a>V41 | [test_audit_fixes.py](../code/marketplace/tests/test_audit_fixes.py) | `test_order_list_names_the_item_and_store; test_seed_has_two_finance_officers_and_two_verified_stores` |

Current verification: [455-test JUnit result](../code/marketplace/evidence/pytest-final.xml), [Docker launch and API checks](../code/marketplace/evidence/docker-final-launch.json), and [desktop/mobile browser check](../code/marketplace/evidence/browser-final.json).

The [machine-readable model](../code/marketplace/evidence/threat-model.json) contains the full acceptance criteria, residual risks and priorities.
