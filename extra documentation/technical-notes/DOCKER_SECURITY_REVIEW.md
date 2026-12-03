# Docker security review

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.


Reviewed on 25 November 2026. The running deployment, not the earlier proposed Compose design, is the subject of this review. DOCKER.md is the operating guide; evidence/history/docker-verification.json identifies the actual tests and image IDs.

Windows and Linux test runs overlap: 433 passed on Windows, 322 selected cases passed in Linux, and one Windows-only live fixture was deliberately deselected in the Linux subset. The real Docker API/Chrome, resource/peer/volume and scanner outage checks passed. Encrypted backup/restore, rotations, lost-factor recovery and post-restore payment also passed.

The local offline Trivy scan found zero known vulnerabilities in each of the three final runtime images. No vulnerability suppression was used. Images were not uploaded. This is a dated advisory result, not a guarantee against future vulnerabilities.

## Trust boundaries

Browser input crosses Nginx and then the shared central RBAC/ABAC/business layer. Private services still authenticate each other; topology alone grants no authority. Individual UIDs and volume mounts separate data and keys. The collector signs events independently. Only the scan relay and scanner share a network namespace, with separate files and processes. The host, Docker daemon and explicit offline operator remain trusted.

## DC01 Accidentally exposed backend ports

Only Nginx publishes 127.0.0.1 ports. Other services have no host bindings; application proxy proof remains mandatory.

Evidence: Compose and real port/peer probes. `tests/test_docker.py::test_compose_enforces_layered_isolation_and_bounded_resources`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC02 Reading another service database or keys

Distinct UIDs and named volumes; own secret mount is read-only. App cannot mount the gateway DB or collector signing key.

Evidence: Real UID, file mode and mount checks. `tests/test_docker.py::test_bootstrap_preserves_state_and_separates_keys`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC03 Forged service traffic or spoofed forwarding headers

Verified TLS identity, fixed service destinations, exact peer addresses and purpose-specific MACs. Proxy alone sets the client IP.

Evidence: Peer, MAC, replay and TLS cases. `tests/test_docker.py::test_internal_peer_is_not_a_substitute_for_hmac_or_tls`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC04 Root or host privilege escalation

Nonroot runtime, all capabilities dropped, no-new-privileges, default seccomp and no Docker socket, host bind or host PID/network namespace.

Evidence: Real process/kernel configuration. `tests/test_docker.py::test_compose_enforces_layered_isolation_and_bounded_resources`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC05 Changing executable files or filling temporary storage

Read-only application root and keys; noexec/nosuid/nodev tmpfs with fixed size. All Nginx module buffers use this bounded space.

Evidence: Read-only mounts and startup tests. `tests/test_docker.py::test_bootstrap_preserves_state_and_separates_keys`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC06 Malicious image decoder input

Raw scan, isolated limited child, raster rebuild and rescan; finite bytes/pixels/slots/time. Decoder UID cannot read other roles. A compromised decoder can still access its own role material.

Evidence: Upload/EICAR and hard-limit cases. `tests/test_docker.py::test_linux_worker_limits_lower_both_hard_and_soft_bounds`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC07 Scanner impersonation or unsafe scan result

TLS/MAC relay has separate files and UID. Raw ClamAV port stays namespace-loopback; ambiguous replies, malware, stale definitions and outages fail closed.

Evidence: Real EICAR and outage/recovery. `tests/test_docker.py::test_scan_relay_keeps_plain_clamav_local_and_requires_peer_mac_tls`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC08 Lateral movement or arbitrary outbound fetching

Six internal links, no caller-selected destination, fixed TLS identities and peer checks. Backend TCP and external DNS probes are denied. Edge/updater have distinct ingress/update roles.

Evidence: Actual cross-network/egress probes. `tests/test_docker.py::test_deployment_destinations_cannot_become_arbitrary_fetches`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC09 Memory, CPU, process or password-work exhaustion

Finite cgroups, bounded WSGI queues/threads, Argon2-aware worker count, rate budgets and limited restarts. Twenty-four login attempts preserve ordinary reads.

Evidence: Cgroups and real login load. `tests/test_docker.py::test_wsgi_pool_rejects_unbounded_or_invalid_concurrency`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC10 One producer forging another audit source

Separate app/gateway MAC channels and peer links. Collector assigns producer and alone holds its signing key. External checkpoints still protect against complete trusted rollback.

Evidence: Separate-channel and chain checks. `tests/test_docker.py::test_separate_audit_channels_cannot_forge_another_producer`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC11 Leaked workstation files in an image or ZIP

Build-context allowlist; runtime, docker-runtime, installed tools, virtualenv, keys and DBs excluded. Private state is generated only in volumes.

Evidence: Context/package hashes and source gate. `tests/test_docker.py::test_base_images_and_linux_dependencies_are_pinned_without_windows_packages`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC12 Vulnerable dependencies or mutable image tags

Digest-pinned bases, hash-locked wheels, vendor zlib/Kerberos fixes and removal of runtime build tools. All three final images have zero findings in the dated local scan.

Evidence: Trivy and Python advisory files. `tests/test_docker.py::test_base_images_and_linux_dependencies_are_pinned_without_windows_packages`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC13 Lost keys, partial setup or stale edge rules

Never reseed nonempty unknown state. Key hashes/ownership and edge revision are verified. Reviewed offline refresh applies current rules and updates the checkpoint.

Evidence: Restart/tamper/refresh cases. `tests/test_docker.py::test_existing_docker_state_refuses_stale_edge_rules_until_explicit_refresh`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC14 Backup disclosure, tampering or destructive restore

Argon2id plus AES-GCM, bounded strict paths and new empty target volumes. Passphrase stays off argv. Restore revokes sessions, pending proofs and recovery material.

Evidence: Real encrypted round trip and negatives. `tests/test_docker.py::test_docker_backup_is_authenticated_and_restore_never_overwrites`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC15 Rotation breaking identity, payment retry or old data

Offline PII/lookup migrations retain versions and verify fingerprints; service/TLS changes update all participants. Restored deployment completes a new payment.

Evidence: Real rotations and post-restore API. `tests/test_docker.py::test_docker_offline_rotation_keeps_accounts_decryptable_and_updates_checkpoint`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC16 Lost staff factor or misuse of maintenance

Recovery codes and explicit local offline reset revoke old factors/sessions. Networkless operator tools are distinct from Admin business APIs and require Docker authority.

Evidence: Real reset and MFA reenrollment. `tests/test_docker.py::test_docker_lost_factor_recovery_uses_private_ticket_store`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC17 Browser/media confusion or untrusted local certificate

Canonical storefront and separate cookie-free media hostname, scoped signed previews, strict headers and verified backend TLS. Browser CA import is an explicit user step.

Evidence: Chrome, media and CA checks. `tests/test_docker.py::test_docker_restore_revokes_sessions_and_used_recovery_material`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## DC18 Trusted host, shared kernel, persistent growth or unresolved business risk

Host/Docker admin remains trusted. Monitor VM disk and archive signed logs. Per-volume quotas, full D34 reconciliation, D31 retention/deletion and capability theft limits are not claimed solved.

Evidence: Residual risk and operator procedure. `tests/test_docker.py::test_compose_enforces_layered_isolation_and_bounded_resources`; actual running-service checks are in `docker.py verify` and `deploy/docker/verify_runtime.py`.

## API and error contracts

The public marketplace/gateway OpenAPI remains 37 paths / 60 operations including HEAD. Native internal endpoints are POST /decode, /rescan and /audit. Docker additionally uses POST /gateway-audit, /scan and /scan-health. They are private support-service contracts: fixed TLS identity, exact caller peer, purpose MAC and bounded request. They are not storefront endpoints. Local TLS liveness checks do not add a public health bypass.

Missing identity is 401; authenticated role/policy denial is 403; private/foreign or unknown objects are concealed with 404; invalid payload is 400; workflow/idempotency conflicts are 409; limits use 413/415/429; security dependency outage uses 503. Normal registration deliberately returns 202; logout returns 204. Successful attack-shaped literal text may remain 200 without execution or protected mutation.
