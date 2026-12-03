# Verification evidence

The final 1 December 2026 Windows source/live-service run passed **455 tests**, with no failures, errors or skips. The fresh desktop/mobile Chrome smoke check also passed.

| Current record | Meaning |
| --- | --- |
| [final-verification.json](final-verification.json) | Scope, final result, fixes, approved roster, browser result and explicit limits |
| [docker-final-launch.json](docker-final-launch.json) | Fresh Docker launch, eight healthy services and 56 API acceptance check records |
| [pytest-final.xml](pytest-final.xml) | Full final JUnit result |
| [browser-final.json](browser-final.json) and [browser-final.txt](browser-final.txt) | Fresh browser check and its output |
| [requirements-checklist.json](requirements-checklist.json) | 39 checks against the six-page brief |
| [threat-model.json](threat-model.json) | Current 24-threat model, 41 evidence references and 26 flows, matching THREAT_MODEL.docx |
| [submission-manifest.json](submission-manifest.json) | Final package hashes; excludes only itself |

The [history](history) folder retains earlier test/result snapshots, including the initial 1 December run that identified the corrected audit-schema and stale-test issues. The final result above supersedes those development results. Test scopes overlap and are not added together as unique checks.

The [archive](<../../../extra documentation/archive>) folder holds the earlier SECURITY and LOCAL_SECURITY_TEST_REPORT Word files. They are historical supporting material, not competing security submissions. [http-review](http-review) and `live-journey.json` retain the dated 27 November request captures; saved Postman examples use the same historical context.

Older Docker, advisory and browser artifacts retain their original dates. No current Docker runtime, fresh vulnerability scan, host-isolation activation or complete D34 reconciliation is implied by preserving them.
