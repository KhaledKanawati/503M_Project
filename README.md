# Market Square submission

**Start with [THREAT_MODEL.docx](THREAT_MODEL.docx).** It is the single required security document, containing the threat model with traceability, requirements checklist, controls, verification evidence, residual risks and team contributions.

## Package contents

```text
README.md
THREAT_MODEL.docx           Required security document and threat model
code/
  marketplace/             Runnable application, Docker setup, seed, OpenAPI and tests
traceability/
  TRACEABILITY.md          Threat → controls/code → exact test reference index
  diagrams/                Data-flow and deployment diagrams
extra documentation/
  documents/
    COMPLETE_REPORT.docx   General project report and illustrated walkthrough
    NORMAL_DEMO.docx       Normal demonstration guide
  technical-notes/         Supporting implementation and operating notes
  archive/                 Earlier reports retained as historical evidence
```

[TRACEABILITY.md](traceability/TRACEABILITY.md) links the 24 threats and 41 evidence references to submitted code and exact test functions. The [general project report](<extra documentation/documents/COMPLETE_REPORT.docx>) and [normal demo guide](<extra documentation/documents/NORMAL_DEMO.docx>) are supplemental documents. THREAT_MODEL.docx is the authoritative security submission.

## Run with Docker

With Docker Desktop running Linux containers, open a terminal at the extracted package root and run:

```powershell
cd code/marketplace
python docker.py start
```

Open **https://127.0.0.1:8443**. [DOCKER.md](code/marketplace/DOCKER.md) explains first-time certificate trust and staff MFA setup. The [application README](code/marketplace/README.md) lists seeded accounts, passwords, coupons and workflows. The [submission guide](code/marketplace/SUBMISSION.md) records the instructor-approved four-member team and equal 25% shares.

## Verification and source locations

The application passed 455 Windows tests and desktop/mobile Chrome checks. Docker built and started the final application with eight healthy services, verified HTTPS and 56 passing API acceptance check records. These scopes overlap and are not added together. [Verification details](code/marketplace/evidence/final-verification.json) retain scope and limits; no fresh image vulnerability scan is claimed.

- [OpenAPI](code/marketplace/openapi.json) covers all 37 marketplace/gateway paths and 60 operations including HEAD.
- Application source and tests are in `code/marketplace/market/` and `code/marketplace/tests/`.
- Current evidence and internal integrity records are in `code/marketplace/evidence/`. Run `python verify-submission.py` from `code/marketplace/` to check application files.

Source file paths printed inside the reports use `code/marketplace/` as their base. Diagram references resolve to `traceability/diagrams/`. The current general report and normal demo are in `extra documentation/documents/`; archived reports do not override THREAT_MODEL.docx.
