# Local HTTPS security review

The authoritative security document is [THREAT_MODEL.docx](../../THREAT_MODEL.docx). This supporting technical note retains the dates and scope of its implementation records.

The 27 November review executed 557 external requests and 38 private service probes against the disposable local Docker deployment. All 60 documented operations had a successful legitimate request. The JSON evidence records expected and observed statuses, sanitized bodies and scenario assertions. Concurrent last-stock, last-coupon and exact-retry checks also passed.

Open evidence/http-review/all-requests.html for every recorded request and response. evidence/archive/LOCAL_SECURITY_TEST_REPORT.docx contains representative screen captures of that evidence. The captures are labelled as Python HTTPS observations.

Import market-square.postman_collection.json into Postman to inspect the saved requests and response examples. For replay, set the corresponding actor_cookie and actor_csrf variables from a fresh login, replace product/order/account IDs with IDs in that demo and choose the appropriate file for binary bodies. The collection is an inspection and individual replay aid. The automated fresh-state workflow is python docker.py verify --comprehensive --browser. Install the browser-test dependencies described in DOCKER.md first.

Start the server from this folder with docker compose up --build -d --wait --wait-timeout 1200. Docker includes Nginx, the APIs, image services, collector and scanner. The first start downloads signed scanner definitions. Open https://127.0.0.1:8443. Export the browser CA using docker compose cp edge:/run/market/edge/certificates/marketplace.cer ./marketplace.cer and follow DOCKER.md to trust this project's CA. Certificate trust is a separate one-time workstation action.

The slide-to-test inventory is in ATTACKS.md. SQL, shell, SSRF, XSS, file, CSRF, authentication, authorization and business-logic cases use the checked-in course payloads. Examples requiring OAuth, SMS, agents or fleet devices receive absent-capability checks. A successful literal-text response can be secure when the payload has no execution or unauthorized effect. Passing these cases establishes the recorded behavior. Remaining threat-model limitations require their stated deployment or product decisions.
