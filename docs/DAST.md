# OWASP ZAP: execution and evidence contract

OWASP ZAP is the primary capability. Existing pytest, API, contract, persistence, Selenium and Locust surfaces remain complementary. The production entrypoint is `python3.13 dast/run.py {juice-shop,mock}` on a Linux Docker host; no external target override exists.

## Scope and authorization

The runner creates its own ephemeral internal Docker network and target container. Neither the target nor ZAP publishes host ports. The scanner shares the target's network namespace, so the existing mock can keep its literal loopback binding. ZAP's API is loopback-bound and protected by a random per-run key; the key is never passed to the target or retained in reports. Containers have dropped Linux capabilities, no-new-privileges, memory/CPU/PID bounds, no GitHub credentials and no Docker socket.

Image pulls and the mock's hash-locked dependency installation happen before the isolated runtime starts. Network isolation is a defense in depth, not a container-escape proof. Run untrusted vulnerability labs only on disposable hosts. Never point these routines at a public Juice Shop demo or any third-party site.

| Lane | Internal target | Seeds | Active target |
| --- | --- | --- | --- |
| `juice-shop` | `http://127.0.0.1:3000` | `/`, `/rest/products/search?q=apple` | Product-search endpoint |
| `mock` | `http://127.0.0.1:5000` | `/health`, `/posts`, `/posts/1?probe=safe`, `/ui`, `/ui/details` | `/posts/1?probe=safe` |

The mock is the existing `mock/server.py`, not a substitute implementation. Its dependencies are the exact Flask closure extracted from `requirements-lock/python-3.13.txt`; no separate ungoverned package versions are introduced.

## Scan phases

1. Validate immutable image references, pull exact images, and verify their repository digests.
2. Start the owned target and loopback-only ZAP daemon on the internal network.
3. Require scanner and target readiness within 120 seconds; prove configured scope and access each required seed.
4. Run the traditional spider with depth 3 and at most 10 children per node; require the returned scan ID to reach 100 within 180 seconds.
5. Execute the bounded active policy: SQL injection (`40018`), reflected XSS (`40012`), and path traversal (`6`). Require the exact enabled-rule set and returned scan ID, and prove nonzero active HTTP requests; completion deadline is 600 seconds.
6. Drain the passive-analysis queue to zero within 120 seconds.
7. Generate ZAP's native traditional HTML and JSON reports. Record scanner version, image/policy identities, scan IDs, phase completion, observed URLs and report SHA-256 hashes.
8. Independently validate the report schema, target origin, required seed coverage, report hashes and finding policy; then remove the owned containers and network.

The Docker controller itself has a 1,080-second execution deadline, and the scan job has a 25-minute deadline including image pulls and cleanup. Errors are not silently retried into success; only readiness and asynchronous phase completion are polled. Empty, missing, truncated, mismatched or malformed evidence cannot satisfy the gate. A forcibly cancelled hosted runner also destroys its disposable runtime; an interrupted run must never be interpreted as a passed scan.

## Finding policy and baseline review

The two targets have intentionally different acceptance semantics. Juice Shop must demonstrate SQL-injection detection and may report only rule/severity combinations explicitly reviewed in `dast/policy.json`. Counts and instance URLs can vary with crawl order; they are not used as brittle exact-count assertions. New rule IDs, increased accepted severities, or missing required detection fail. The controlled mock rejects every medium/high finding.

A new image or scan-policy version is a reviewed code change. Run both scans, inspect the native report and controller evidence, classify every changed finding, and update the baseline only with an explanation and provenance in the PR. Never auto-accept the current report, suppress the required positive control, or expand allowed findings solely to make CI green. Image versions and add-ons remain pinned by the committed digest; routine runs do not update ZAP add-ons.

The initial baseline was reviewed from run `52766163761`, using ZAP `2.17.1`: high SQL injection (`40018`), medium missing CSP (`10038`), medium cross-domain misconfiguration (`10098`), low application-error disclosure (`90022`), and informational modern-web identification (`10109`). The exact report SHA-256, commit, run and per-rule rationale are retained in the policy. These are expected findings in the intentionally vulnerable lab, not exceptions for the controlled mock or framework.

The baseline is a tool/target regression contract—not a declaration that intentionally vulnerable software is acceptable for production. Scanner health, report integrity, finding drift, and application security are separate claims.

## Reports, retention and repository security

`reports/dast/<lane>/` contains the native `zap-report.html` and `zap-report.json`, scanner phase manifest `scan.json`, host lifecycle manifest `execution.json`, bounded logs, and `summary.json` on success. Artifacts are kept for 14 days and include failed-run diagnostics when available. Previous output must be moved before a local rerun, so stale evidence cannot be reused.

The DAST workflow is read-only to repository contents. There is no SARIF upload, `security-events: write`, issue creation, or code-scanning integration for dummy-target findings. Download the report artifact from Actions and view HTML locally. Do not disable CodeQL, Dependabot, secret scanning, or Trivy to accommodate the deliberately vulnerable target. The target image is pulled externally; its vulnerable application source and dependency manifests are not vendored into this repository.

## Confidence limits

This is an unauthenticated bounded CI DAST profile, not exhaustive coverage. It does not claim authenticated workflows, AJAX/SPA exploration, every ZAP active rule, business-logic testing, production database coverage, production authorization, or penetration-test equivalence. A scan's retained version/policy/scope evidence defines its confidence boundary.

`tests/security/test_security.py` retains a complementary direct Python SDK check for an explicitly provisioned local daemon. The mandatory two-target lane does not depend on that test or on an already-running external service. Dedicated DAST execution never turns absent infrastructure into a skipped success.

## Failure triage

| Failure | Inspect | Correct response |
| --- | --- | --- |
| Provisioning/readiness | `execution.json`, target/ZAP logs | Repair owned infrastructure or the pinned image; do not skip |
| Scan timeout | `scan.json`, controller/ZAP logs | Diagnose the bounded endpoint/rule; do not mark partial scans complete |
| Required detection absent | Juice Shop report and active scan policy | Verify seeded endpoint and real enabled detector; do not remove the control |
| Finding drift | Native HTML/JSON plus image/policy change | Review and explicitly accept legitimate baseline change or fix the regression |
| Mock medium/high alert | Exact request/response evidence | Fix the controlled fixture; keep the threshold |
| Report/schema/digest failure | Manifest and artifacts | Treat the result as invalid evidence |
| Cleanup failure | `execution.json` | Destroy only the owned named containers/network; keep the run failed |

## Primary tool references

- [ZAP API](https://www.zaproxy.org/docs/api/)
- [ZAP report generation](https://www.zaproxy.org/docs/desktop/addons/report-generation/)
- [ZAP SQL-injection rule](https://www.zaproxy.org/docs/alerts/40018/)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
