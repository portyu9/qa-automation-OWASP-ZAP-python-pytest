# OWASP ZAP DAST · Python / pytest Quality Engineering

[![DAST](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/dast.yml/badge.svg)](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/dast.yml)
[![CI](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/ci.yml/badge.svg)](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/ci.yml)
[![Extended](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/extended.yml/badge.svg)](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/extended.yml)
[![Repository Security](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/security.yml/badge.svg)](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/security.yml)
[![Docs](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/docs.yml/badge.svg)](https://github.com/portyu9/qa-automation-owasp-zap-dast-python-pytest/actions/workflows/docs.yml)

[![OWASP ZAP](https://img.shields.io/badge/OWASP%20ZAP-primary%20DAST-00549E?logo=zap&logoColor=white)](https://www.zaproxy.org/)
[![Juice Shop](https://img.shields.io/badge/OWASP%20Juice%20Shop-isolated%20target-F59E0B)](https://owasp.org/www-project-juice-shop/)
[![Python](https://img.shields.io/badge/Python-orchestration-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![pytest](https://img.shields.io/badge/pytest-complementary%20QE-0A9EDC?logo=pytest&logoColor=white)](https://pytest.org/)
[![Selenium](https://img.shields.io/badge/Selenium-browser-43B02A?logo=selenium&logoColor=white)](https://www.selenium.dev/)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-persistence-D71F00?logo=sqlalchemy&logoColor=white)](https://www.sqlalchemy.org/)
[![Locust](https://img.shields.io/badge/Locust-performance-00A398?logo=locust&logoColor=white)](https://locust.io/)
[![Trivy](https://img.shields.io/badge/Trivy-repository%20security-1904DA?logo=trivy&logoColor=white)](https://trivy.dev/)
[![License](https://img.shields.io/badge/License-MIT-2EA44F?logo=opensourceinitiative&logoColor=white)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-24292F?logo=github&logoColor=white)](.github/SECURITY.md)

**OWASP ZAP Dynamic Application Security Testing is the primary capability.** The repository provisions its own disposable targets, runs bounded spider/active/passive phases, and evaluates the resulting evidence. Python owns orchestration and policy; existing pytest unit, API, contract, persistence, browser, and performance suites remain complementary quality-engineering layers.

> [!IMPORTANT]
> Juice Shop is deliberately vulnerable. A passing DAST gate means the scanner completed and detected the required positive control within the reviewed finding policy—not that Juice Shop is secure. Missing scanners, skipped execution, timeouts, malformed reports, missing expected detection, and unreviewed finding drift fail the lane.

**Start here:** [DAST contract](#dast-contract) · [architecture](#architecture) · [quick start](#quick-start) · [reports](#reports-and-security-tab-separation) · [quality gates](#quality-gates) · [operations](docs/DAST.md)

## DAST contract

| Target | Role | Acceptance |
| --- | --- | --- |
| Ephemeral OWASP Juice Shop | Intentionally vulnerable positive control | Required SQL-injection detection; only reviewed rule/severity combinations are accepted |
| Existing repository-local Flask mock | Controlled security regression target | Spider and active scan complete; no medium/high findings |

Both lanes use immutable container digests from [`dast/images.json`](dast/images.json). The scanner shares the target's isolated network namespace, scans committed loopback targets, and publishes **no host ports**. The internal Docker network has no external route. Neither container receives GitHub credentials or a Docker socket.

The CI profile is intentionally bounded: traditional spider depth 3 / 10 children per node; passive analysis of discovered responses; active SQL injection, reflected XSS, and path-traversal rules against the explicitly seeded endpoint. It is **unauthenticated**, does not run an AJAX browser, and is not full SPA, business-logic, or penetration-test coverage. Details and deadlines are in [`docs/DAST.md`](docs/DAST.md).

## Architecture

```mermaid
flowchart TD
    CHANGE[Pull request / main / scheduled run] --> CONTRACTS[DAST negative controls]
    CONTRACTS --> LOCK[Reviewed immutable image and scan policy]
    LOCK --> ISOLATED[Ephemeral internal Docker network]
    ISOLATED --> JUICE[Juice Shop positive control]
    ISOLATED --> MOCK[Existing local mock regression]
    JUICE --> ZAP[OWASP ZAP: spider / active / passive]
    MOCK --> ZAP
    ZAP --> EVIDENCE[HTML + JSON + phase and lifecycle manifests]
    EVIDENCE --> POLICY[Detection baseline / severity / scope / completeness]
    POLICY --> GATE[dast-gate]
    CHANGE --> QE[Complementary pytest / Selenium / Locust]
    CHANGE --> REPOSEC[Repository CodeQL / Trivy / dependency controls]
    EVIDENCE --> ARTIFACTS[Actions artifacts only]
```

Tests own intent; fixtures own lifecycle; the DAST controller owns scope, deadlines and scan IDs; the evidence validator owns acceptance. Reporting never changes an execution failure into success. Existing framework boundaries are preserved in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start

### Primary: OWASP ZAP DAST

Use a Linux Docker host and Python 3.13. The commands provision local dummy targets; they do not accept an external URL.

```bash
python3.13 -m unittest discover -s dast/tests -v
python3.13 dast/run.py juice-shop
python3.13 dast/run.py mock
```

The Juice Shop lane needs no host Python third-party packages. The mock lane installs only the Flask closure, with hashes extracted from the existing authoritative Python 3.13 lock. Container images are pulled by digest before the isolated network is created. Reports are written to `reports/dast/<lane>/`; move the previous report directory before repeating a lane, since the runner rejects stale output reuse.

In GitHub Actions, run **OWASP ZAP DAST** manually or inspect its pull-request/main/scheduled run. Both target jobs must pass `dast-gate`; missing prerequisites fail rather than skip.

### Complementary: pytest quality engineering

Choose the lock matching the supported interpreter:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-lock/<matching-runtime>.txt
pytest --ignore=tests/e2e --ignore=tests/performance --ignore=tests/security
TEST_BROWSER=chrome pytest tests/e2e
TEST_BROWSER=firefox pytest tests/e2e
pytest tests/framework/test_pytest_capabilities.py --capability=fixtures
```

Native pytest discovery, fixtures, marks, warnings, node IDs, parallel-worker ownership, and reporting remain intact. See [`docs/OPERATIONS.md`](docs/OPERATIONS.md) for browser, Locust, dependency, and failure-triage commands.

## Reports and Security-tab separation

Each scan retains `zap-report.html`, `zap-report.json`, `scan.json`, `execution.json`, bounded container/controller logs, and a policy summary on success. Download the `zap-<lane>-<run>-<attempt>` artifact from the workflow run and open the HTML report locally. Reports are retained for **14 days**; incomplete runs retain available diagnostics but cannot pass.

**Dummy-target ZAP findings are artifacts, not repository security alerts.** The DAST workflow has only `contents: read`; it does not upload SARIF, write code-scanning results, or create issues. The intentionally vulnerable application's source and dependency tree are not vendored into this repository.

Repository security is a separate boundary: CodeQL, Trivy, Dependency Review, and dependency governance remain enabled. Real vulnerabilities in the framework or its dependencies must still be reported and fixed; they are not suppressed to accommodate the dummy target.

## Complementary capabilities

| Validation plane | Purpose | Evidence |
| --- | --- | --- |
| Unit / API / OpenAPI contract | Deterministic behavior and schema correctness | JUnit, coverage, run manifest |
| Persistence | SQLAlchemy repository and transaction behavior | Database tests |
| Native pytest | Fixtures, parametrization, mocking, asyncio and focused selection | Native node IDs and reports |
| Browser | Local-fixture Chrome behavior and Chrome/Firefox compatibility | Per-browser JUnit and bounded diagnostics |
| Performance | Workload policy and bounded loopback Locust script-health checks | Locust CSV evidence; not a capacity claim |
| Repository security | Source, dependency, secret and configuration risk | CodeQL, Trivy, dependency controls |
| Documentation | README, workflows, links and governance consistency | Documentation contract |

## Quality gates

| Gate | Responsibility |
| --- | --- |
| [`dast.yml`](.github/workflows/dast.yml) | **Primary:** `dast-gate` requires negative-control contracts and both real isolated ZAP scans |
| [`ci.yml`](.github/workflows/ci.yml) | Supported-runtime fast suites, source quality, evidence reconciliation and Chrome smoke |
| [`extended.yml`](.github/workflows/extended.yml) | Chrome/Firefox compatibility and bounded loopback Locust smoke |
| [`security.yml`](.github/workflows/security.yml) | Existing supply-chain policy, CodeQL, Trivy and Dependency Review |
| [`docs.yml`](.github/workflows/docs.yml) | README, links, workflow pins and executable documentation contracts |

`dast-gate` is a workflow aggregate, not a claim that repository branch-protection settings were changed. Merge acceptance requires its success alongside the existing gates. Dependency governance also requires `OWASP ZAP DAST` / `dast-gate` before an autonomous dependency merge.

## Repository map

```text
.
├── .github/
├── dast/
├── contract/
├── docs/
├── mock/
├── performance/
├── requirements-lock/
├── src/
└── tests/
```

## Documentation

| Guide | Use it for |
| --- | --- |
| [`docs/DAST.md`](docs/DAST.md) | Primary ZAP execution, scope, baseline review, evidence and failure triage |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Preserved framework boundaries, fixture ownership and extension contracts |
| [`docs/TEST_STRATEGY.md`](docs/TEST_STRATEGY.md) | Complementary unit/API/browser/persistence/performance strategy |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Complementary commands, configuration, dependencies and diagnostics |
| [`contract/openapi.yaml`](contract/openapi.yaml) | Executable API contract |

## Design principle

Prove target ownership, real execution, meaningful detection and trustworthy evidence before claiming scan success. Keep DAST primary, complementary test intent explicit, and repository security independent of deliberately vulnerable lab findings.
