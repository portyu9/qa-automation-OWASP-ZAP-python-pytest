"""Executable repository contract for the primary DAST gate and reporting boundary."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from scan import ContractError, require

ROOT = Path(__file__).resolve().parents[1]
GATE = {"workflow": "OWASP ZAP DAST", "gate": "dast-gate", "file": "dast.yml"}
PROTECTED = {".github/workflows/dast.yml", "dast/images.json", "dast/policy.json",
             "dast/scan.py", "dast/run.py", "dast/contract.py"}


def validate_repository(root: Path) -> None:
    readme = (root / "README.md").read_text(encoding="utf-8")
    require(readme.startswith("# OWASP ZAP DAST"), "README must lead with OWASP ZAP DAST")
    require("qa-automation-python-pytest" not in readme and "qa-automation-owasp-zap-python-pytest" not in readme.lower(), "README still links an old repository name")
    require("qa-automation-owasp-zap-dast-python-pytest" in readme, "README missing canonical repository name")
    for token in ("complementary", "dast/images.json", "dast.yml", "docs/DAST.md", "SARIF", "14 days"):
        require(token in readme, f"README lacks DAST contract: {token}")
    require((root / "docs/DAST.md").is_file(), "DAST operations guide is missing")
    workflow = (root / ".github/workflows/dast.yml").read_text(encoding="utf-8")
    for token in ("name: OWASP ZAP DAST", "pull_request:", "workflow_dispatch:", "branches: [main]",
                  "contents: read", "persist-credentials: false", "needs: contracts",
                  "lane: [juice-shop, mock]", "python -m unittest discover -s dast/tests -v",
                  'python dast/run.py "$DAST_LANE"', "if-no-files-found: error", "retention-days: 14",
                  "  dast-gate:\n", "    if: always()\n    needs: [contracts, scan]",
                  'test "$CONTRACTS_RESULT" = success', 'test "$SCAN_RESULT" = success'):
        require(token in workflow, f"DAST workflow contract missing: {token}")
    require(re.search(r":\s*write\b", workflow) is None, "DAST must not receive GitHub write permissions")
    require(re.search(r"continue-on-error\s*:\s*true", workflow) is None, "DAST may not ignore failures")
    for token in ("upload-sarif", "pull_request_target", "gh issue create", "github.rest.issues.create"):
        require(token not in workflow, f"DAST reporting/execution boundary violated: {token}")
    governance = json.loads((root / ".github/dependency-governance.json").read_text())
    require(GATE in governance["requiredWorkflows"], "Autonomous dependency merges must require DAST")
    require(set(governance["manualReviewPaths"]) >= PROTECTED, "DAST policy changes require manual review")
    wakes = (root / ".github/workflows/dependency-governance.yml").read_text()
    require("workflow_run:" in wakes and "schedule:" in wakes
            and "python .github/scripts/dependency_governance.py" in wakes,
            "Trusted dependency governance must retain event and scheduled reconciliation")
    docs = (root / ".github/workflows/docs.yml").read_text()
    require("python dast/contract.py" in docs, "Documentation gate must validate primary DAST scope")
    policy = json.loads((root / "dast/policy.json").read_text())
    require(policy["active_rules"] == ["40018", "40012", "6"], "Bounded active-rule contract changed")
    require(policy["juice-shop"]["required_rules"] == ["40018"], "SQL-injection positive control is required")
    allowed = policy["juice-shop"]["allowed_rule_risks"]
    require(allowed.get("40018") == 3 and type(allowed["40018"]) is int,
            "Positive control must retain high-severity SQL injection")
    require(policy["mock"]["maximum_risk"] == 1 and type(policy["mock"]["maximum_risk"]) is int,
            "The controlled mock must reject medium/high findings")
    for rule, risk in allowed.items():
        require(re.fullmatch(r"[0-9]+", rule) is not None and type(risk) is int and 0 <= risk <= 3,
                "Invalid reviewed rule/risk mapping")
    review = policy["juice-shop"]["review"]
    require(set(review["rationale"]) == set(allowed), "Each accepted lab finding needs a rationale")
    require(re.fullmatch(r"[0-9a-f]{64}", review["report_sha256"]) is not None,
            "Reviewed report identity is missing")


if __name__ == "__main__":
    try:
        validate_repository(ROOT)
    except (ContractError, OSError, KeyError, ValueError) as exc:
        print(f"DAST repository contract failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print("DAST repository contract passed: primary scope, fail-closed gates, artifact-only reporting and dependency-merge enforcement")
