"""Negative controls for documentation, governance and report-routing invariants."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contract
from scan import ContractError


class RepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("README.md", "docs/DAST.md", ".github/workflows/dast.yml",
                     ".github/workflows/docs.yml", ".github/workflows/dependency-governance.yml",
                     ".github/dependency-governance.json", "dast/policy.json"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(contract.ROOT / name, path)

    def test_committed_repository_contract_passes(self) -> None:
        contract.validate_repository(self.root)

    def test_reporting_and_skip_mutations_fail(self) -> None:
        path = self.root / ".github/workflows/dast.yml"
        original = path.read_text()
        for mutation in ("\nsecurity-events: write\n", "\nissues: write\n", "\ncontinue-on-error: true\n",
                         "\nuses: github/codeql-action/upload-sarif@fixture\n", "\npull_request_target:\n"):
            with self.subTest(mutation=mutation):
                path.write_text(original + mutation)
                with self.assertRaises(ContractError):
                    contract.validate_repository(self.root)

    def test_missing_target_or_aggregate_requirement_fails(self) -> None:
        path = self.root / ".github/workflows/dast.yml"
        original = path.read_text()
        for token in ("lane: [juice-shop, mock]", 'test "$SCAN_RESULT" = success', "if-no-files-found: error"):
            with self.subTest(token=token):
                path.write_text(original.replace(token, "removed-contract"))
                with self.assertRaises(ContractError):
                    contract.validate_repository(self.root)

    def test_automerge_cannot_omit_dast(self) -> None:
        path = self.root / ".github/dependency-governance.json"
        value = json.loads(path.read_text())
        value["requiredWorkflows"].remove(contract.GATE)
        path.write_text(json.dumps(value))
        with self.assertRaises(ContractError):
            contract.validate_repository(self.root)

    def test_baseline_cannot_suppress_positive_control(self) -> None:
        path = self.root / "dast/policy.json"
        value = json.loads(path.read_text())
        value["juice-shop"]["required_rules"] = []
        path.write_text(json.dumps(value))
        with self.assertRaises(ContractError):
            contract.validate_repository(self.root)

    def test_readme_cannot_revert_primary_scope(self) -> None:
        path = self.root / "README.md"
        path.write_text(path.read_text().replace("# OWASP ZAP DAST", "# Generic testing"))
        with self.assertRaises(ContractError):
            contract.validate_repository(self.root)


if __name__ == "__main__":
    unittest.main()
