"""Dependency-free negative controls for the production DAST evidence boundary."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scan
import run


class EvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.target = scan.TARGETS["mock"]
        report = {"site": [{"@name": self.target, "alerts": []}]}
        self.write("zap-report.json", report)
        (self.path / "zap-report.html").write_text("<html><title>ZAP report</title></html>")
        self.manifest = {"schema": 1, "lane": "mock", "target": self.target, "completed": True,
            "spider_status": 100, "active_status": 100, "passive_queue": 0,
            "spider_id": "0", "active_id": "0", "zap_version": "fixture", "active_request_count": 10,
            "images": scan.load_json((scan.ROOT / "images.json").read_bytes()),
            "policy_sha256": hashlib.sha256((scan.ROOT / "policy.json").read_bytes()).hexdigest(),
            "active_rules": scan.load_json((scan.ROOT / "policy.json").read_bytes())["active_rules"],
            "urls": [self.target + seed for seed in scan.SEEDS["mock"]],
            "reports": self.digests()}
        self.write("scan.json", self.manifest)

    def write(self, name: str, value: object) -> None:
        (self.path / name).write_text(json.dumps(value), encoding="utf-8")

    def digests(self) -> dict[str, str]:
        return {name: hashlib.sha256((self.path / name).read_bytes()).hexdigest()
                for name in ("zap-report.html", "zap-report.json")}

    def test_complete_mock_passes(self) -> None:
        self.assertEqual(scan.validate(self.path, "mock"), {})

    def test_missing_report_fails(self) -> None:
        (self.path / "zap-report.json").unlink()
        with self.assertRaises((scan.ContractError, OSError)):
            scan.validate(self.path, "mock")

    def test_execution_mutations_fail(self) -> None:
        cases = {"completed": False, "spider_status": 99, "active_status": 99,
                 "passive_queue": 1, "active_request_count": 0, "target": "https://example.org", "lane": "juice-shop",
                 "active_rules": [], "policy_sha256": "0" * 64, "images": {},
                 "zap_version": "", "spider_id": True, "active_id": "-1", "urls": []}
        for key, value in cases.items():
            with self.subTest(key=key):
                self.write("scan.json", dict(self.manifest, **{key: value}))
                with self.assertRaises(scan.ContractError):
                    scan.validate(self.path, "mock")

    def test_report_mutation_fails_digest(self) -> None:
        (self.path / "zap-report.html").write_text("<html>different ZAP</html>")
        with self.assertRaises(scan.ContractError):
            scan.validate(self.path, "mock")

    def test_medium_finding_fails_mock(self) -> None:
        self.write("zap-report.json", {"site": [{"@name": self.target, "alerts": [
            {"pluginid": "10038", "riskcode": "2", "instances": [{"uri": self.target + "/ui"}]}]}]})
        self.manifest["reports"] = self.digests()
        self.write("scan.json", self.manifest)
        with self.assertRaisesRegex(scan.ContractError, "medium/high"):
            scan.validate(self.path, "mock")

    def test_report_scope_and_schema(self) -> None:
        for report in ({}, {"site": []}, {"site": [{"@name": "https://example.org", "alerts": []}]},
                       {"site": [{"@name": self.target, "alerts": [{}]}]}):
            with self.subTest(report=report), self.assertRaises(scan.ContractError):
                scan.alert_fingerprint(report, self.target)

    def test_unreviewed_juice_findings_fail(self) -> None:
        target = scan.TARGETS["juice-shop"]
        self.write("zap-report.json", {"site": [{"@name": target, "alerts": [
            {"pluginid": "999999", "riskcode": "3", "instances": [{"uri": target + "/"}]},
            {"pluginid": "40018", "riskcode": "3", "instances": [{"uri": target + "/"}]}]}]})
        self.manifest.update(lane="juice-shop", target=target,
                             urls=[target + seed for seed in scan.SEEDS["juice-shop"]], reports=self.digests())
        self.write("scan.json", self.manifest)
        with self.assertRaisesRegex(scan.ContractError, "drift"):
            scan.validate(self.path, "juice-shop")

    def test_positive_control_requires_reviewed_high_severity(self) -> None:
        target = scan.TARGETS["juice-shop"]
        self.write("zap-report.json", {"site": [{"@name": target, "alerts": [
            {"pluginid": "40018", "riskcode": "0", "instances": [{"uri": target + "/"}]}]}]})
        self.manifest.update(lane="juice-shop", target=target,
                             urls=[target + seed for seed in scan.SEEDS["juice-shop"]], reports=self.digests())
        self.write("scan.json", self.manifest)
        with self.assertRaisesRegex(scan.ContractError, "severity"):
            scan.validate(self.path, "juice-shop")

    def test_scan_uses_returned_ids_and_api_scope_parameter(self) -> None:
        calls = []
        def fake_api(component, operation, name, **params):
            calls.append((component, operation, name, params))
            if name == "version":
                return {"version": "fixture"}
            if name == "newContext":
                return {"contextId": "7"}
            if name == "scan":
                return {"scan": "11" if component == "spider" else "22"}
            if name == "status":
                self.assertEqual(params["scanId"], "11" if component == "spider" else "22")
                return {"status": "100"}
            if name == "messagesIds":
                self.assertEqual(params["scanId"], "22")
                return {"messagesIds": ["10", "11"]}
            if name == "recordsToScan":
                return {"recordsToScan": "0"}
            if name == "scanners":
                return {"scanners": [{"id": rule, "enabled": "true"} for rule in self.manifest["active_rules"]]}
            if name == "urls":
                return {"urls": self.manifest["urls"]}
            if name == "generate":
                return {"generate": str(self.path / params["reportFileName"])}
            if name == "setContextInScope":
                self.assertEqual(params, {"contextName": "isolated", "booleanInScope": "true"})
            return {"Result": "OK"}
        with patch.object(scan, "api", side_effect=fake_api), patch.object(scan, "request", return_value=b"ready"):
            scan.scan("mock", self.path)
        self.assertEqual(scan.load_json((self.path / "scan.json").read_bytes())["active_request_count"], 2)
        self.assertTrue(any(call[2] == "setContextInScope" for call in calls))

    def test_required_juice_detection_missing(self) -> None:
        target = scan.TARGETS["juice-shop"]
        self.write("zap-report.json", {"site": [{"@name": target, "alerts": []}]})
        self.manifest.update(lane="juice-shop", target=target,
                             urls=[target + seed for seed in scan.SEEDS["juice-shop"]], reports=self.digests())
        self.write("scan.json", self.manifest)
        with self.assertRaisesRegex(scan.ContractError, "positive-control"):
            scan.validate(self.path, "juice-shop")


class PrimitiveTests(unittest.TestCase):
    def test_integer_rejects_coercion_and_bounds(self) -> None:
        for value in (True, False, None, "01", "-1", 1.0, "1.0", 101, -1):
            with self.subTest(value=value), self.assertRaises(scan.ContractError):
                scan.integer(value)
        self.assertEqual(scan.integer("100"), 100)

    def test_duplicate_json_members_fail(self) -> None:
        with self.assertRaises(scan.ContractError):
            scan.load_json('{"site": [], "site": []}')

    def test_exact_origin(self) -> None:
        target = scan.TARGETS["mock"]
        for url in ("https://127.0.0.1:5000", "http://127.0.0.1:50000", "http://127.0.0.1:5000.evil", "http://user@127.0.0.1:5000"):
            self.assertFalse(scan.same_origin(url, target))
        self.assertTrue(scan.same_origin(target + "/posts?q=a", target))

    def test_timeout_never_passes(self) -> None:
        values = iter((0.0, 0.1, 0.2, 1.1))
        with self.assertRaises(TimeoutError):
            scan.wait_until(lambda: 99, lambda value: value == 100, 1,
                            clock=lambda: next(values), sleep=lambda _: None)

    def test_malformed_status_does_not_retry_into_success(self) -> None:
        with self.assertRaises(scan.ContractError):
            scan.wait_until(lambda: scan.integer(True), lambda value: value == 100, 1)

    def test_no_redirect(self) -> None:
        with self.assertRaises(scan.ContractError):
            scan.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.org")

    def test_image_lock_is_immutable(self) -> None:
        self.assertEqual(set(run.images()), {"zap", "juice-shop", "mock"})
        with patch.object(run, "load_json", return_value={"schema": 1, "zap": "latest"}), self.assertRaises(scan.ContractError):
            run.images()

    def test_flask_closure_is_hash_locked(self) -> None:
        text = (run.REPO / "requirements-lock/python-3.13.txt").read_text()
        selected = run.flask_lock(text)
        self.assertEqual(len([line for line in selected.splitlines() if "==" in line]), 7)
        self.assertNotIn("selenium==", selected)
        with self.assertRaises(scan.ContractError):
            run.flask_lock("flask==1\n")

    def test_unknown_target_fails_before_docker(self) -> None:
        with patch.object(run, "docker") as docker, self.assertRaises(scan.ContractError):
            run.run("https://example.org")
        docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
