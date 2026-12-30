"""Exercise cleanup and credential redaction without provisioning real containers."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run
from scan import ContractError


class LifecycleTests(unittest.TestCase):
    def exercise(self, failure: str | None) -> tuple[dict, list[tuple[str, ...]], str]:
        calls: list[tuple[str, ...]] = []
        secret = "local-negative-control-key"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def fake_docker(*args: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(args)
                if args[0] == "pull" and failure == "pull":
                    raise subprocess.TimeoutExpired(["docker", "pull"], 1)
                payload = ""
                code = 0
                if args[:2] == ("image", "inspect"):
                    payload = json.dumps([{"RepoDigests": [args[2]]}])
                elif args[:2] == ("network", "inspect"):
                    payload = json.dumps([{"Internal": failure != "isolation"}])
                elif args[0] == "inspect":
                    payload = json.dumps([{"HostConfig": {"PortBindings": {}, "NetworkMode": "container:owned"},
                                           "Config": {"User": "1000"}}])
                elif args[0] == "exec":
                    if failure == "timeout":
                        raise subprocess.TimeoutExpired(["docker", "exec"], 1)
                    code = 1 if failure == "scan" else 0
                    payload = "controller value " + secret
                elif args[:2] == ("network", "rm") and failure == "cleanup":
                    code = 1
                return subprocess.CompletedProcess(args, code, payload, "cleanup failed" if code else "")
            with patch.object(run, "REPO", root), patch.object(run, "docker", side_effect=fake_docker), \
                 patch.object(run, "validate") as validate, patch.object(run.signal, "signal"), \
                 patch.object(run.secrets, "token_hex", return_value=secret), contextlib.redirect_stdout(io.StringIO()):
                if failure:
                    with self.assertRaises((ContractError, subprocess.TimeoutExpired)):
                        run.run("juice-shop")
                else:
                    run.run("juice-shop")
                    validate.assert_called_once()
            output = root / "reports/dast/juice-shop"
            state = json.loads((output / "execution.json").read_text())
            text = "\n".join(path.read_text() for path in output.iterdir() if path.is_file())
            self.assertNotIn(secret, text)
        return state, calls, text

    def test_success_has_owned_cleanup_and_redacted_controller_log(self) -> None:
        state, calls, text = self.exercise(None)
        self.assertTrue(state["cleanup"])
        self.assertEqual(state["scan_exit"], 0)
        self.assertEqual(len([call for call in calls if call[0] == "rm"]), 2)
        self.assertIn("[redacted]", text)

    def test_scan_and_provisioning_failures_always_attempt_owned_cleanup(self) -> None:
        for failure in ("pull", "isolation", "scan", "timeout"):
            with self.subTest(failure=failure):
                state, calls, _ = self.exercise(failure)
                self.assertTrue(state["cleanup"])
                self.assertEqual(len([call for call in calls if call[0] == "rm"]), 2)
                self.assertTrue(any(call[:2] == ("network", "rm") for call in calls))

    def test_cleanup_failure_cannot_be_green(self) -> None:
        state, _, _ = self.exercise("cleanup")
        self.assertFalse(state["cleanup"])


if __name__ == "__main__":
    unittest.main()
