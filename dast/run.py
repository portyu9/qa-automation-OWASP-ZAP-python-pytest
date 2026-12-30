"""Provision and destroy owned DAST containers; never expose a scan target publicly."""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from scan import ContractError, ROOT, TARGETS, load_json, require, validate

REPO = ROOT.parent
FLASK_GRAPH = {"flask", "blinker", "click", "itsdangerous", "jinja2", "markupsafe", "werkzeug"}
IMAGE_NAMES = {"zap": "ghcr.io/zaproxy/zaproxy", "juice-shop": "bkimminich/juice-shop", "mock": "python"}


def images() -> dict[str, str]:
    document = load_json((ROOT / "images.json").read_bytes())
    require(document.get("schema") == 1, "Unknown image lock schema")
    result = {name: document.get(name, "") for name in IMAGE_NAMES}
    for name, image in result.items():
        require(re.fullmatch(re.escape(IMAGE_NAMES[name]) + r"@sha256:[0-9a-f]{64}", image) is not None,
                f"Image {name} is not an immutable reviewed image")
    return result


def flask_lock(text: str) -> str:
    """Extract the exact minimal Flask closure from the authoritative 3.13 hash lock."""
    groups: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==", line)
        if match:
            current = match.group(1).lower().replace("_", "-")
            require(current not in groups, "Duplicate locked package")
            groups[current] = [line]
        elif current and (line.startswith(" ") or not line):
            groups[current].append(line)
        else:
            current = None
    require(groups.keys() >= FLASK_GRAPH, "Flask dependency closure missing from authoritative lock")
    for name in FLASK_GRAPH:
        require(any("--hash=sha256:" in line for line in groups[name]), f"Missing dependency hashes: {name}")
    return "\n".join("\n".join(groups[name]).rstrip() for name in sorted(FLASK_GRAPH)) + "\n"


def docker(*args: str, timeout: int = 180, check: bool = True,
           env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True,
                          timeout=timeout, env=env)


def stop_on_signal(signum: int, frame: object) -> None:
    raise InterruptedError(f"DAST interrupted by signal {signum}")


def run(lane: str) -> None:
    require(lane in TARGETS, "Only repository-owned target lanes may run")
    locked = images()
    prefix = "qe-dast-" + uuid.uuid4().hex[:12]
    network, target, scanner = prefix + "-net", prefix + "-target", prefix + "-zap"
    output = REPO / "reports" / "dast" / lane
    output.mkdir(parents=True, exist_ok=False)
    output.chmod(0o777)
    state = {"schema": 1, "lane": lane, "images": locked, "network_internal": False,
             "ports_published": False, "scan_exit": None, "cleanup": False}
    signal.signal(signal.SIGTERM, stop_on_signal)
    signal.signal(signal.SIGINT, stop_on_signal)
    key = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="qe-dast-deps-") as temp:
        deps = Path(temp)
        deps.chmod(0o755)
        try:
            if lane == "mock":
                require(sys.version_info[:2] == (3, 13), "Mock DAST requires Python 3.13 to match the container ABI")
                lock = deps / "requirements.txt"
                lock.write_text(flask_lock((REPO / "requirements-lock/python-3.13.txt").read_text()), encoding="utf-8")
                subprocess.run([sys.executable, "-m", "pip", "install", "--require-hashes", "--only-binary=:all:",
                                "--target", str(deps / "site"), "-r", str(lock)], check=True, timeout=180)
            for image in (locked["zap"], locked[lane]):
                pulled = docker("pull", image, timeout=240)
                print(pulled.stdout, flush=True)
                actual = load_json(docker("image", "inspect", image).stdout)[0]
                require(image in actual["RepoDigests"], "Pulled image digest mismatch")
            docker("network", "create", "--internal", network)
            network_info = load_json(docker("network", "inspect", network).stdout)[0]
            require(network_info["Internal"] is True, "DAST network is not internal")
            state["network_internal"] = True
            common = ["--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--cpus=2"]
            target_args = ["run", "-d", "--name", target, "--network", network, *common, "--memory=1g"]
            if lane == "mock":
                target_args += ["--user", "65532:65532", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                    "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONPATH=/opt/deps",
                    "-v", f"{deps / 'site'}:/opt/deps:ro", "-v", f"{REPO / 'mock'}:/app/mock:ro",
                    locked[lane], "python", "/app/mock/server.py"]
            else:
                target_args += [locked[lane]]
            docker(*target_args)
            info = load_json(docker("inspect", target).stdout)[0]
            require(not info["HostConfig"]["PortBindings"], "Dummy target must have no published ports")
            require(info["Config"]["User"] not in ("", "0", "root", "0:0"), "Target must run as a non-root user")
            env = dict(os.environ, ZAP_API_KEY=key)
            docker("run", "-d", "--name", scanner, "--network", "container:" + target, *common,
                   "--memory=3g", "-e", "ZAP_API_KEY", "-e", "PYTHONDONTWRITEBYTECODE=1",
                   "-v", f"{ROOT}:/policy:ro", "-v", f"{output}:/zap/wrk:rw", "--entrypoint", "bash",
                   locked["zap"], "-c", 'exec zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.key="$ZAP_API_KEY" -config autoupdate.checkOnStart=false -config autoupdate.downloadNewRelease=false',
                   env=env)
            info = load_json(docker("inspect", scanner).stdout)[0]
            require(not info["HostConfig"]["PortBindings"], "Scanner must have no published ports")
            require(info["HostConfig"]["NetworkMode"].startswith("container:"), "Scanner network namespace changed")
            result = docker("exec", scanner, "python", "/policy/scan.py", lane, timeout=1080, check=False)
            state["scan_exit"] = result.returncode
            (output / "controller.log").write_text((result.stdout + result.stderr).replace(key, "[redacted]"), encoding="utf-8")
            print((result.stdout + result.stderr).replace(key, "[redacted]"), flush=True)
            require(result.returncode == 0, f"Scanner controller failed: exit {result.returncode}")
            validate(output, lane)
        finally:
            errors = []
            for name, label in ((scanner, "zap"), (target, "target")):
                try:
                    logs = docker("logs", "--tail", "300", name, check=False, timeout=20)
                    (output / f"{label}.log").write_text((logs.stdout + logs.stderr).replace(key, "[redacted]"), encoding="utf-8")
                    removed = docker("rm", "-f", name, check=False, timeout=30)
                    if removed.returncode and "No such container" not in removed.stderr:
                        errors.append(label)
                except (OSError, subprocess.SubprocessError):
                    errors.append(label)
            try:
                removed = docker("network", "rm", network, check=False, timeout=30)
                if removed.returncode and "not found" not in removed.stderr:
                    errors.append("network")
            except (OSError, subprocess.SubprocessError):
                errors.append("network")
            state["cleanup"] = not errors
            (output / "execution.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
            require(not errors, "DAST resources could not be cleaned up: " + ", ".join(errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=tuple(TARGETS))
    arguments = parser.parse_args()
    try:
        run(arguments.lane)
    except (ContractError, OSError, subprocess.SubprocessError) as exc:
        print(f"DAST lifecycle failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
