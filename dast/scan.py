"""Bounded ZAP API orchestration and fail-closed, artifact-only evidence policy.

Executed inside the scanner sharing only the isolated target's network namespace.
No caller-supplied target URL, external redirect, GitHub token, or SARIF transport.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
TARGETS = {"juice-shop": "http://127.0.0.1:3000", "mock": "http://127.0.0.1:5000"}
SEEDS = {
    "juice-shop": ("/", "/rest/products/search?q=apple"),
    "mock": ("/health", "/posts", "/posts/1?probe=safe", "/ui", "/ui/details"),
}
API = "http://127.0.0.1:8090"
MAX_BYTES = 32 * 1024 * 1024


class ContractError(ValueError):
    """An execution, scope, or evidence invariant was not proved."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        raise ContractError("HTTP redirects are not permitted at the controller boundary")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON member: {key}")
        result[key] = value
    return result


def load_json(text: str | bytes) -> Any:
    return json.loads(text, object_pairs_hook=unique_object)


def integer(value: Any, maximum: int = 100) -> int:
    require(type(value) is int or (type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value) is not None),
            "Expected canonical non-negative integer")
    result = int(value)
    require(0 <= result <= maximum, "Integer outside permitted bounds")
    return result


def wait_until(read: Callable[[], Any], complete: Callable[[Any], bool],
               seconds: float, *, clock: Callable[[], float] = time.monotonic,
               sleep: Callable[[float], None] = time.sleep) -> Any:
    deadline = clock() + seconds
    while clock() < deadline:
        value = read()
        if complete(value):
            return value
        sleep(1)
    raise TimeoutError("DAST phase exceeded its bounded deadline")


def same_origin(url: str, target: str) -> bool:
    parsed, expected = urlsplit(url), urlsplit(target)
    return (parsed.scheme, parsed.netloc) == (expected.scheme, expected.netloc) and not parsed.username


def request(url: str, key: str = "") -> bytes:
    opener = build_opener(ProxyHandler({}), NoRedirect())
    headers = {"X-ZAP-API-Key": key} if key else {}
    with opener.open(Request(url, headers=headers), timeout=15) as response:
        require(response.status == 200, "Unexpected HTTP status")
        body = response.read(MAX_BYTES + 1)
    require(len(body) <= MAX_BYTES, "Evidence response exceeds size bound")
    return body


def api(component: str, operation: str, name: str, **params: Any) -> dict[str, Any]:
    url = f"{API}/JSON/{component}/{operation}/{name}/?{urlencode(params)}"
    try:
        payload = load_json(request(url, os.environ["ZAP_API_KEY"]))
    except HTTPError as exc:
        detail = exc.read(1024).decode("utf-8", errors="replace")
        raise ContractError(f"ZAP API {component}/{name} HTTP {exc.code}: {detail}") from exc
    require(type(payload) is dict and "code" not in payload, f"ZAP API rejected {component}/{name}")
    return payload


def action(component: str, name: str, **params: Any) -> None:
    require(api(component, "action", name, **params) == {"Result": "OK"},
            f"ZAP action did not acknowledge {component}/{name}")


def alert_fingerprint(report: Any, target: str) -> dict[str, int]:
    require(type(report) is dict and type(report.get("site")) is list and len(report["site"]) == 1,
            "ZAP report must contain exactly one target site")
    site = report["site"][0]
    require(type(site) is dict and site.get("@name", "").rstrip("/") == target,
            "Report target does not match the isolated target")
    alerts = site.get("alerts")
    require(type(alerts) is list, "Missing alert collection")
    found: dict[str, int] = {}
    for alert in alerts:
        require(type(alert) is dict, "Malformed alert")
        rule = alert.get("pluginid")
        require(type(rule) is str and re.fullmatch(r"[0-9]+", rule) is not None, "Invalid alert rule")
        risk = integer(alert.get("riskcode"), 3)
        instances = alert.get("instances")
        require(type(instances) is list and len(instances) > 0, "Alert lacks observed instances")
        for instance in instances:
            require(type(instance) is dict and type(instance.get("uri")) is str
                    and same_origin(instance["uri"], target), "Out-of-scope alert instance")
        found[rule] = max(found.get(rule, 0), risk)
    return found


def validate(directory: Path, lane: str) -> dict[str, int]:
    require(lane in TARGETS, "Unknown DAST lane")
    target = TARGETS[lane]
    policy = load_json((ROOT / "policy.json").read_bytes())
    manifest = load_json((directory / "scan.json").read_bytes())
    require(manifest.get("schema") == 1 and manifest.get("lane") == lane
            and manifest.get("target") == target, "Wrong scan identity")
    require(manifest.get("completed") is True, "Scan did not complete")
    require(integer(manifest.get("active_request_count"), 1000000) > 0,
            "Active scan emitted no verified requests")
    require(manifest.get("spider_status") == 100 and type(manifest["spider_status"]) is int
            and manifest.get("active_status") == 100 and type(manifest["active_status"]) is int
            and manifest.get("passive_queue") == 0 and type(manifest["passive_queue"]) is int,
            "Incomplete scan phases")
    require(manifest.get("active_rules") == policy["active_rules"], "Active scan policy changed")
    require(manifest.get("policy_sha256") == hashlib.sha256((ROOT / "policy.json").read_bytes()).hexdigest(),
            "Scan policy identity mismatch")
    require(manifest.get("images") == load_json((ROOT / "images.json").read_bytes()), "Image identity mismatch")
    require(type(manifest.get("zap_version")) is str and bool(manifest["zap_version"]), "Scanner version absent")
    for key in ("spider_id", "active_id"):
        integer(manifest.get(key), 1000000)
    urls = manifest.get("urls")
    require(type(urls) is list and len(urls) >= len(SEEDS[lane]), "Insufficient observed URL evidence")
    require(all(type(url) is str and same_origin(url, target) for url in urls), "Out-of-scope observed URL")
    require(all(target + seed in urls for seed in SEEDS[lane]), "Required seed coverage missing")
    for name in ("zap-report.html", "zap-report.json"):
        path = directory / name
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_BYTES,
                f"Missing/empty/oversize report: {name}")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == manifest.get("reports", {}).get(name),
                f"Report digest mismatch: {name}")
    html = (directory / "zap-report.html").read_text(encoding="utf-8")
    require("<html" in html.lower() and "zap" in html.lower(), "Invalid HTML report")
    found = alert_fingerprint(load_json((directory / "zap-report.json").read_bytes()), target)
    if lane == "juice-shop":
        expected = policy[lane]
        require(set(expected["required_rules"]) <= set(found), "Required positive-control detection missing")
        require(all(found[rule] == expected["allowed_rule_risks"].get(rule)
                    for rule in expected["required_rules"]), "Required positive-control severity changed")
        require(all(rule in expected["allowed_rule_risks"]
                    and risk <= expected["allowed_rule_risks"][rule] for rule, risk in found.items()),
                f"Unreviewed Juice Shop finding drift: {json.dumps(found, sort_keys=True)}")
    else:
        require(all(risk <= policy[lane]["maximum_risk"] for risk in found.values()),
                f"Controlled fixture has medium/high findings: {json.dumps(found, sort_keys=True)}")
    return found


def scan(lane: str, output: Path) -> None:
    require(lane in TARGETS, "Only committed local targets are allowed")
    target = TARGETS[lane]
    policy = load_json((ROOT / "policy.json").read_bytes())
    output.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"schema": 1, "lane": lane, "target": target, "completed": False,
        "images": load_json((ROOT / "images.json").read_bytes()),
        "policy_sha256": hashlib.sha256((ROOT / "policy.json").read_bytes()).hexdigest(),
        "active_rules": policy["active_rules"], "started_epoch": int(time.time())}
    try:
        def ready() -> bool:
            try:
                version = api("core", "view", "version").get("version")
                require(type(version) is str and bool(version), "Malformed scanner version")
                request(target + SEEDS[lane][0])
                manifest["zap_version"] = version
                return True
            except (URLError, TimeoutError, ConnectionError):
                return False
        wait_until(ready, bool, 120)
        context = api("context", "action", "newContext", contextName="isolated")["contextId"]
        integer(context, 1000000)
        action("context", "includeInContext", contextName="isolated", regex=re.escape(target) + r"(?:/.*)?")
        action("context", "setContextInScope", contextName="isolated", booleanInScope="true")
        action("core", "setMode", mode="protect")
        action("pscan", "setScanOnlyInScope", onlyInScope="true")
        action("spider", "setOptionMaxDepth", Integer=3)
        action("spider", "setOptionMaxChildren", Integer=10)
        for seed in SEEDS[lane]:
            request(target + seed)
            api("core", "action", "accessUrl", url=target + seed, followRedirects="false")
        spider = api("spider", "action", "scan", url=target + SEEDS[lane][0],
                     contextName="isolated", subtreeOnly="true")["scan"]
        integer(spider, 1000000)
        manifest["spider_id"] = spider
        manifest["spider_status"] = wait_until(
            lambda: integer(api("spider", "view", "status", scanId=spider).get("status")),
            lambda value: value == 100, 180)
        action("ascan", "addScanPolicy", scanPolicyName="bounded-ci", alertThreshold="MEDIUM", attackStrength="MEDIUM")
        action("ascan", "disableAllScanners", scanPolicyName="bounded-ci")
        action("ascan", "enableScanners", ids=",".join(policy["active_rules"]), scanPolicyName="bounded-ci")
        enabled = api("ascan", "view", "scanners", scanPolicyName="bounded-ci")["scanners"]
        require({str(item["id"]) for item in enabled if str(item.get("enabled")).lower() == "true"}
                == set(policy["active_rules"]), "Enabled scanner rules do not match the reviewed policy")
        attack_url = target + ("/rest/products/search?q=apple" if lane == "juice-shop" else "/posts/1?probe=safe")
        active = api("ascan", "action", "scan", url=attack_url, recurse="false",
                     inScopeOnly="true", scanPolicyName="bounded-ci", contextId=context)["scan"]
        integer(active, 1000000)
        manifest["active_id"] = active
        manifest["active_status"] = wait_until(
            lambda: integer(api("ascan", "view", "status", scanId=active).get("status")),
            lambda value: value == 100, 600)
        message_ids = api("ascan", "view", "messagesIds", scanId=active).get("messagesIds")
        require(type(message_ids) is list and len(message_ids) > 0, "Active scan sent no requests")
        for message_id in message_ids:
            integer(message_id, 100000000)
        manifest["active_request_count"] = len(message_ids)
        manifest["passive_queue"] = wait_until(
            lambda: integer(api("pscan", "view", "recordsToScan").get("recordsToScan"), 1000000),
            lambda value: value == 0, 120)
        manifest["urls"] = api("core", "view", "urls", baseurl=target)["urls"]
        for extension, template in (("html", "traditional-html"), ("json", "traditional-json")):
            api("reports", "action", "generate", title="Isolated OWASP ZAP DAST", template=template,
                sites=target, reportDir=str(output), reportFileName=f"zap-report.{extension}", display="false")
        manifest["reports"] = {name: hashlib.sha256((output / name).read_bytes()).hexdigest()
                               for name in ("zap-report.html", "zap-report.json")}
        manifest["completed"] = True
    finally:
        manifest["finished_epoch"] = int(time.time())
        (output / "scan.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    findings = validate(output, lane)
    (output / "summary.json").write_text(json.dumps({"lane": lane, "policy": "passed", "findings": findings}, indent=2) + "\n", encoding="utf-8")
    print(f"DAST evidence policy passed for {lane}: {json.dumps(findings, sort_keys=True)}", flush=True)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2, "Usage: scan.py {juice-shop,mock}")
        scan(sys.argv[1], Path("/zap/wrk"))
    except (ContractError, OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"DAST failed closed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
