"""One-request, scope-aware HTTP adapter for authorized research cases.

The adapter pins the resolved address and never follows redirects for requests
made through it. Shell-capable workers may also use other tools directly.
"""
from __future__ import annotations

import fcntl
import hashlib
import http.client
import ipaddress
import json
import math
import os
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from research import ResearchError, ResearchStore, _iso, _read, _write, policy_state
from datetime import datetime, timezone


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class PolicyBlocked(ResearchError):
    pass


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _target_for_request(policy: dict, case: dict, url: str, action_class: str) -> tuple[dict, str, int, str]:
    if policy_state(policy) != "running":
        raise ResearchError("engagement is outside its authorized window")
    if policy.get("allowed_actions") and action_class not in policy["allowed_actions"]:
        raise ResearchError(f"action {action_class!r} is not allowed")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ResearchError("HTTP URL must have http/https scheme and host")
    if parsed.username or parsed.password or parsed.fragment:
        raise ResearchError("URL credentials and fragments are not allowed")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ResearchError(f"invalid URL port: {exc}") from exc
    host = parsed.hostname.lower().rstrip(".")
    if host in {str(h).lower().rstrip(".") for h in policy.get("excluded_hosts", [])}:
        raise ResearchError("host is explicitly excluded")
    asset_id = case["spec"]["asset_id"]
    target = next((t for t in policy["targets"] if t["id"] == asset_id), None)
    if not target or target.get("type", "web") != "web":
        raise ResearchError("case asset is not an authorized web target")
    if (target["scheme"] != parsed.scheme or
            target["host"].lower().rstrip(".") != host or port not in target["ports"]):
        raise ResearchError("URL is outside the case target")
    path = parsed.path or "/"
    if any(path.startswith(prefix) for prefix in target.get("excluded_paths", [])):
        raise ResearchError("URL path is excluded")
    return target, host, port, path + ("?" + parsed.query if parsed.query else "")


def _resolve_address(target: dict, host: str, port: int) -> str:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ResearchError(f"DNS failed: {exc}") from exc
    allowed_networks = []
    for item in target.get("allowed_ips", []):
        try:
            allowed_networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ResearchError(f"invalid allowed_ips entry: {exc}") from exc
    try:
        explicit_ip = ipaddress.ip_address(host)
    except ValueError:
        explicit_ip = None
    for answer in answers:
        address = answer[4][0]
        ip = ipaddress.ip_address(address)
        if allowed_networks:
            if any(ip in network for network in allowed_networks):
                return address
        elif ip.is_global or ip == explicit_ip:
            return address
    raise ResearchError("resolved IP is not allowed; specify allowed_ips for private targets")


def _headers(value: dict) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ResearchError("headers must be an object")
    out = {}
    for key, raw in value.items():
        if not isinstance(key, str) or not key or "\r" in key or "\n" in key:
            raise ResearchError("invalid header name")
        if not isinstance(raw, str):
            raise ResearchError("header values must be strings")
        if raw.startswith("ENV:"):
            env_key = raw[4:]
            raw = os.environ.get(env_key, "")
            if not raw:
                raise ResearchError(f"missing header environment variable {env_key}")
        if "\r" in raw or "\n" in raw:
            raise ResearchError("header values cannot contain newlines")
        if key.lower() in ("host", "content-length", "transfer-encoding"):
            raise ResearchError(f"header {key} is managed by the adapter")
        out[key] = raw
    return out


def _reserve_rate_slot(rs: ResearchStore, rps: float) -> None:
    path = rs.tests / "http-rate.json"
    with rs.store.locked():
        if path.exists():
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ResearchError(f"cannot read rate state: {exc}") from exc
        else:
            state = {}
        now = time.time()
        try:
            previous = float(state.get("last_slot", 0))
        except (TypeError, ValueError) as exc:
            raise ResearchError(f"invalid rate state: {exc}") from exc
        if not math.isfinite(previous) or previous < 0:
            raise ResearchError("invalid rate state timestamp")
        slot = max(now, previous + 1 / rps)
        _write(path, {"last_slot": slot})
    if slot > now:
        time.sleep(slot - now)


def _consume_action_grant(rs: ResearchStore, policy: dict, request: dict,
                          asset_id: str, action_class: str) -> None:
    if action_class not in ("test_account_write", "live_exploit"):
        return
    if not policy.get("action_grants"):
        return
    grant_id = request.get("action_grant_id")
    grant = next((g for g in policy.get("action_grants", []) if g["id"] == grant_id), None)
    if (not grant or grant["asset_id"] != asset_id or
            grant["action_class"] != action_class or
            datetime.now(timezone.utc) >= _iso(grant["expires_at"])):
        raise PolicyBlocked("write/exploit action needs a current matching action_grant_id")
    usage_path = rs.tests / "action-usage" / (grant_id + ".json")
    with rs.store.locked():
        usage = _read(usage_path) if usage_path.exists() else {"count": 0}
        count = usage.get("count", 0)
        if not isinstance(count, int) or count < 0 or count >= grant["max_requests"]:
            raise PolicyBlocked("action grant request budget exhausted")
        _write(usage_path, {"count": count + 1, "grant_id": grant_id,
                            "policy_sha256": rs.load_policy()[1]["sha256"]})


def probe(rs: ResearchStore, request: dict, worker: str) -> dict:
    """Run exactly one HTTP request and record its attempt and metadata."""
    if not isinstance(request, dict):
        raise ResearchError("request must be an object")
    case_id = request.get("case_id")
    url = request.get("url")
    method = request.get("method", "GET")
    action_class = request.get("action_class")
    if not isinstance(url, str) or not isinstance(case_id, str):
        raise ResearchError("request needs case_id and url")
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        raise ResearchError("unsupported HTTP method")
    if not isinstance(action_class, str):
        raise ResearchError("request needs action_class")
    case = rs.get_case(case_id)
    policy, _ = rs.load_policy()
    try:
        target, host, port, path = _target_for_request(policy, case, url, action_class)
        if case["spec"]["entry_class"] == "local_only":
            raise ResearchError("local_only case cannot be used for remote HTTP; create a remote-chain case")
        if action_class not in ("bounded_discovery", "test_account_read",
                                "test_account_write", "live_exploit"):
            raise ResearchError("HTTP action must be a target-facing action class")
        if method not in ("GET", "HEAD") and action_class not in ("test_account_write", "live_exploit"):
            raise ResearchError("mutating HTTP method needs test_account_write or live_exploit action")
        if request.get("capture_body") and policy.get("allowed_actions") and "capture_test_data" not in policy["allowed_actions"]:
            raise ResearchError("capture_body requires capture_test_data policy action")
        address = _resolve_address(target, host, port)
        headers = _headers(request.get("headers", {}))
        credential_ref = request.get("credential_ref")
        if case["spec"]["entry_class"] == "preauth":
            if credential_ref or any(k.lower() in ("authorization", "cookie", "proxy-authorization", "x-api-key")
                                     or v.startswith("ENV:") for k, v in request.get("headers", {}).items()):
                raise ResearchError("preauth HTTP case cannot include credential references or auth headers")
        elif credential_ref not in case["spec"]["trigger_credentials"]:
            raise ResearchError("postauth HTTP case needs a matching credential_ref")
    except ResearchError as exc:
        with rs.store.locked():
            rs._event("blocked_by_policy", {"case_id": case_id,
                                            "url_sha256": hashlib.sha256(url.encode()).hexdigest(),
                                            "worker": worker, "reason": str(exc)})
        raise
    body = request.get("body_text")
    if body is not None and not isinstance(body, str):
        raise ResearchError("body_text must be a string")
    body_bytes = body.encode("utf-8") if body is not None else None
    if body_bytes is not None and len(body_bytes) > 65536:
        raise ResearchError("request body exceeds 64 KiB")
    timeout = request.get("timeout_seconds", 15)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 1 <= timeout <= 30:
        raise ResearchError("timeout_seconds must be 1..30")
    attempt = rs.claim_case(case_id, worker, request.get("retry_reason"))
    lock_path = rs.tests / ".http.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    connection = None
    try:
        with open(lock_path, "a+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            _reserve_rate_slot(rs, float(policy.get("limits", {}).get("requests_per_second", 1)))
            current_policy, current_ref = rs.load_policy()
            if current_ref["sha256"] != attempt["policy_sha256"]:
                raise PolicyBlocked("policy changed after claim; start a new attempt")
            if policy_state(current_policy) != "running":
                raise PolicyBlocked("authorization window closed before request")
            _consume_action_grant(rs, policy, request, case["spec"]["asset_id"], action_class)
            if target["scheme"] == "https":
                connection = _PinnedHTTPS(host, address, port, timeout)
            else:
                connection = _PinnedHTTP(host, address, port, timeout)
            connection.request(method, path, body=body_bytes, headers=headers)
            response = connection.getresponse()
            content = response.read(1_048_577)
        truncated = len(content) > 1_048_576
        if truncated:
            content = content[:1_048_576]
        safe_headers = {k: v for k, v in response.getheaders()
                        if k.lower() in ("content-type", "content-length")}
        parsed_url = urlsplit(url)
        redacted_url = f"{parsed_url.scheme}://{host}:{port}{parsed_url.path or '/'}"
        observation = {"case_id": case_id, "url": redacted_url, "method": method,
                       "status": response.status, "reason": response.reason,
                       "headers": safe_headers, "body_sha256": hashlib.sha256(content).hexdigest(),
                       "body_bytes_read": len(content), "body_truncated": truncated,
                       "resolved_ip": address, "at": time.time()}
        if parsed_url.query:
            observation["query_sha256"] = hashlib.sha256(parsed_url.query.encode()).hexdigest()
        location = response.getheader("Location")
        if location:
            try:
                redirect = urlsplit(urljoin(url, location))
                observation["redirect_host"] = (redirect.hostname or "")[:255]
            except ValueError:
                observation["redirect_host"] = "invalid-location"
            observation["redirect_location_sha256"] = hashlib.sha256(location.encode()).hexdigest()
        if request.get("capture_body"):
            observation["body_preview"] = content[:4096].decode("utf-8", errors="replace")
        artifact = rs.save_artifact_bytes(json.dumps(observation, ensure_ascii=False).encode("utf-8"), True)
        finished = rs.finish_attempt(attempt["id"], worker, {
            "execution_status": "completed", "security_result": "inconclusive",
            "observed": f"HTTP {response.status}", "evidence_refs": [artifact["sha256"]],
        })
        return {"attempt": finished, "observation": observation,
                "evidence_ref": artifact["sha256"]}
    except PolicyBlocked as exc:
        rs.finish_attempt(attempt["id"], worker, {
            "execution_status": "blocked_by_policy", "error": str(exc), "evidence_refs": [],
        })
        raise
    except (OSError, ResearchError, http.client.HTTPException) as exc:
        rs.finish_attempt(attempt["id"], worker, {
            "execution_status": "tool_error", "error": str(exc), "evidence_refs": [],
        })
        raise ResearchError(f"HTTP probe failed and was recorded: {exc}") from exc
    finally:
        if connection:
            connection.close()
