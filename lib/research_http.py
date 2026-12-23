"""授权研究用例的单次 HTTP 请求适配器。

经此入口发送的请求固定解析地址，不跟随重定向。工作者也可以直接使用其他工具。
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
        raise ResearchError("当前项目不在授权测试时段内")
    if policy.get("allowed_actions") and action_class not in policy["allowed_actions"]:
        raise ResearchError(f"动作 {action_class!r} 未获准执行")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ResearchError("HTTP URL 必须包含 http/https 协议和主机名")
    if parsed.username or parsed.password or parsed.fragment:
        raise ResearchError("URL 中不能包含凭据或片段标识")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ResearchError(f"URL 端口无效：{exc}") from exc
    host = parsed.hostname.lower().rstrip(".")
    if host in {str(h).lower().rstrip(".") for h in policy.get("excluded_hosts", [])}:
        raise ResearchError("该主机已被明确排除")
    asset_id = case["spec"]["asset_id"]
    target = next((t for t in policy["targets"] if t["id"] == asset_id), None)
    if not target or target.get("type", "web") != "web":
        raise ResearchError("用例资产不是已授权的 Web 目标")
    if (target["scheme"] != parsed.scheme or
            target["host"].lower().rstrip(".") != host or port not in target["ports"]):
        raise ResearchError("URL 不属于当前用例的目标")
    path = parsed.path or "/"
    if any(path.startswith(prefix) for prefix in target.get("excluded_paths", [])):
        raise ResearchError("URL 路径已被排除")
    return target, host, port, path + ("?" + parsed.query if parsed.query else "")


def _resolve_address(target: dict, host: str, port: int) -> str:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ResearchError(f"DNS 解析失败：{exc}") from exc
    allowed_networks = []
    for item in target.get("allowed_ips", []):
        try:
            allowed_networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ResearchError(f"allowed_ips 条目无效：{exc}") from exc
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
    raise ResearchError("解析出的 IP 未获准；私网目标请在 allowed_ips 中声明")


def _headers(value: dict) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ResearchError("headers 必须是对象")
    out = {}
    for key, raw in value.items():
        if not isinstance(key, str) or not key or "\r" in key or "\n" in key:
            raise ResearchError("请求头名称无效")
        if not isinstance(raw, str):
            raise ResearchError("请求头值必须是字符串")
        if raw.startswith("ENV:"):
            env_key = raw[4:]
            raw = os.environ.get(env_key, "")
            if not raw:
                raise ResearchError(f"请求头环境变量不存在：{env_key}")
        if "\r" in raw or "\n" in raw:
            raise ResearchError("请求头值不能包含换行符")
        if key.lower() in ("host", "content-length", "transfer-encoding"):
            raise ResearchError(f"请求头 {key} 由适配器管理")
        out[key] = raw
    return out


def _reserve_rate_slot(rs: ResearchStore, rps: float) -> None:
    path = rs.tests / "http-rate.json"
    with rs.store.locked():
        if path.exists():
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ResearchError(f"无法读取速率状态：{exc}") from exc
        else:
            state = {}
        now = time.time()
        try:
            previous = float(state.get("last_slot", 0))
        except (TypeError, ValueError) as exc:
            raise ResearchError(f"速率状态无效：{exc}") from exc
        if not math.isfinite(previous) or previous < 0:
            raise ResearchError("速率状态时间戳无效")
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
        raise PolicyBlocked("写入或利用动作需要当前有效且匹配的 action_grant_id")
    usage_path = rs.tests / "action-usage" / (grant_id + ".json")
    with rs.store.locked():
        usage = _read(usage_path) if usage_path.exists() else {"count": 0}
        count = usage.get("count", 0)
        if not isinstance(count, int) or count < 0 or count >= grant["max_requests"]:
            raise PolicyBlocked("动作授权的请求额度已用尽")
        _write(usage_path, {"count": count + 1, "grant_id": grant_id,
                            "policy_sha256": rs.load_policy()[1]["sha256"]})


def probe(rs: ResearchStore, request: dict, worker: str) -> dict:
    """只发送一次 HTTP 请求，并记录尝试和元数据。"""
    if not isinstance(request, dict):
        raise ResearchError("request 输入必须是对象")
    case_id = request.get("case_id")
    url = request.get("url")
    method = request.get("method", "GET")
    action_class = request.get("action_class")
    if not isinstance(url, str) or not isinstance(case_id, str):
        raise ResearchError("request 输入需要 case_id 和 url")
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        raise ResearchError("不支持该 HTTP 方法")
    if not isinstance(action_class, str):
        raise ResearchError("request 输入需要 action_class")
    case = rs.get_case(case_id)
    policy, _ = rs.load_policy()
    try:
        target, host, port, path = _target_for_request(policy, case, url, action_class)
        if case["spec"]["entry_class"] == "local_only":
            raise ResearchError("local_only 用例不能用于远程 HTTP 请求；请建立远程利用链用例")
        if action_class not in ("bounded_discovery", "test_account_read",
                                "test_account_write", "live_exploit"):
            raise ResearchError("HTTP 动作必须属于面向目标的动作类别")
        if method not in ("GET", "HEAD") and action_class not in ("test_account_write", "live_exploit"):
            raise ResearchError("会修改状态的 HTTP 方法需要 test_account_write 或 live_exploit 动作")
        if request.get("capture_body") and policy.get("allowed_actions") and "capture_test_data" not in policy["allowed_actions"]:
            raise ResearchError("capture_body 需要配置 capture_test_data 动作")
        address = _resolve_address(target, host, port)
        headers = _headers(request.get("headers", {}))
        credential_ref = request.get("credential_ref")
        if case["spec"]["entry_class"] == "preauth":
            if credential_ref or any(k.lower() in ("authorization", "cookie", "proxy-authorization", "x-api-key")
                                     or v.startswith("ENV:") for k, v in request.get("headers", {}).items()):
                raise ResearchError("登录前 HTTP 用例不能包含凭据引用或认证请求头")
        elif credential_ref not in case["spec"]["trigger_credentials"]:
            raise ResearchError("登录后 HTTP 用例需要匹配的 credential_ref")
    except ResearchError as exc:
        with rs.store.locked():
            rs._event("blocked_by_policy", {"case_id": case_id,
                                            "url_sha256": hashlib.sha256(url.encode()).hexdigest(),
                                            "worker": worker, "reason": str(exc)})
        raise
    body = request.get("body_text")
    if body is not None and not isinstance(body, str):
        raise ResearchError("body_text 必须是字符串")
    body_bytes = body.encode("utf-8") if body is not None else None
    if body_bytes is not None and len(body_bytes) > 65536:
        raise ResearchError("请求正文超过 64 KiB")
    timeout = request.get("timeout_seconds", 15)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 1 <= timeout <= 30:
        raise ResearchError("timeout_seconds 必须在 1 至 30 之间")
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
                raise PolicyBlocked("领取用例后项目配置已变化；请开始新的尝试")
            if policy_state(current_policy) != "running":
                raise PolicyBlocked("发送请求前授权时段已结束")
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
        raise ResearchError(f"HTTP 探测失败，结果已记录：{exc}") from exc
    finally:
        if connection:
            connection.close()
