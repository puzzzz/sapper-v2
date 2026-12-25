"""Sapper 渗透研究的持久记录。

沿用 Store 文件锁和逐条 JSON 文件布局。此模块负责记录，不直接执行目标动作。
工作者仍可使用现有通用 shell。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


class ResearchError(Exception):
    pass


ENTRY_CLASSES = {"preauth", "postauth", "local_only"}
EXECUTION_STATUSES = {"completed", "tool_error", "blocked_by_policy"}
SECURITY_RESULTS = {"suspected_vulnerability", "negative", "inconclusive"}
EVIDENCE_LEVELS = {"L1", "L2", "L3", "L4"}
COVERAGE_OUTCOMES = {
    "unexamined", "needs_follow_up", "no_issue_found", "ruled_out",
    "not_applicable", "reported",
}
RETEST_VERDICTS = {"reproduced", "fixed", "inconclusive"}
COVERAGE_DIMENSIONS = (
    "asset_id", "target_version", "principal", "surface", "vector",
    "risk_area", "test_variant",
)
ALLOWED_ACTIONS = {
    "passive", "bounded_discovery", "test_account_read", "test_account_write",
    "capture_test_data", "local_analysis", "live_exploit",
}
CASE_FIELDS = (
    "asset_id", "target_version", "principal", "boundary_id", "entry_class",
    "operation", "input_class", "test_variant", "hypothesis_class", "preconditions",
    "trigger_location", "trigger_credentials",
)
ID_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
DISPLAY_LABELS = {
    "preauth": "登录前", "postauth": "登录后", "local_only": "仅本地",
    "target": "目标环境", "local": "本地环境", "unknown": "未知",
    "running": "运行中", "policy_paused": "授权时段外", "untested": "未测试",
    "completed": "已完成", "tool_error": "工具错误",
    "blocked_by_policy": "项目配置阻止", "interrupted": "已中断",
    "negative": "阴性", "inconclusive": "待评定",
    "suspected_vulnerability": "疑似漏洞", "confirmed": "已确认",
    "rejected": "已驳回", "needs_evidence": "需要更多证据",
    "hypothesis": "假设", "untriaged": "未研判",
    "needs_reproduction": "需要复现", "non_security": "非安全问题",
    "security_relevant": "安全相关", "potentially_exploitable": "可能可利用",
    "public_document": "公开文档", "authorized_document": "授权资料",
    "blackbox_observation": "黑盒观察", "inference": "推断",
    "low": "低", "medium": "中", "high": "高", "critical": "严重",
    "unrated": "未评级", "unauthorized_read": "越权读取",
    "unauthorized_write": "越权写入", "privilege_escalation": "权限提升",
    "arbitrary_command_execution": "任意命令执行", "complete_control": "完全控制",
    "unexamined": "未测试", "needs_follow_up": "待跟进",
    "no_issue_found": "该项未发现问题", "ruled_out": "已排除",
    "not_applicable": "不适用", "reported": "已有漏洞",
    "reproduced": "仍可复现", "fixed": "已修复",
}


def display_label(value: str | None) -> str:
    return DISPLAY_LABELS.get(value, value or "未记录")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read(path: Path) -> dict:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ResearchError(f"无法读取 {path}：{exc}") from exc
    if not isinstance(obj, dict):
        raise ResearchError(f"{path} 应为 JSON 对象")
    return obj


def _write(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, sort_keys=True, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _required_text(obj: dict, key: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ResearchError(f"{key} 必须是非空字符串")
    return value.strip()


def _id(value: str, kind: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ResearchError(f"{kind} ID 无效")
    return value


def _iso(text: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ResearchError(f"ISO 时间戳无效：{text!r}") from exc
    if parsed.tzinfo is None:
        raise ResearchError(f"时间戳需要时区：{text!r}")
    return parsed


def validate_policy(policy: dict) -> dict:
    if not isinstance(policy, dict) or policy.get("mode") != "pentest":
        raise ResearchError("项目配置的 mode 必须是 'pentest'")
    _id(_required_text(policy, "id"), "engagement")
    if "authorization_ref" in policy:
        _required_text(policy, "authorization_ref")
    targets = policy.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ResearchError("项目配置至少需要一个目标")
    seen = set()
    for target in targets:
        if not isinstance(target, dict):
            raise ResearchError("目标必须是对象")
        target_id = _id(_required_text(target, "id"), "target")
        if target_id in seen:
            raise ResearchError(f"目标 ID 重复：{target_id}")
        seen.add(target_id)
        kind = target.get("type", "web")
        if kind == "web":
            if target.get("scheme") not in ("http", "https"):
                raise ResearchError(f"Web 目标 {target_id} 需要 http/https 协议")
            host = _required_text(target, "host")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) or ".." in host:
                raise ResearchError(f"Web 目标 {target_id} 需要精确主机名")
            ports = target.get("ports")
            if not isinstance(ports, list) or not ports or any(
                not isinstance(p, int) or isinstance(p, bool) or p < 1 or p > 65535 for p in ports
            ):
                raise ResearchError(f"Web 目标 {target_id} 的端口无效")
            paths = target.get("excluded_paths", [])
            if not isinstance(paths, list) or any(
                not isinstance(p, str) or not p.startswith("/") for p in paths
            ):
                raise ResearchError(f"Web 目标 {target_id} 的 excluded_paths 无效")
            allowed_ips = target.get("allowed_ips", [])
            if not isinstance(allowed_ips, list) or any(not isinstance(p, str) for p in allowed_ips):
                raise ResearchError(f"Web 目标 {target_id} 的 allowed_ips 无效")
            for network in allowed_ips:
                try:
                    ipaddress.ip_network(network, strict=False)
                except ValueError as exc:
                    raise ResearchError(f"Web 目标 {target_id} 的 allowed_ips 无效：{exc}") from exc
        elif kind == "environment":
            context_document = _required_text(target, "context_document")
            if not context_document.startswith("/") or "\x00" in context_document:
                raise ResearchError(f"环境目标 {target_id} 需要上下文文件的绝对路径")
        elif kind == "binary":
            digest = _required_text(target, "sha256").lower()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ResearchError(f"二进制目标 {target_id} 需要 sha256")
        else:
            raise ResearchError(f"未知目标类型：{kind!r}")
    window = policy.get("window")
    if window is not None:
        if not isinstance(window, dict):
            raise ResearchError("window 必须是对象")
        start = _iso(_required_text(window, "start"))
        end = _iso(_required_text(window, "end"))
        if end <= start:
            raise ResearchError("授权时段的结束时间必须晚于开始时间")
    actions = policy.get("allowed_actions", [])
    if not isinstance(actions, list) or any(a not in ALLOWED_ACTIONS for a in actions):
        raise ResearchError("allowed_actions 包含未知动作")
    excluded = policy.get("excluded_hosts", [])
    if not isinstance(excluded, list) or any(
            not isinstance(h, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", h)
            for h in excluded):
        raise ResearchError("excluded_hosts 必须是主机名数组")
    grants = policy.get("action_grants", [])
    if not isinstance(grants, list):
        raise ResearchError("action_grants 必须是数组")
    grant_ids = set()
    for grant in grants:
        if not isinstance(grant, dict):
            raise ResearchError("动作授权必须是对象")
        grant_id = _id(_required_text(grant, "id"), "动作授权")
        if grant_id in grant_ids:
            raise ResearchError("动作授权 ID 重复")
        grant_ids.add(grant_id)
        if grant.get("action_class") not in ("test_account_write", "live_exploit"):
            raise ResearchError("动作授权的 action_class 无效")
        if actions and grant["action_class"] not in actions:
            raise ResearchError("动作授权类别必须包含在 allowed_actions 中")
        if grant.get("asset_id") not in seen:
            raise ResearchError("动作授权的资产不在目标范围内")
        if not isinstance(grant.get("max_requests"), int) or isinstance(grant["max_requests"], bool) or grant["max_requests"] < 1:
            raise ResearchError("动作授权需要正整数 max_requests")
        _iso(_required_text(grant, "expires_at"))
    inputs = policy.get("inputs", {})
    if not isinstance(inputs, dict):
        raise ResearchError("inputs 必须是对象")
    credential_refs = inputs.get("credential_refs", [])
    if not isinstance(credential_refs, list):
        raise ResearchError("inputs.credential_refs 必须是数组")
    credential_ids = set()
    for item in credential_refs:
        if not isinstance(item, dict):
            raise ResearchError("每个凭据引用必须是对象")
        credential_id = _id(_required_text(item, "id"), "凭据引用")
        if credential_id in credential_ids:
            raise ResearchError("凭据引用 ID 重复")
        credential_ids.add(credential_id)
        if _required_text(item, "asset_id") not in seen:
            raise ResearchError("凭据引用的资产不在目标范围内")
        _required_text(item, "principal")
        secret_ref = _required_text(item, "secret_ref")
        if not re.fullmatch(r"(?:ENV:[A-Za-z_][A-Za-z0-9_]*|VAULT:[A-Za-z0-9_./:-]+)", secret_ref):
            raise ResearchError("secret_ref 只能是 ENV:变量名或 VAULT:引用，不填写明文凭据")
    repositories = inputs.get("source_repositories", [])
    if not isinstance(repositories, list):
        raise ResearchError("inputs.source_repositories 必须是数组")
    for item in repositories:
        if not isinstance(item, dict) or _required_text(item, "asset_id") not in seen:
            raise ResearchError("源码仓库需要已授权的 asset_id")
        if not Path(_required_text(item, "path")).is_absolute():
            raise ResearchError("源码仓库 path 必须是运行环境中的绝对路径")
        if "revision" in item:
            _required_text(item, "revision")
    background = inputs.get("business_background")
    if background is not None:
        if not isinstance(background, dict):
            raise ResearchError("inputs.business_background 必须是对象")
        if "summary" in background:
            _required_text(background, "summary")
        paths = background.get("document_paths", [])
        if not isinstance(paths, list) or any(
                not isinstance(path, str) or not Path(path).is_absolute() for path in paths):
            raise ResearchError("业务背景 document_paths 必须是绝对路径数组")
        if not background.get("summary") and not paths:
            raise ResearchError("业务背景需要 summary 或 document_paths")
    limits = policy.get("limits", {})
    if not isinstance(limits, dict):
        raise ResearchError("limits 必须是对象")
    rps = limits.get("requests_per_second", 1)
    parallel = limits.get("concurrent_requests", 1)
    if not isinstance(rps, (int, float)) or isinstance(rps, bool) or rps <= 0 or rps > 100:
        raise ResearchError("requests_per_second 必须在 0 至 100 之间")
    if not isinstance(parallel, int) or isinstance(parallel, bool) or parallel < 1 or parallel > 32:
        raise ResearchError("concurrent_requests 必须在 1 至 32 之间")
    return policy


def policy_state(policy: dict, when: datetime | None = None) -> str:
    window = policy.get("window")
    if not window:
        return "running"
    when = when or datetime.now(timezone.utc)
    return "running" if _iso(window["start"]) <= when < _iso(window["end"]) else "policy_paused"


def case_fingerprint(spec: dict) -> str:
    if not isinstance(spec, dict):
        raise ResearchError("用例必须是对象")
    canonical = {}
    for key in CASE_FIELDS:
        value = spec.get(key)
        if key in ("preconditions", "trigger_credentials"):
            if not isinstance(value, list) or any(not isinstance(v, str) or not v.strip() for v in value):
                raise ResearchError(f"{key} 必须是非空字符串数组")
            canonical[key] = sorted(set(v.strip() for v in value))
        else:
            canonical[key] = _required_text(spec, key)
    if canonical["entry_class"] not in ENTRY_CLASSES:
        raise ResearchError("entry_class 必须是 preauth、postauth 或 local_only")
    if canonical["entry_class"] == "preauth" and canonical["principal"] != "unauthenticated":
        raise ResearchError("登录前用例的 principal 必须是 unauthenticated")
    if canonical["entry_class"] == "preauth" and canonical["trigger_credentials"]:
        raise ResearchError("登录前用例不能依赖任何触发凭据，包括 SSH")
    if canonical["entry_class"] == "postauth" and not canonical["trigger_credentials"]:
        raise ResearchError("登录后用例需要触发凭据引用")
    if canonical["entry_class"] == "local_only" and canonical["trigger_location"] != "local":
        raise ResearchError("local_only 用例的 trigger_location 必须是 local")
    if canonical["entry_class"] != "local_only" and canonical["trigger_location"] != "remote":
        raise ResearchError("远程用例的 trigger_location 必须是 remote")
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def coverage_fingerprint(dimensions: dict) -> str:
    canonical = {key: _required_text(dimensions, key) for key in COVERAGE_DIMENSIONS}
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def score_triage(triage: dict) -> int:
    if not isinstance(triage, dict):
        raise ResearchError("triage 必须是对象")
    _required_text(triage, "reason")
    for key in ("asset_value", "boundary_impact", "reachability", "confidence", "test_cost"):
        value = triage.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 5:
            raise ResearchError(f"triage 的 {key} 必须是 1 至 5 的整数")
    return (2 * triage["asset_value"] + 2 * triage["boundary_impact"] +
            triage["reachability"] + triage["confidence"] - triage["test_cost"])


class ResearchStore:
    def __init__(self, store):
        self.store = store
        self.root = store.root
        self.tests = self.root / "tests"
        self.cases = self.tests / "cases"
        self.attempts = self.tests / "attempts"
        self.events = self.tests / "events"
        self.candidates = self.root / "candidates"
        self.findings = self.root / "findings"
        self.coverage = self.root / "coverage"
        self.retests = self.root / "retests"
        self.artifacts = self.root / "artifacts"
        self.policy_ref = self.root / "engagement-ref.json"
        self.profile = self.root / "product-profile.json"
        self.threat = self.root / "threat-model.json"

    def _event(self, kind: str, data: dict) -> dict:
        event = {"id": "e" + str(time.time_ns()) + secrets.token_hex(3),
                 "at": utc_now(), "kind": kind, "data": data}
        _write(self.events / (event["id"] + ".json"), event)
        return event

    def init_policy(self, path: Path) -> dict:
        path = path.resolve()
        if self.root.resolve() in path.parents:
            raise ResearchError("项目配置文件必须放在工作者可写账本之外")
        try:
            raw = path.read_bytes()
            policy = validate_policy(json.loads(raw))
        except (OSError, ValueError, UnicodeError) as exc:
            raise ResearchError(f"无法读取项目配置：{exc}") from exc
        digest = hashlib.sha256(raw).hexdigest()
        with self.store.locked():
            if self.policy_ref.exists():
                raise ResearchError("项目已初始化")
            ref = {"id": policy["id"], "path": str(path), "sha256": digest,
                   "created_at": utc_now()}
            _write(self.policy_ref, ref)
            self._event("engagement_initialized", {"id": policy["id"], "policy_sha256": digest})
        return ref

    def load_policy(self) -> tuple[dict, dict]:
        ref = _read(self.policy_ref)
        path = Path(_required_text(ref, "path"))
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ResearchError(f"项目配置不可用：{exc}") from exc
        digest = hashlib.sha256(raw).hexdigest()
        if digest != ref.get("sha256"):
            raise ResearchError("项目配置已变化；请运行 research policy-refresh")
        try:
            policy = json.loads(raw)
        except ValueError as exc:
            raise ResearchError(f"项目配置 JSON 无效：{exc}") from exc
        return validate_policy(policy), ref

    def refresh_policy(self) -> dict:
        """接受原路径上的项目配置更新，并记录版本变化。"""
        with self.store.locked():
            ref = _read(self.policy_ref)
            path = Path(_required_text(ref, "path"))
            if self.root.resolve() in path.resolve().parents:
                raise ResearchError("项目配置路径移入了工作者可写账本")
            try:
                raw = path.read_bytes()
                policy = validate_policy(json.loads(raw))
            except (OSError, ValueError, UnicodeError) as exc:
                raise ResearchError(f"无法读取更新后的项目配置：{exc}") from exc
            if policy["id"] != ref["id"]:
                raise ResearchError("更新项目配置时必须保留原项目 ID")
            digest = hashlib.sha256(raw).hexdigest()
            if digest == ref["sha256"]:
                return ref
            old = ref["sha256"]
            ref.update({"sha256": digest, "updated_at": utc_now()})
            _write(self.policy_ref, ref)
            self._event("policy_refreshed", {"old_sha256": old, "new_sha256": digest})
            return ref

    def status(self) -> dict:
        policy, ref = self.load_policy()
        cases = self.list_cases()
        candidates = self.list_candidates()
        profile = _read(self.profile) if self.profile.exists() else None
        threat = _read(self.threat) if self.threat.exists() else None
        counts = {}
        for case in cases:
            status = case.get("last_result") or "untested"
            counts[status] = counts.get(status, 0) + 1
        inputs = policy.get("inputs", {})
        return {"engagement": policy["id"], "policy_sha256": ref["sha256"],
                "policy_state": policy_state(policy), "cases": len(cases),
                "inputs": {"targets": len(policy["targets"]),
                           "credential_refs": len(inputs.get("credential_refs", [])),
                           "source_repositories": len(inputs.get("source_repositories", [])),
                           "business_background": bool(inputs.get("business_background"))},
                "case_results": counts, "candidates": len(candidates),
                "findings": len(list(self.findings.glob("*.json"))),
                "validated_exploits": len(list((self.root / "exploits").glob("*.json"))),
                "crash_groups": len(list((self.root / "crashes").glob("*.json"))),
                "profile_claims": len(profile["claims"]) if profile else 0,
                "boundaries": len(threat["boundaries"]) if threat else 0,
                "principals": len(threat["principals"]) if threat else 0,
                "data_flows": len(threat["data_flows"]) if threat else 0,
                "priority_queue": [{"case_id": c["id"], "asset_id": c["spec"]["asset_id"],
                                    "score": c.get("priority_score", 0),
                                    "last_result": c.get("last_result")}
                                   for c in cases if c.get("last_result") not in
                                   ("negative", "suspected_vulnerability") and not c.get("lease")][:5],
                "review_queue": [{"candidate_id": c["id"], "case_id": c["source_case_id"],
                                  "boundary_id": c["boundary_id"], "state": c["state"]}
                                 for c in candidates if c.get("state") in
                                 ("hypothesis", "needs_evidence")][:5]}

    def list_attempts(self, result: str | None = None) -> list[dict]:
        attempts = [_read(path) for path in self.attempts.glob("*.json")]
        if result:
            attempts = [a for a in attempts if result in (
                a.get("execution_status"), a.get("security_result"))]
        return sorted(attempts, key=lambda a: (a["started_at"], a["id"]))

    def list_events(self, kind: str | None = None) -> list[dict]:
        events = [_read(path) for path in self.events.glob("*.json")]
        if kind:
            events = [event for event in events if event["kind"] == kind]
        return sorted(events, key=lambda event: (event["at"], event["id"]))

    def list_candidates(self) -> list[dict]:
        return [_read(path) for path in sorted(self.candidates.glob("*.json"))]

    def list_coverage(self, cell_id: str | None = None, latest_only: bool = True) -> list[dict]:
        if cell_id is not None and not re.fullmatch(r"[0-9a-f]{64}", cell_id):
            raise ResearchError("覆盖单元 ID 无效")
        records = [_read(path) for path in self.coverage.glob("*.json")]
        if cell_id is not None:
            records = [record for record in records if record["cell_id"] == cell_id]
        records.sort(key=lambda record: (record["sequence"], record["id"]))
        if not latest_only:
            return records
        latest = {record["cell_id"]: record for record in records}
        return sorted(latest.values(), key=lambda record: tuple(
            record[key] for key in COVERAGE_DIMENSIONS))

    def record_coverage(self, value: dict, worker: str) -> tuple[dict, bool]:
        """为精确的资产、版本、身份和测试变体追加覆盖结论。"""
        if not isinstance(value, dict):
            raise ResearchError("覆盖记录必须是对象")
        worker = _required_text({"worker": worker}, "worker")
        dimensions = {key: _required_text(value, key) for key in COVERAGE_DIMENSIONS}
        if len(dimensions["surface"]) > 256 or "?" in dimensions["surface"] or "#" in dimensions["surface"]:
            raise ResearchError("surface 需要不含查询参数或片段的简短路径/符号模板")
        if dimensions["vector"].startswith("http:") and not re.fullmatch(
                r"http:[A-Z]{2,20}", dimensions["vector"]):
            raise ResearchError("HTTP vector 格式应为 http:GET 等大写方法")
        source_type = value.get("source_type")
        if source_type not in ("static_js", "runtime_traffic", "source_code", "binary",
                               "public_document", "authorized_document", "operator", "inference"):
            raise ResearchError("source_type 无效")
        source = _required_text(value, "source")
        outcome = value.get("outcome")
        if not isinstance(outcome, str) or outcome not in COVERAGE_OUTCOMES:
            raise ResearchError("outcome 无效")
        reason = _required_text(value, "reason")
        if len(source) > 1000 or len(reason) > 2000:
            raise ResearchError("source 或 reason 过长；请保存脱敏证据并引用摘要")
        refs = value.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(ref, str) for ref in refs):
            raise ResearchError("evidence_refs 必须是字符串数组")
        if outcome in ("no_issue_found", "ruled_out", "reported") and not refs:
            raise ResearchError("该覆盖结论需要证据引用")
        boundary_id = value.get("boundary_id")
        if boundary_id is not None:
            boundary_id = _id(boundary_id, "boundary")
        attempt_id = value.get("attempt_id")
        if attempt_id is not None:
            attempt_id = _id(attempt_id, "attempt")
        finding_id = value.get("finding_id")
        if finding_id is not None:
            finding_id = _id(finding_id, "finding")
        if outcome == "no_issue_found" and attempt_id is None:
            raise ResearchError("no_issue_found 需要阴性尝试 ID")
        if outcome == "reported" and finding_id is None:
            raise ResearchError("reported 需要已确认漏洞 ID")
        if finding_id is not None and outcome != "reported":
            raise ResearchError("finding_id 只用于 reported 覆盖结论")
        policy, _ = self.load_policy()
        if dimensions["asset_id"] not in {target["id"] for target in policy["targets"]}:
            raise ResearchError("覆盖记录的资产不在项目目标范围内")
        cell_id = coverage_fingerprint(dimensions)
        with self.store.locked():
            self.check_refs(refs)
            linked_case_id = None
            if attempt_id is not None:
                attempt = _read(self.attempts / (attempt_id + ".json"))
                case = self.get_case(attempt["case_id"])
                for key in ("asset_id", "target_version", "principal", "test_variant"):
                    if case["spec"][key] != dimensions[key]:
                        raise ResearchError(f"覆盖记录的 {key} 与来源尝试不一致")
                if boundary_id is not None and case["spec"]["boundary_id"] != boundary_id:
                    raise ResearchError("覆盖记录的 boundary_id 与来源尝试不一致")
                if outcome == "no_issue_found" and (attempt["execution_status"] != "completed" or
                                                     attempt["security_result"] != "negative"):
                    raise ResearchError("no_issue_found 需要已完成的阴性尝试")
                if refs and not set(refs).intersection(attempt.get("evidence_refs", [])):
                    raise ResearchError("覆盖证据必须包含来源尝试的证据")
                linked_case_id = case["id"]
            if finding_id is not None:
                finding = _read(self.findings / (finding_id + ".json"))
                case = self.get_case(finding["source_case_id"])
                for key in ("asset_id", "target_version", "principal", "test_variant"):
                    if case["spec"][key] != dimensions[key]:
                        raise ResearchError(f"覆盖记录的 {key} 与漏洞来源用例不一致")
                if boundary_id is not None and finding["boundary_id"] != boundary_id:
                    raise ResearchError("覆盖记录的 boundary_id 与漏洞不一致")
                if outcome == "reported" and not set(refs).intersection(finding["evidence_refs"]):
                    raise ResearchError("覆盖证据必须包含漏洞的证据")
                if linked_case_id is not None and linked_case_id != case["id"]:
                    raise ResearchError("来源尝试与漏洞不属于同一用例")
                linked_case_id = case["id"]
            record = {**dimensions, "cell_id": cell_id, "boundary_id": boundary_id,
                      "source_type": source_type, "source": source,
                      "outcome": outcome, "reason": reason, "evidence_refs": list(dict.fromkeys(refs)),
                      "attempt_id": attempt_id, "finding_id": finding_id,
                      "case_id": linked_case_id, "worker": worker}
            history = self.list_coverage(cell_id, latest_only=False)
            if history and outcome == "unexamined" and history[-1]["outcome"] != "unexamined":
                raise ResearchError("已有测试结论的覆盖单元不能退回未测试；请记录待跟进原因")
            if history and history[-1]["outcome"] == "reported" and outcome not in (
                    "reported", "needs_follow_up"):
                raise ResearchError("已报告漏洞不能由覆盖记录改写为阴性；请先复核漏洞")
            if history and all(history[-1].get(key) == val for key, val in record.items()):
                return history[-1], False
            record.update({"id": "cv" + secrets.token_hex(12), "recorded_at": utc_now(),
                           "sequence": time.time_ns()})
            _write(self.coverage / (record["id"] + ".json"), record)
            self._event("coverage_recorded", {"cell_id": cell_id, "record_id": record["id"],
                                              "outcome": outcome})
            return record, True

    def set_profile(self, value: dict) -> dict:
        if not isinstance(value, dict) or not isinstance(value.get("claims"), list):
            raise ResearchError("产品画像需要 claims 数组")
        for claim in value["claims"]:
            if not isinstance(claim, dict):
                raise ResearchError("每条产品画像结论必须是对象")
            _required_text(claim, "statement")
            _required_text(claim, "source")
            _iso(_required_text(claim, "observed_at"))
            if claim.get("confidence") not in ("low", "medium", "high"):
                raise ResearchError("产品画像结论的 confidence 必须是 low、medium 或 high")
            if claim.get("source_type") not in ("public_document", "authorized_document",
                                                "blackbox_observation", "inference"):
                raise ResearchError("产品画像结论需要有效的 source_type")
        with self.store.locked():
            _write(self.profile, value)
            self._event("profile_updated", {"claims": len(value["claims"])})
        return value

    def set_threat(self, value: dict) -> dict:
        if not isinstance(value, dict) or not isinstance(value.get("boundaries"), list):
            raise ResearchError("威胁模型需要 boundaries 数组")
        if not isinstance(value.get("principals"), list) or not value["principals"]:
            raise ResearchError("威胁模型需要非空 principals 数组")
        if not isinstance(value.get("data_flows"), list) or not value["data_flows"]:
            raise ResearchError("威胁模型需要非空 data_flows 数组")
        seen = set()
        policy, _ = self.load_policy()
        target_ids = {target["id"] for target in policy["targets"]}
        principal_ids = set()
        for principal in value["principals"]:
            if not isinstance(principal, dict):
                raise ResearchError("每个主体必须是对象")
            principal_id = _id(_required_text(principal, "id"), "principal")
            _required_text(principal, "capability")
            _required_text(principal, "scope")
            if principal_id in principal_ids:
                raise ResearchError("主体 ID 重复")
            principal_ids.add(principal_id)
        for boundary in value["boundaries"]:
            if not isinstance(boundary, dict):
                raise ResearchError("每条权限边界必须是对象")
            bid = _id(_required_text(boundary, "id"), "boundary")
            _required_text(boundary, "from")
            _required_text(boundary, "to")
            _required_text(boundary, "invariant")
            _required_text(boundary, "operation")
            if _required_text(boundary, "asset_id") not in target_ids:
                raise ResearchError("威胁边界的资产不在目标范围内")
            if bid in seen:
                raise ResearchError(f"权限边界重复：{bid}")
            seen.add(bid)
        flow_ids = set()
        for flow in value["data_flows"]:
            if not isinstance(flow, dict):
                raise ResearchError("每条数据流必须是对象")
            flow_id = _id(_required_text(flow, "id"), "数据流")
            if flow_id in flow_ids:
                raise ResearchError("数据流 ID 重复")
            flow_ids.add(flow_id)
            if _required_text(flow, "asset_id") not in target_ids:
                raise ResearchError("数据流资产不在目标范围内")
            for key in ("from", "to", "data"):
                _required_text(flow, key)
            if flow.get("boundary_id") not in seen:
                raise ResearchError("数据流需要引用已存在的 boundary_id")
        with self.store.locked():
            _write(self.threat, value)
            self._event("threat_model_updated", {"boundaries": len(seen),
                                                "principals": len(principal_ids),
                                                "data_flows": len(flow_ids)})
        return value

    def _case_path(self, fingerprint: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ResearchError("用例指纹无效")
        return self.cases / (fingerprint + ".json")

    def get_case(self, fingerprint: str) -> dict:
        return _read(self._case_path(fingerprint))

    def list_cases(self) -> list[dict]:
        cases = [_read(path) for path in self.cases.glob("*.json")]
        return sorted(cases, key=lambda case: (-case.get("priority_score", 0), case["id"]))

    def propose_case(self, spec: dict, creator: str) -> tuple[dict, bool]:
        _required_text({"creator": creator}, "creator")
        policy, _ = self.load_policy()
        fingerprint = case_fingerprint(spec)
        triage = spec.get("triage")
        score = score_triage(triage) if triage is not None else 0
        if spec["asset_id"] not in {t["id"] for t in policy["targets"]}:
            raise ResearchError("asset_id 不在项目目标范围内")
        path = self._case_path(fingerprint)
        with self.store.locked():
            if path.exists():
                case = _read(path)
                self._event("dedup_skipped", {"fingerprint": fingerprint, "creator": creator})
                return case, False
            case = {"id": fingerprint, "spec": {key: spec[key] for key in CASE_FIELDS},
                    "creator": creator, "created_at": utc_now(), "last_result": None,
                    "last_attempt": None, "lease": None,
                    "triage": triage, "priority_score": score}
            _write(path, case)
            self._event("case_proposed", {"fingerprint": fingerprint, "creator": creator})
            return case, True

    def prioritize_case(self, fingerprint: str, triage: dict) -> dict:
        score = score_triage(triage)
        with self.store.locked():
            case = self.get_case(fingerprint)
            case.update({"triage": triage, "priority_score": score,
                         "priority_updated_at": utc_now()})
            _write(self._case_path(fingerprint), case)
            self._event("case_prioritized", {"case_id": fingerprint, "score": score})
            return case

    def claim_case(self, fingerprint: str, worker: str, retry_reason: str | None = None,
                   lease_seconds: int = 900, offline: bool = False) -> dict:
        _required_text({"worker": worker}, "worker")
        if not isinstance(offline, bool):
            raise ResearchError("offline 必须是布尔值")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds < 1:
            raise ResearchError("lease_seconds 必须为正数")
        policy, ref = self.load_policy()
        case = self.get_case(fingerprint)
        target = next((t for t in policy["targets"] if t["id"] == case["spec"]["asset_id"]), None)
        if target is None:
            raise ResearchError("用例目标已从当前项目配置中移除")
        offline_binary = (case["spec"]["entry_class"] == "local_only" and target and
                          target.get("type") == "binary")
        if policy_state(policy) != "running" and not offline_binary and not offline:
            with self.store.locked():
                self._event("blocked_by_policy", {"fingerprint": fingerprint, "worker": worker})
            raise ResearchError("当前项目不在授权测试时段内")
        with self.store.locked():
            case = self.get_case(fingerprint)
            if any(_read(path).get("source_case_id") == fingerprint
                   for path in self.findings.glob("*.json")):
                raise ResearchError("已确认用例已有漏洞记录；目标版本变化需要新用例")
            lease = case.get("lease")
            if lease and lease.get("expires_at", 0) > time.time():
                self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                              "reason": "用例已被领取"})
                raise ResearchError("用例已被领取")
            if lease:
                old_id = lease["attempt_id"]
                old_path = self.attempts / (old_id + ".json")
                old = _read(old_path)
                if old.get("execution_status") == "running":
                    old.update({"execution_status": "interrupted", "finished_at": utc_now(),
                                "error": "租约已过期；重试前请核对目标侧可能产生的副作用"})
                    _write(old_path, old)
                    case["last_result"] = "interrupted"
                    self._event("attempt_interrupted", {"attempt_id": old_id,
                                                        "case_id": fingerprint})
                else:
                    case["last_result"] = (old.get("security_result") if
                                           old["execution_status"] == "completed" else
                                           old["execution_status"])
                case["lease"] = None
                _write(self._case_path(fingerprint), case)
            if case.get("last_result") == "negative":
                self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                              "reason": "用例已有最终结果"})
                raise ResearchError("已完成用例已有结果；测试条件变化需要新用例")
            if case.get("last_result") == "suspected_vulnerability":
                previous = _read(self.attempts / (case["last_attempt"] + ".json"))
                if retry_reason != "independent_validation" or previous["worker"] == worker:
                    self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                                  "reason": "需要独立验证"})
                    raise ResearchError("疑似漏洞用例只能由另一名工作者以 independent_validation 理由重复")
            if case.get("last_attempt") and not retry_reason:
                self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                              "reason": "重试需要填写理由"})
                raise ResearchError("重复测试需要 --reason")
            attempt_id = "a" + secrets.token_hex(12)
            attempt = {"id": attempt_id, "case_id": fingerprint, "worker": worker,
                       "started_at": utc_now(), "started_at_ns": time.time_ns(),
                       "finished_at": None,
                       "execution_status": "running", "security_result": None,
                       "policy_sha256": ref["sha256"], "retry_reason": retry_reason,
                       "evidence_refs": [], "error": None}
            _write(self.attempts / (attempt_id + ".json"), attempt)
            case["lease"] = {"attempt_id": attempt_id, "worker": worker,
                             "expires_at": time.time() + lease_seconds}
            case["last_attempt"] = attempt_id
            _write(self._case_path(fingerprint), case)
            self._event("attempt_started", {"attempt_id": attempt_id, "case_id": fingerprint})
            return attempt

    def finish_attempt(self, attempt_id: str, worker: str, result: dict) -> dict:
        _id(attempt_id, "attempt")
        if not isinstance(result, dict):
            raise ResearchError("结果必须是对象")
        execution = result.get("execution_status")
        security = result.get("security_result")
        if execution not in EXECUTION_STATUSES:
            raise ResearchError("execution_status 无效")
        if execution == "completed" and security not in SECURITY_RESULTS:
            raise ResearchError("已完成的尝试需要 security_result")
        if execution != "completed" and security is not None:
            raise ResearchError("未完成的尝试不能声明安全结论")
        refs = result.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(v, str) for v in refs):
            raise ResearchError("evidence_refs 必须是字符串数组")
        if security == "suspected_vulnerability" and not refs:
            raise ResearchError("疑似漏洞需要 evidence_refs")
        self.check_refs(refs)
        with self.store.locked():
            path = self.attempts / (attempt_id + ".json")
            attempt = _read(path)
            if attempt["worker"] != worker:
                raise ResearchError("该尝试属于另一名工作者")
            if attempt["execution_status"] != "running":
                raise ResearchError("尝试已经结束")
            case = self.get_case(attempt["case_id"])
            if (case.get("lease") or {}).get("attempt_id") != attempt_id:
                raise ResearchError("尝试租约已不是当前租约")
            attempt.update({"finished_at": utc_now(), "execution_status": execution,
                            "security_result": security, "observed": result.get("observed"),
                            "evidence_refs": refs, "error": result.get("error")})
            _write(path, attempt)
            case["lease"] = None
            case["last_result"] = security if execution == "completed" else execution
            _write(self._case_path(case["id"]), case)
            self._event("attempt_finished", {"attempt_id": attempt_id, "case_id": case["id"],
                                             "execution_status": execution, "security_result": security})
            return attempt

    def assess_attempt(self, attempt_id: str, worker: str, assessment: dict) -> dict:
        """检查证据后，评定已完成但尚无明确结论的尝试。"""
        _id(attempt_id, "attempt")
        _required_text({"worker": worker}, "worker")
        if not isinstance(assessment, dict):
            raise ResearchError("评定输入必须是对象")
        security = assessment.get("security_result")
        if security not in ("negative", "suspected_vulnerability"):
            raise ResearchError("评定结果必须是 negative 或 suspected_vulnerability")
        observed = _required_text(assessment, "observed")
        reason = _required_text(assessment, "reason")
        refs = assessment.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(v, str) for v in refs):
            raise ResearchError("evidence_refs 必须是字符串数组")
        effect_refs = assessment.get("effect_evidence_refs", [])
        if (not isinstance(effect_refs, list) or
                any(not isinstance(v, str) for v in effect_refs)):
            raise ResearchError("effect_evidence_refs 必须是字符串数组")
        if effect_refs and security != "suspected_vulnerability":
            raise ResearchError("只有疑似漏洞结果可标记实际效果证据")
        self.check_refs(refs)
        with self.store.locked():
            path = self.attempts / (attempt_id + ".json")
            attempt = _read(path)
            if attempt["worker"] != worker or attempt["execution_status"] != "completed":
                raise ResearchError("评定需要当前工作者已完成的尝试")
            if attempt["security_result"] != "inconclusive":
                raise ResearchError("该尝试已经有确定的安全结论")
            case = self.get_case(attempt["case_id"])
            if case.get("last_attempt") != attempt_id or case.get("lease"):
                raise ResearchError("评定必须针对用例中最新且尚未被领取的尝试")
            combined_refs = list(dict.fromkeys(attempt["evidence_refs"] + refs))
            if security == "suspected_vulnerability" and not combined_refs:
                raise ResearchError("疑似漏洞需要 evidence_refs")
            if not set(effect_refs).issubset(combined_refs):
                raise ResearchError("实际效果证据必须属于本次尝试的 evidence_refs")
            attempt.update({"security_result": security, "observed": observed,
                            "evidence_refs": combined_refs, "assessment_reason": reason,
                            "effect_evidence_refs": list(dict.fromkeys(effect_refs)),
                            "assessed_at": utc_now()})
            _write(path, attempt)
            case["last_result"] = security
            _write(self._case_path(case["id"]), case)
            self._event("attempt_assessed", {"attempt_id": attempt_id,
                                             "case_id": case["id"],
                                             "security_result": security})
            return attempt

    def renew_attempt(self, attempt_id: str, worker: str, lease_seconds: int = 900) -> dict:
        _id(attempt_id, "attempt")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds < 1:
            raise ResearchError("lease_seconds 必须为正数")
        with self.store.locked():
            attempt = _read(self.attempts / (attempt_id + ".json"))
            if attempt.get("worker") != worker or attempt.get("execution_status") != "running":
                raise ResearchError("该尝试未由当前工作者运行")
            case = self.get_case(attempt["case_id"])
            lease = case.get("lease")
            if not lease or lease.get("attempt_id") != attempt_id:
                raise ResearchError("尝试租约已不是当前租约")
            if lease["expires_at"] <= time.time():
                raise ResearchError("租约已过期；继续前请先运行 reconcile")
            lease["expires_at"] = time.time() + lease_seconds
            _write(self._case_path(case["id"]), case)
            self._event("attempt_renewed", {"attempt_id": attempt_id, "worker": worker})
            return {"attempt_id": attempt_id, "expires_at": lease["expires_at"]}

    def reconcile(self) -> list[str]:
        interrupted = []
        with self.store.locked():
            active_ids = set()
            for path in self.cases.glob("*.json"):
                case = _read(path)
                lease = case.get("lease")
                if not lease:
                    continue
                if lease.get("expires_at", 0) > time.time():
                    active_ids.add(lease["attempt_id"])
                    continue
                attempt_id = lease["attempt_id"]
                attempt_path = self.attempts / (attempt_id + ".json")
                attempt = _read(attempt_path)
                if attempt.get("execution_status") == "running":
                    attempt.update({"execution_status": "interrupted", "finished_at": utc_now(),
                                    "error": "租约已过期；重试前请核对目标侧可能产生的副作用"})
                    _write(attempt_path, attempt)
                    case["last_result"] = "interrupted"
                    self._event("attempt_interrupted", {"attempt_id": attempt_id,
                                                        "case_id": case["id"]})
                    interrupted.append(attempt_id)
                else:
                    case["last_result"] = (attempt.get("security_result") if
                                           attempt["execution_status"] == "completed" else
                                           attempt["execution_status"])
                case["lease"] = None
                _write(path, case)
            for path in self.attempts.glob("*.json"):
                attempt = _read(path)
                if attempt.get("execution_status") != "running" or attempt["id"] in active_ids:
                    continue
                attempt.update({"execution_status": "interrupted", "finished_at": utc_now(),
                                "error": "运行中的尝试失去租约；重试前请核对目标侧可能产生的副作用"})
                _write(path, attempt)
                self._event("attempt_interrupted", {"attempt_id": attempt["id"],
                                                    "case_id": attempt["case_id"],
                                                    "reason": "运行中的尝试失去租约"})
                interrupted.append(attempt["id"])
                case_path = self._case_path(attempt["case_id"])
                if case_path.exists():
                    case = _read(case_path)
                    if not case.get("last_attempt") or case["last_attempt"] == attempt["id"]:
                        case["last_attempt"] = attempt["id"]
                        case["last_result"] = "interrupted"
                        _write(case_path, case)
        return interrupted

    def attempt_history(self, fingerprint: str) -> list[dict]:
        self.get_case(fingerprint)
        attempts = [_read(p) for p in self.attempts.glob("*.json")]
        return sorted((a for a in attempts if a.get("case_id") == fingerprint),
                      key=lambda item: item["started_at"])

    def save_artifact(self, source: Path, redacted: bool) -> dict:
        try:
            data = source.read_bytes()
        except OSError as exc:
            raise ResearchError(f"无法读取证据文件：{exc}") from exc
        return self.save_artifact_bytes(data, redacted)

    def save_artifact_bytes(self, data: bytes, redacted: bool) -> dict:
        if not redacted:
            raise ResearchError("证据文件须经检查并标记为已脱敏")
        if len(data) > 10_000_000:
            raise ResearchError("证据文件超过 10 MB；请拆分或摘要")
        digest = hashlib.sha256(data).hexdigest()
        path = self.artifacts / digest
        with self.store.locked():
            if path.exists():
                self.check_refs([digest])
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp, path)
                    os.chmod(path, 0o600)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
                self._event("artifact_saved", {"sha256": digest, "size": len(data)})
        return {"sha256": digest, "size": len(data)}

    def check_refs(self, refs: list[str]) -> None:
        for ref in refs:
            if not re.fullmatch(r"[0-9a-f]{64}", ref):
                raise ResearchError("证据引用必须是 SHA-256 摘要")
            path = self.artifacts / ref
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise ResearchError(f"证据 {ref} 不可用：{exc}") from exc
            if hashlib.sha256(data).hexdigest() != ref:
                raise ResearchError(f"证据 {ref} 已变化")

    def add_candidate(self, value: dict, creator: str) -> dict:
        if not isinstance(value, dict):
            raise ResearchError("候选漏洞必须是对象")
        case_id = _required_text(value, "source_case_id")
        case = self.get_case(case_id)
        attempt_id = _id(_required_text(value, "source_attempt_id"), "attempt")
        attempt = _read(self.attempts / (attempt_id + ".json"))
        if (attempt.get("case_id") != case_id or attempt.get("worker") != creator or
                attempt.get("execution_status") != "completed" or
                attempt.get("security_result") != "suspected_vulnerability"):
            raise ResearchError("候选需要创建者本人已完成的疑似漏洞来源尝试")
        entry = _required_text(value, "entry_class")
        if entry not in ENTRY_CLASSES:
            raise ResearchError("entry_class 无效")
        if entry != case["spec"]["entry_class"] or value.get("boundary_id") != case["spec"]["boundary_id"]:
            raise ResearchError("候选的入口和边界必须与来源用例一致")
        for key in ("boundary_id", "required_capability", "gained_capability",
                    "hypothesis", "observed"):
            _required_text(value, key)
        refs = value.get("evidence_refs")
        if not isinstance(refs, list) or not refs:
            raise ResearchError("候选需要 evidence_refs")
        self.check_refs(refs)
        if not set(refs).intersection(attempt.get("evidence_refs", [])):
            raise ResearchError("候选证据必须包含来源尝试的证据")
        with self.store.locked():
            cid = "c" + secrets.token_hex(10)
            candidate = dict(value, id=cid, creator=creator, state="hypothesis",
                             created_at=utc_now())
            _write(self.candidates / (cid + ".json"), candidate)
            self._event("candidate_created", {"candidate_id": cid, "case_id": case_id})
            return candidate

    def review_candidate(self, candidate_id: str, review: dict, reviewer: str) -> dict:
        _id(candidate_id, "candidate")
        _required_text({"reviewer": reviewer}, "reviewer")
        if not isinstance(review, dict):
            raise ResearchError("复核输入必须是对象")
        decision = review.get("decision")
        if decision not in ("confirmed", "rejected", "needs_evidence"):
            raise ResearchError("复核决定无效")
        _required_text(review, "reason")
        with self.store.locked():
            path = self.candidates / (candidate_id + ".json")
            candidate = _read(path)
            if candidate["creator"] == reviewer:
                raise ResearchError("复核者必须与候选创建者不同")
            if candidate["state"] in ("confirmed", "rejected"):
                raise ResearchError("候选已经复核")
            if decision == "confirmed":
                if review.get("boundary_crossed") is not True:
                    raise ResearchError("确认漏洞需要 boundary_crossed=true")
                if review.get("expected_denial") is not True or review.get("observed_allow") is not True:
                    raise ResearchError("确认漏洞需要证明预期拒绝且实际允许")
                if not self.threat.exists():
                    raise ResearchError("确认漏洞需要威胁模型")
                source_case = self.get_case(candidate["source_case_id"])
                boundary = next((b for b in _read(self.threat)["boundaries"]
                                 if b["id"] == candidate["boundary_id"]), None)
                if not boundary or boundary["asset_id"] != source_case["spec"]["asset_id"]:
                    raise ResearchError("候选边界不在威胁模型中")
                level = review.get("evidence_level")
                if level not in EVIDENCE_LEVELS and not (candidate["entry_class"] == "local_only" and level is None):
                    raise ResearchError("evidence_level 无效")
                if candidate["entry_class"] != "local_only" and level not in ("L3", "L4"):
                    raise ResearchError("远程漏洞需要线上端到端 L3/L4 证据")
                if candidate["entry_class"] == "local_only" and review.get("local_proof") is not True:
                    raise ResearchError("仅本地漏洞需要 local_proof=true")
                if candidate["entry_class"] == "local_only" and level in ("L2", "L3", "L4"):
                    raise ResearchError("仅本地证据不能宣称线上 L2/L3/L4")
                environment = review.get("verified_environment")
                expected_environment = "local" if candidate["entry_class"] == "local_only" else "target"
                if environment != expected_environment:
                    raise ResearchError(f"verified_environment 必须是 {expected_environment!r}")
                if candidate["entry_class"] != "local_only" and review.get("last_hop_verified") is not True:
                    raise ResearchError("远程漏洞需要 last_hop_verified=true")
                impact_type = review.get("impact_type")
                if impact_type not in ("unauthorized_read", "unauthorized_write", "privilege_escalation",
                                       "arbitrary_command_execution", "complete_control"):
                    raise ResearchError("确认漏洞需要有效的 impact_type")
                if level == "L4" and impact_type not in ("arbitrary_command_execution", "complete_control"):
                    raise ResearchError("L4 需要任意命令执行或完全控制的证据")
                severity = review.get("assessed_severity", "unrated")
                if severity not in ("unrated", "low", "medium", "high", "critical"):
                    raise ResearchError("assessed_severity 无效")
                if severity != "unrated":
                    _required_text(review, "severity_reason")
                for field in ("root_cause", "remediation", "reproduction_summary"):
                    if field in review:
                        _required_text(review, field)
                exploit_steps = review.get("exploit_steps", [])
                if not isinstance(exploit_steps, list):
                    raise ResearchError("exploit_steps 必须是数组")
                for step in exploit_steps:
                    if not isinstance(step, dict):
                        raise ResearchError("每个利用步骤必须是对象")
                    _required_text(step, "description")
                    step_attempt = _id(_required_text(step, "attempt_id"), "attempt")
                    step_record = _read(self.attempts / (step_attempt + ".json"))
                    if step_record["execution_status"] != "completed":
                        raise ResearchError("已确认的利用步骤需要已完成的尝试记录")
                verification_id = _id(_required_text(review, "verification_attempt_id"), "attempt")
                verification = _read(self.attempts / (verification_id + ".json"))
                if (verification_id == candidate["source_attempt_id"] or
                        verification.get("case_id") != candidate["source_case_id"] or
                        verification.get("worker") != reviewer or
                        verification.get("execution_status") != "completed" or
                        verification.get("security_result") != "suspected_vulnerability"):
                    raise ResearchError("确认漏洞需要复核者独立完成的疑似漏洞验证尝试")
                if not isinstance(verification.get("observed"), str) or not verification["observed"].strip():
                    raise ResearchError("确认漏洞需要复核者记录实际观察到的权限效果")
                refs = review.get("evidence_refs")
                if not isinstance(refs, list) or not refs:
                    raise ResearchError("确认漏洞需要独立的 evidence_refs")
                self.check_refs(refs)
                if not set(refs).intersection(verification.get("evidence_refs", [])):
                    raise ResearchError("复核证据必须包含验证尝试的证据")
                source_attempt = _read(self.attempts / (candidate["source_attempt_id"] + ".json"))
                if not set(verification["evidence_refs"]).difference(source_attempt["evidence_refs"]):
                    raise ResearchError("独立验证至少需要一份新证据文件")
                fid = "v" + secrets.token_hex(10)
                finding = {"id": fid, "candidate_id": candidate_id,
                           "asset_id": source_case["spec"]["asset_id"],
                           "target_version": source_case["spec"]["target_version"],
                           "source_case_id": candidate["source_case_id"],
                           "source_attempt_id": candidate["source_attempt_id"],
                           "verification_attempt_id": verification_id,
                           "entry_class": candidate["entry_class"],
                           "boundary_id": candidate["boundary_id"],
                           "required_capability": candidate["required_capability"],
                           "gained_capability": candidate["gained_capability"],
                           "evidence_level": level, "evidence_refs": refs,
                           "local_proof": review.get("local_proof") is True,
                           "verified_environment": environment,
                           "last_hop_verified": review.get("last_hop_verified") is True,
                           "impact_type": impact_type,
                           "assessed_severity": severity,
                           "severity_reason": review.get("severity_reason"),
                           "root_cause": review.get("root_cause"),
                           "remediation": review.get("remediation"),
                           "reproduction_summary": review.get("reproduction_summary"),
                           "source_observed": candidate["observed"],
                           "verification_observed": verification["observed"],
                           "exploit_steps": exploit_steps,
                           "reason": review["reason"], "reviewer": reviewer,
                           "confirmed_at": utc_now(), "confirmed_at_ns": time.time_ns()}
                _write(self.findings / (fid + ".json"), finding)
                candidate["finding_id"] = fid
            candidate["state"] = decision
            candidate["reviewer"] = reviewer
            candidate["review_reason"] = review["reason"]
            _write(path, candidate)
            self._event("candidate_reviewed", {"candidate_id": candidate_id,
                                               "decision": decision, "reviewer": reviewer})
            return candidate

    def list_retests(self, finding_id: str | None = None) -> list[dict]:
        if finding_id is not None:
            _id(finding_id, "finding")
            _read(self.findings / (finding_id + ".json"))
        records = [_read(path) for path in self.retests.glob("*.json")]
        if finding_id is not None:
            records = [record for record in records if record["finding_id"] == finding_id]
        return sorted(records, key=lambda record: (record["sequence"], record["id"]))

    def record_retest(self, finding_id: str, value: dict, worker: str) -> tuple[dict, bool]:
        """追加漏洞复测判定；原 finding 与此前复测记录保持不变。"""
        _id(finding_id, "finding")
        worker = _required_text({"worker": worker}, "worker")
        if not isinstance(value, dict):
            raise ResearchError("复测记录必须是对象")
        target_version = _required_text(value, "target_version")
        verdict = value.get("verdict")
        if not isinstance(verdict, str) or verdict not in RETEST_VERDICTS:
            raise ResearchError("verdict 必须是 reproduced、fixed 或 inconclusive")
        reason = _required_text(value, "reason")
        matched = value.get("preconditions_matched")
        if matched is not None and not isinstance(matched, bool):
            raise ResearchError("preconditions_matched 必须是布尔值")
        refs = value.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(ref, str) for ref in refs):
            raise ResearchError("evidence_refs 必须是字符串数组")
        probe_id = value.get("probe_attempt_id")
        control_id = value.get("control_attempt_id")
        if probe_id is not None:
            probe_id = _id(probe_id, "probe attempt")
        if control_id is not None:
            control_id = _id(control_id, "control attempt")
        if probe_id is not None and probe_id == control_id:
            raise ResearchError("复测触发尝试与对照尝试必须不同")
        if verdict != "inconclusive":
            if matched is not True or not probe_id or not control_id or not refs:
                raise ResearchError("确认复测结论需要匹配前置条件、触发与对照尝试及证据")
            _required_text(value, "probe_observed")
            _required_text(value, "control_observed")
        with self.store.locked():
            self.check_refs(refs)
            finding = _read(self.findings / (finding_id + ".json"))
            original_case = self.get_case(finding["source_case_id"])
            original_spec = original_case["spec"]

            def linked_attempt(attempt_id: str | None) -> tuple[dict | None, dict | None]:
                if attempt_id is None:
                    return None, None
                attempt = _read(self.attempts / (attempt_id + ".json"))
                case = self.get_case(attempt["case_id"])
                spec = case["spec"]
                if (spec["asset_id"] != original_spec["asset_id"] or
                        spec["target_version"] != target_version):
                    raise ResearchError("复测尝试的资产或版本与漏洞不一致")
                if _iso(attempt["started_at"]) < _iso(finding["confirmed_at"]):
                    raise ResearchError("复测不能复用漏洞确认前的尝试")
                return attempt, case

            probe, probe_case = linked_attempt(probe_id)
            control, _ = linked_attempt(control_id)
            if verdict != "inconclusive":
                spec = probe_case["spec"]
                for key in ("principal", "boundary_id", "entry_class", "operation",
                            "input_class", "trigger_location"):
                    if spec[key] != original_spec[key]:
                        raise ResearchError(f"复测触发尝试的 {key} 与原漏洞不一致")
                if probe["execution_status"] != "completed" or control["execution_status"] != "completed":
                    raise ResearchError("确认复测结论需要已完成的触发与对照尝试")
                expected_result = "suspected_vulnerability" if verdict == "reproduced" else "negative"
                if probe["security_result"] != expected_result:
                    raise ResearchError(f"复测触发尝试需要 {expected_result} 结论")
                if (not set(refs).intersection(probe.get("evidence_refs", [])) or
                        not set(refs).intersection(control.get("evidence_refs", []))):
                    raise ResearchError("复测证据必须同时包含触发与对照尝试的证据")
            record = {"finding_id": finding_id, "target_version": target_version,
                      "verdict": verdict, "reason": reason,
                      "preconditions_matched": matched,
                      "probe_attempt_id": probe_id, "control_attempt_id": control_id,
                      "probe_observed": value.get("probe_observed"),
                      "control_observed": value.get("control_observed"),
                      "evidence_refs": list(dict.fromkeys(refs)), "worker": worker}
            history = self.list_retests(finding_id)
            if history and all(history[-1].get(key) == val for key, val in record.items()):
                return history[-1], False
            record.update({"id": "rt" + secrets.token_hex(12), "recorded_at": utc_now(),
                           "sequence": time.time_ns()})
            _write(self.retests / (record["id"] + ".json"), record)
            self._event("finding_retested", {"finding_id": finding_id, "retest_id": record["id"],
                                             "verdict": verdict, "target_version": target_version})
            return record, True

    def report(self) -> str:
        with self.store.locked():
            return self._report_locked()

    def _report_locked(self) -> str:
        status = self.status()
        policy, ref = self.load_policy()
        attempts = self.list_attempts()
        candidates = self.list_candidates()
        lines = [f"# {status['engagement']} 阶段性渗透测试报告", "",
                 f"生成时间：{utc_now()}", "",
                 f"项目状态：{display_label(status['policy_state'])}；策略 SHA-256：{ref['sha256']}", "",
                 f"授权目标：{', '.join(t['id'] for t in policy['targets'])}", "",
                 f"测试用例：{status['cases']}；执行尝试：{len(attempts)}；候选：{len(candidates)}；已确认漏洞：{status['findings']}", "",
                 "证据等级 L1–L4 衡量验证进度，不代表严重程度；仅本地复现单独标注。", "",
                 "## 产品画像与威胁边界", ""]
        if self.profile.exists():
            for claim in _read(self.profile)["claims"]:
                lines.append(f"- 画像：{claim['statement']}（{display_label(claim['source_type'])}；"
                             f"来源 {claim['source']}；{claim['observed_at']}；"
                             f"置信度 {display_label(claim['confidence'])}）")
        else:
            lines.append("- 产品画像尚未记录。")
        if self.threat.exists():
            threat = _read(self.threat)
            lines.append(f"- 主体：{len(threat['principals'])}；数据流：{len(threat['data_flows'])}。")
            for boundary in threat["boundaries"]:
                lines.append(f"- 边界 {boundary['id']}：{boundary['from']} → {boundary['to']}；"
                             f"资产 {boundary['asset_id']}；不变量 {boundary['invariant']}")
        else:
            lines.append("- 威胁边界尚未记录。")
        lines.extend(["", "## 已确认漏洞", ""])
        findings = [_read(p) for p in sorted(self.findings.glob("*.json"))]
        if not findings:
            lines.append("暂无已确认漏洞。")
        for finding in findings:
            level = finding["evidence_level"] or "未达线上 L1–L4（仅本地复现）"
            source_spec = self.get_case(finding["source_case_id"])["spec"]
            lines.extend([f"### {finding['id']}", "",
                          f"资产：{source_spec['asset_id']}；目标版本：{source_spec['target_version']}", "",
                          f"入口：{display_label(finding['entry_class'])}；边界：{finding['boundary_id']}；"
                          f"证据等级：{level}；严重程度：{display_label(finding.get('assessed_severity', 'unrated'))}", "",
                          f"原权限：{finding['required_capability']}；新增能力：{finding['gained_capability']}", "",
                          f"影响类型：{display_label(finding.get('impact_type', 'unrated'))}；验证环境：{display_label(finding.get('verified_environment', 'unknown'))}；"
                          f"最后一跳：{'已验证' if finding.get('last_hop_verified') else '仅本地/未在线上验证'}", "",
                          f"验证理由：{finding['reason']}", "",
                          f"来源观察：{finding.get('source_observed') or '见来源尝试'}；"
                          f"独立复核观察：{finding.get('verification_observed') or '见独立复现尝试'}", "",
                          f"复现摘要：{finding.get('reproduction_summary') or '见来源与复现尝试'}", "",
                          f"根因：{finding.get('root_cause') or '待分析'}", "",
                          f"修复建议：{finding.get('remediation') or '待分析'}", "",
                          f"严重度依据：{finding.get('severity_reason') or '尚未评定'}", "",
                          f"来源尝试：{finding.get('source_attempt_id')}；独立复现：{finding.get('verification_attempt_id')}", "",
                          f"证据：{', '.join(finding['evidence_refs'])}", ""])
            for step in finding.get("exploit_steps", []):
                lines.append(f"- 利用步骤：{step['description']}（尝试 {step['attempt_id']}）")
            if finding.get("exploit_steps"):
                lines.append("")
            from research_delivery import list_exploits
            exploit_records = list_exploits(self, finding["id"])
            if exploit_records:
                latest_exploit = exploit_records[-1]
                lines.append(f"- EXP：{latest_exploit['filename']}；SHA-256 {latest_exploit['artifact_ref']}；"
                             f"重复成功尝试 {', '.join(latest_exploit['validation_attempt_ids'])}；"
                             f"适用版本 {latest_exploit['target_version']}。")
            else:
                lines.append("- EXP：尚未登记重复运行验证，当前报告不是最终交付包。")
            lines.append("")
        lines.extend(["## 待确认与驳回候选", ""])
        pending = [c for c in candidates if c.get("state") != "confirmed"]
        if not pending:
            lines.append("无。")
        for candidate in pending:
            lines.extend([f"- {candidate['id']}：{display_label(candidate['state'])}；边界 {candidate['boundary_id']}；"
                          f"观察 {candidate['observed']}；复核 {candidate.get('review_reason', '待复核')}"])
        lines.extend(["", "## 失败、中断与策略阻止", ""])
        failures = [a for a in attempts if a["execution_status"] in
                    ("tool_error", "blocked_by_policy", "interrupted") or
                    a.get("security_result") == "negative"]
        if not failures:
            lines.append("无。")
        for attempt in failures:
            result = attempt.get("security_result") or attempt["execution_status"]
            lines.extend([f"- {attempt['id']}：{display_label(result)}；用例 {attempt['case_id']}；"
                          f"工作者 {attempt['worker']}；原因 {attempt.get('error') or attempt.get('observed') or '未记录'}"])
        lines.extend(["", "## 二进制崩溃样本", ""])
        crashes = [_read(path) for path in sorted((self.root / "crashes").glob("*.json"))]
        if not crashes:
            lines.append("无。")
        for crash in crashes:
            latest_triage = (crash.get("triage_history") or [None])[-1]
            lines.append(f"- {crash['id']}：资产 {crash['asset_id']}；"
                         f"版本 {crash['target_version']}；信号 {crash['signal']}；"
                         f"出现 {len(crash['occurrences'])} 次；状态 {display_label(crash['state'])}。"
                         f"研判 {latest_triage['reason'] if latest_triage else '待研判'}。"
                         "崩溃记录不等于已确认漏洞。")
        lines.extend(["", "## 账本汇总", "",
                      json.dumps({display_label(key): count for key, count in status["case_results"].items()},
                                 ensure_ascii=False, sort_keys=True), ""])
        return "\n".join(lines) + "\n"
