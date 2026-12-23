"""Durable research records for sapper's pentest mode.

This module uses the existing Store lock and one-JSON-file-per-record layout.
It does not execute target actions or treat a project config as proof of
authorization. The existing shell-capable worker runtime remains available.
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


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read(path: Path) -> dict:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ResearchError(f"cannot read {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise ResearchError(f"expected JSON object at {path}")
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
        raise ResearchError(f"{key} must be a non-empty string")
    return value.strip()


def _id(value: str, kind: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ResearchError(f"invalid {kind} id")
    return value


def _iso(text: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ResearchError(f"invalid ISO timestamp {text!r}") from exc
    if parsed.tzinfo is None:
        raise ResearchError(f"timestamp needs timezone: {text!r}")
    return parsed


def validate_policy(policy: dict) -> dict:
    if not isinstance(policy, dict) or policy.get("mode") != "pentest":
        raise ResearchError("policy mode must be 'pentest'")
    _id(_required_text(policy, "id"), "engagement")
    if "authorization_ref" in policy:
        _required_text(policy, "authorization_ref")
    targets = policy.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ResearchError("policy needs at least one target")
    seen = set()
    for target in targets:
        if not isinstance(target, dict):
            raise ResearchError("target must be an object")
        target_id = _id(_required_text(target, "id"), "target")
        if target_id in seen:
            raise ResearchError(f"duplicate target id {target_id}")
        seen.add(target_id)
        kind = target.get("type", "web")
        if kind == "web":
            if target.get("scheme") not in ("http", "https"):
                raise ResearchError(f"web target {target_id} needs http/https scheme")
            host = _required_text(target, "host")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) or ".." in host:
                raise ResearchError(f"web target {target_id} needs an exact host")
            ports = target.get("ports")
            if not isinstance(ports, list) or not ports or any(
                not isinstance(p, int) or isinstance(p, bool) or p < 1 or p > 65535 for p in ports
            ):
                raise ResearchError(f"web target {target_id} needs valid ports")
            paths = target.get("excluded_paths", [])
            if not isinstance(paths, list) or any(
                not isinstance(p, str) or not p.startswith("/") for p in paths
            ):
                raise ResearchError(f"web target {target_id} has invalid excluded_paths")
            allowed_ips = target.get("allowed_ips", [])
            if not isinstance(allowed_ips, list) or any(not isinstance(p, str) for p in allowed_ips):
                raise ResearchError(f"web target {target_id} has invalid allowed_ips")
            for network in allowed_ips:
                try:
                    ipaddress.ip_network(network, strict=False)
                except ValueError as exc:
                    raise ResearchError(f"web target {target_id} has invalid allowed_ips: {exc}") from exc
        elif kind == "binary":
            digest = _required_text(target, "sha256").lower()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ResearchError(f"binary target {target_id} needs sha256")
        else:
            raise ResearchError(f"unknown target type {kind!r}")
    window = policy.get("window")
    if window is not None:
        if not isinstance(window, dict):
            raise ResearchError("window must be an object")
        start = _iso(_required_text(window, "start"))
        end = _iso(_required_text(window, "end"))
        if end <= start:
            raise ResearchError("window end must follow start")
    actions = policy.get("allowed_actions", [])
    if not isinstance(actions, list) or any(a not in ALLOWED_ACTIONS for a in actions):
        raise ResearchError("allowed_actions contains an unknown action")
    excluded = policy.get("excluded_hosts", [])
    if not isinstance(excluded, list) or any(
            not isinstance(h, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", h)
            for h in excluded):
        raise ResearchError("excluded_hosts must be an array of hostnames")
    grants = policy.get("action_grants", [])
    if not isinstance(grants, list):
        raise ResearchError("action_grants must be an array")
    grant_ids = set()
    for grant in grants:
        if not isinstance(grant, dict):
            raise ResearchError("action grant must be an object")
        grant_id = _id(_required_text(grant, "id"), "action grant")
        if grant_id in grant_ids:
            raise ResearchError("duplicate action grant id")
        grant_ids.add(grant_id)
        if grant.get("action_class") not in ("test_account_write", "live_exploit"):
            raise ResearchError("action grant has invalid action_class")
        if actions and grant["action_class"] not in actions:
            raise ResearchError("action grant class must be in allowed_actions")
        if grant.get("asset_id") not in seen:
            raise ResearchError("action grant asset is outside targets")
        if not isinstance(grant.get("max_requests"), int) or isinstance(grant["max_requests"], bool) or grant["max_requests"] < 1:
            raise ResearchError("action grant needs positive max_requests")
        _iso(_required_text(grant, "expires_at"))
    limits = policy.get("limits", {})
    if not isinstance(limits, dict):
        raise ResearchError("limits must be an object")
    rps = limits.get("requests_per_second", 1)
    parallel = limits.get("concurrent_requests", 1)
    if not isinstance(rps, (int, float)) or isinstance(rps, bool) or rps <= 0 or rps > 100:
        raise ResearchError("requests_per_second must be between 0 and 100")
    if not isinstance(parallel, int) or isinstance(parallel, bool) or parallel < 1 or parallel > 32:
        raise ResearchError("concurrent_requests must be between 1 and 32")
    return policy


def policy_state(policy: dict, when: datetime | None = None) -> str:
    window = policy.get("window")
    if not window:
        return "running"
    when = when or datetime.now(timezone.utc)
    return "running" if _iso(window["start"]) <= when < _iso(window["end"]) else "policy_paused"


def case_fingerprint(spec: dict) -> str:
    if not isinstance(spec, dict):
        raise ResearchError("case must be an object")
    canonical = {}
    for key in CASE_FIELDS:
        value = spec.get(key)
        if key in ("preconditions", "trigger_credentials"):
            if not isinstance(value, list) or any(not isinstance(v, str) or not v.strip() for v in value):
                raise ResearchError(f"{key} must be an array of non-empty strings")
            canonical[key] = sorted(set(v.strip() for v in value))
        else:
            canonical[key] = _required_text(spec, key)
    if canonical["entry_class"] not in ENTRY_CLASSES:
        raise ResearchError("entry_class must be preauth, postauth or local_only")
    if canonical["entry_class"] == "preauth" and canonical["principal"] != "unauthenticated":
        raise ResearchError("preauth case must use unauthenticated principal")
    if canonical["entry_class"] == "preauth" and canonical["trigger_credentials"]:
        raise ResearchError("preauth case cannot require any trigger credentials, including SSH")
    if canonical["entry_class"] == "postauth" and not canonical["trigger_credentials"]:
        raise ResearchError("postauth case needs trigger credential references")
    if canonical["entry_class"] == "local_only" and canonical["trigger_location"] != "local":
        raise ResearchError("local_only case must have local trigger_location")
    if canonical["entry_class"] != "local_only" and canonical["trigger_location"] != "remote":
        raise ResearchError("remote case must have remote trigger_location")
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def score_triage(triage: dict) -> int:
    if not isinstance(triage, dict):
        raise ResearchError("triage must be an object")
    _required_text(triage, "reason")
    for key in ("asset_value", "boundary_impact", "reachability", "confidence", "test_cost"):
        value = triage.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 5:
            raise ResearchError(f"triage {key} must be an integer 1..5")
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
            raise ResearchError("policy must live outside the agent-writable graph")
        try:
            raw = path.read_bytes()
            policy = validate_policy(json.loads(raw))
        except (OSError, ValueError, UnicodeError) as exc:
            raise ResearchError(f"cannot read policy: {exc}") from exc
        digest = hashlib.sha256(raw).hexdigest()
        with self.store.locked():
            if self.policy_ref.exists():
                raise ResearchError("engagement already initialized")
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
            raise ResearchError(f"policy unavailable: {exc}") from exc
        digest = hashlib.sha256(raw).hexdigest()
        if digest != ref.get("sha256"):
            raise ResearchError("project config changed; run research policy-refresh")
        try:
            policy = json.loads(raw)
        except ValueError as exc:
            raise ResearchError(f"invalid policy JSON: {exc}") from exc
        return validate_policy(policy), ref

    def refresh_policy(self) -> dict:
        """Accept an updated project configuration at the original path.

        Records a config version transition at the original path.
        """
        with self.store.locked():
            ref = _read(self.policy_ref)
            path = Path(_required_text(ref, "path"))
            if self.root.resolve() in path.resolve().parents:
                raise ResearchError("policy path moved into the agent-writable graph")
            try:
                raw = path.read_bytes()
                policy = validate_policy(json.loads(raw))
            except (OSError, ValueError, UnicodeError) as exc:
                raise ResearchError(f"cannot read refreshed policy: {exc}") from exc
            if policy["id"] != ref["id"]:
                raise ResearchError("refreshed policy must keep the engagement id")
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
        return {"engagement": policy["id"], "policy_sha256": ref["sha256"],
                "policy_state": policy_state(policy), "cases": len(cases),
                "case_results": counts, "candidates": len(candidates),
                "findings": len(list(self.findings.glob("*.json"))),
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

    def set_profile(self, value: dict) -> dict:
        if not isinstance(value, dict) or not isinstance(value.get("claims"), list):
            raise ResearchError("profile needs a claims array")
        for claim in value["claims"]:
            if not isinstance(claim, dict):
                raise ResearchError("each profile claim must be an object")
            _required_text(claim, "statement")
            _required_text(claim, "source")
            _iso(_required_text(claim, "observed_at"))
            if claim.get("confidence") not in ("low", "medium", "high"):
                raise ResearchError("profile claim needs low/medium/high confidence")
            if claim.get("source_type") not in ("public_document", "authorized_document",
                                                "blackbox_observation", "inference"):
                raise ResearchError("profile claim needs a valid source_type")
        with self.store.locked():
            _write(self.profile, value)
            self._event("profile_updated", {"claims": len(value["claims"])})
        return value

    def set_threat(self, value: dict) -> dict:
        if not isinstance(value, dict) or not isinstance(value.get("boundaries"), list):
            raise ResearchError("threat model needs a boundaries array")
        if not isinstance(value.get("principals"), list) or not value["principals"]:
            raise ResearchError("threat model needs a non-empty principals array")
        if not isinstance(value.get("data_flows"), list) or not value["data_flows"]:
            raise ResearchError("threat model needs a non-empty data_flows array")
        seen = set()
        policy, _ = self.load_policy()
        target_ids = {target["id"] for target in policy["targets"]}
        principal_ids = set()
        for principal in value["principals"]:
            if not isinstance(principal, dict):
                raise ResearchError("each principal must be an object")
            principal_id = _id(_required_text(principal, "id"), "principal")
            _required_text(principal, "capability")
            _required_text(principal, "scope")
            if principal_id in principal_ids:
                raise ResearchError("duplicate principal id")
            principal_ids.add(principal_id)
        for boundary in value["boundaries"]:
            if not isinstance(boundary, dict):
                raise ResearchError("each boundary must be an object")
            bid = _id(_required_text(boundary, "id"), "boundary")
            _required_text(boundary, "from")
            _required_text(boundary, "to")
            _required_text(boundary, "invariant")
            _required_text(boundary, "operation")
            if _required_text(boundary, "asset_id") not in target_ids:
                raise ResearchError("threat boundary asset is outside targets")
            if bid in seen:
                raise ResearchError(f"duplicate boundary {bid}")
            seen.add(bid)
        flow_ids = set()
        for flow in value["data_flows"]:
            if not isinstance(flow, dict):
                raise ResearchError("each data flow must be an object")
            flow_id = _id(_required_text(flow, "id"), "data flow")
            if flow_id in flow_ids:
                raise ResearchError("duplicate data flow id")
            flow_ids.add(flow_id)
            if _required_text(flow, "asset_id") not in target_ids:
                raise ResearchError("data flow asset is outside targets")
            for key in ("from", "to", "data"):
                _required_text(flow, key)
            if flow.get("boundary_id") not in seen:
                raise ResearchError("data flow needs an existing boundary_id")
        with self.store.locked():
            _write(self.threat, value)
            self._event("threat_model_updated", {"boundaries": len(seen),
                                                "principals": len(principal_ids),
                                                "data_flows": len(flow_ids)})
        return value

    def _case_path(self, fingerprint: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ResearchError("invalid case fingerprint")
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
            raise ResearchError("asset_id is outside engagement targets")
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
            raise ResearchError("offline must be a boolean")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or lease_seconds < 1:
            raise ResearchError("lease_seconds must be positive")
        policy, ref = self.load_policy()
        case = self.get_case(fingerprint)
        target = next((t for t in policy["targets"] if t["id"] == case["spec"]["asset_id"]), None)
        if target is None:
            raise ResearchError("case target was removed from the current policy")
        offline_binary = (case["spec"]["entry_class"] == "local_only" and target and
                          target.get("type") == "binary")
        if policy_state(policy) != "running" and not offline_binary and not offline:
            with self.store.locked():
                self._event("blocked_by_policy", {"fingerprint": fingerprint, "worker": worker})
            raise ResearchError("engagement is outside its authorized window")
        with self.store.locked():
            case = self.get_case(fingerprint)
            if any(_read(path).get("source_case_id") == fingerprint
                   for path in self.findings.glob("*.json")):
                raise ResearchError("confirmed case already has a finding; a changed version needs a new case")
            lease = case.get("lease")
            if lease and lease.get("expires_at", 0) > time.time():
                self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                              "reason": "already claimed"})
                raise ResearchError("case already claimed")
            if lease:
                old_id = lease["attempt_id"]
                old_path = self.attempts / (old_id + ".json")
                old = _read(old_path)
                if old.get("execution_status") == "running":
                    old.update({"execution_status": "interrupted", "finished_at": utc_now(),
                                "error": "lease expired; reconcile target side effects before retry"})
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
                                              "reason": "completed result"})
                raise ResearchError("completed case already has a result; changed conditions need a new case")
            if case.get("last_result") == "suspected_vulnerability":
                previous = _read(self.attempts / (case["last_attempt"] + ".json"))
                if retry_reason != "independent_validation" or previous["worker"] == worker:
                    self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                                  "reason": "independent validation required"})
                    raise ResearchError("suspected case may only be repeated by another worker for independent_validation")
            if case.get("last_attempt") and not retry_reason:
                self._event("dedup_skipped", {"fingerprint": fingerprint, "worker": worker,
                                              "reason": "retry needs a reason"})
                raise ResearchError("repeat test needs --reason")
            attempt_id = "a" + secrets.token_hex(12)
            attempt = {"id": attempt_id, "case_id": fingerprint, "worker": worker,
                       "started_at": utc_now(), "finished_at": None,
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
            raise ResearchError("result must be an object")
        execution = result.get("execution_status")
        security = result.get("security_result")
        if execution not in EXECUTION_STATUSES:
            raise ResearchError("invalid execution_status")
        if execution == "completed" and security not in SECURITY_RESULTS:
            raise ResearchError("completed attempt needs security_result")
        if execution != "completed" and security is not None:
            raise ResearchError("unfinished attempt cannot claim a security result")
        refs = result.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(v, str) for v in refs):
            raise ResearchError("evidence_refs must be an array of strings")
        if security == "suspected_vulnerability" and not refs:
            raise ResearchError("suspected vulnerability needs evidence_refs")
        self.check_refs(refs)
        with self.store.locked():
            path = self.attempts / (attempt_id + ".json")
            attempt = _read(path)
            if attempt["worker"] != worker:
                raise ResearchError("attempt belongs to another worker")
            if attempt["execution_status"] != "running":
                raise ResearchError("attempt already finished")
            case = self.get_case(attempt["case_id"])
            if (case.get("lease") or {}).get("attempt_id") != attempt_id:
                raise ResearchError("attempt lease is not current")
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
        """Classify an inconclusive completed attempt after inspecting its evidence."""
        _id(attempt_id, "attempt")
        _required_text({"worker": worker}, "worker")
        if not isinstance(assessment, dict):
            raise ResearchError("assessment must be an object")
        security = assessment.get("security_result")
        if security not in ("negative", "suspected_vulnerability"):
            raise ResearchError("assessment needs negative or suspected_vulnerability")
        observed = _required_text(assessment, "observed")
        reason = _required_text(assessment, "reason")
        refs = assessment.get("evidence_refs", [])
        if not isinstance(refs, list) or any(not isinstance(v, str) for v in refs):
            raise ResearchError("evidence_refs must be an array of strings")
        self.check_refs(refs)
        with self.store.locked():
            path = self.attempts / (attempt_id + ".json")
            attempt = _read(path)
            if attempt["worker"] != worker or attempt["execution_status"] != "completed":
                raise ResearchError("assessment needs the worker's completed attempt")
            if attempt["security_result"] != "inconclusive":
                raise ResearchError("attempt already has a conclusive security result")
            case = self.get_case(attempt["case_id"])
            if case.get("last_attempt") != attempt_id or case.get("lease"):
                raise ResearchError("assessment needs the latest unclaimed case attempt")
            combined_refs = list(dict.fromkeys(attempt["evidence_refs"] + refs))
            if security == "suspected_vulnerability" and not combined_refs:
                raise ResearchError("suspected vulnerability needs evidence_refs")
            attempt.update({"security_result": security, "observed": observed,
                            "evidence_refs": combined_refs, "assessment_reason": reason,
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
            raise ResearchError("lease_seconds must be positive")
        with self.store.locked():
            attempt = _read(self.attempts / (attempt_id + ".json"))
            if attempt.get("worker") != worker or attempt.get("execution_status") != "running":
                raise ResearchError("attempt is not running for this worker")
            case = self.get_case(attempt["case_id"])
            lease = case.get("lease")
            if not lease or lease.get("attempt_id") != attempt_id:
                raise ResearchError("attempt lease is not current")
            if lease["expires_at"] <= time.time():
                raise ResearchError("lease expired; reconcile before continuing")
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
                                    "error": "lease expired; reconcile target side effects before retry"})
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
                                "error": "orphaned running attempt; check target side effects before retry"})
                _write(path, attempt)
                self._event("attempt_interrupted", {"attempt_id": attempt["id"],
                                                    "case_id": attempt["case_id"],
                                                    "reason": "orphaned"})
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
            raise ResearchError(f"cannot read artifact: {exc}") from exc
        return self.save_artifact_bytes(data, redacted)

    def save_artifact_bytes(self, data: bytes, redacted: bool) -> dict:
        if not redacted:
            raise ResearchError("artifact must be reviewed and marked redacted")
        if len(data) > 10_000_000:
            raise ResearchError("artifact exceeds 10 MB; split or summarize it")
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
                raise ResearchError("evidence ref must be a sha256 digest")
            path = self.artifacts / ref
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise ResearchError(f"evidence {ref} is unavailable: {exc}") from exc
            if hashlib.sha256(data).hexdigest() != ref:
                raise ResearchError(f"evidence {ref} has changed")

    def add_candidate(self, value: dict, creator: str) -> dict:
        if not isinstance(value, dict):
            raise ResearchError("candidate must be an object")
        case_id = _required_text(value, "source_case_id")
        case = self.get_case(case_id)
        attempt_id = _id(_required_text(value, "source_attempt_id"), "attempt")
        attempt = _read(self.attempts / (attempt_id + ".json"))
        if (attempt.get("case_id") != case_id or attempt.get("worker") != creator or
                attempt.get("execution_status") != "completed" or
                attempt.get("security_result") != "suspected_vulnerability"):
            raise ResearchError("candidate needs a completed suspected source attempt by its creator")
        entry = _required_text(value, "entry_class")
        if entry not in ENTRY_CLASSES:
            raise ResearchError("invalid entry_class")
        if entry != case["spec"]["entry_class"] or value.get("boundary_id") != case["spec"]["boundary_id"]:
            raise ResearchError("candidate entry and boundary must match its source case")
        for key in ("boundary_id", "required_capability", "gained_capability",
                    "hypothesis", "observed"):
            _required_text(value, key)
        refs = value.get("evidence_refs")
        if not isinstance(refs, list) or not refs:
            raise ResearchError("candidate needs evidence_refs")
        self.check_refs(refs)
        if not set(refs).intersection(attempt.get("evidence_refs", [])):
            raise ResearchError("candidate evidence must include source attempt evidence")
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
            raise ResearchError("review must be an object")
        decision = review.get("decision")
        if decision not in ("confirmed", "rejected", "needs_evidence"):
            raise ResearchError("invalid review decision")
        _required_text(review, "reason")
        with self.store.locked():
            path = self.candidates / (candidate_id + ".json")
            candidate = _read(path)
            if candidate["creator"] == reviewer:
                raise ResearchError("reviewer must differ from candidate creator")
            if candidate["state"] in ("confirmed", "rejected"):
                raise ResearchError("candidate already reviewed")
            if decision == "confirmed":
                if review.get("boundary_crossed") is not True:
                    raise ResearchError("confirmed finding needs boundary_crossed=true")
                if review.get("expected_denial") is not True or review.get("observed_allow") is not True:
                    raise ResearchError("confirmed finding needs expected denial and observed allow")
                if not self.threat.exists():
                    raise ResearchError("confirmed finding needs a threat model")
                source_case = self.get_case(candidate["source_case_id"])
                boundary = next((b for b in _read(self.threat)["boundaries"]
                                 if b["id"] == candidate["boundary_id"]), None)
                if not boundary or boundary["asset_id"] != source_case["spec"]["asset_id"]:
                    raise ResearchError("candidate boundary is absent from the threat model")
                level = review.get("evidence_level")
                if level not in EVIDENCE_LEVELS and not (candidate["entry_class"] == "local_only" and level is None):
                    raise ResearchError("invalid evidence_level")
                if candidate["entry_class"] != "local_only" and level not in ("L3", "L4"):
                    raise ResearchError("remote finding needs online end-to-end L3/L4 proof")
                if candidate["entry_class"] == "local_only" and review.get("local_proof") is not True:
                    raise ResearchError("local finding needs local_proof=true")
                if candidate["entry_class"] == "local_only" and level in ("L2", "L3", "L4"):
                    raise ResearchError("local-only proof cannot claim online L2/L3/L4")
                environment = review.get("verified_environment")
                expected_environment = "local" if candidate["entry_class"] == "local_only" else "target"
                if environment != expected_environment:
                    raise ResearchError(f"verified_environment must be {expected_environment!r}")
                if candidate["entry_class"] != "local_only" and review.get("last_hop_verified") is not True:
                    raise ResearchError("remote finding needs last_hop_verified=true")
                impact_type = review.get("impact_type")
                if impact_type not in ("unauthorized_read", "unauthorized_write", "privilege_escalation",
                                       "arbitrary_command_execution", "complete_control"):
                    raise ResearchError("confirmed finding needs a valid impact_type")
                if level == "L4" and impact_type not in ("arbitrary_command_execution", "complete_control"):
                    raise ResearchError("L4 requires arbitrary command execution or complete control")
                severity = review.get("assessed_severity", "unrated")
                if severity not in ("unrated", "low", "medium", "high", "critical"):
                    raise ResearchError("invalid assessed_severity")
                if severity != "unrated":
                    _required_text(review, "severity_reason")
                for field in ("root_cause", "remediation", "reproduction_summary"):
                    if field in review:
                        _required_text(review, field)
                exploit_steps = review.get("exploit_steps", [])
                if not isinstance(exploit_steps, list):
                    raise ResearchError("exploit_steps must be an array")
                for step in exploit_steps:
                    if not isinstance(step, dict):
                        raise ResearchError("each exploit step must be an object")
                    _required_text(step, "description")
                    step_attempt = _id(_required_text(step, "attempt_id"), "attempt")
                    step_record = _read(self.attempts / (step_attempt + ".json"))
                    if step_record["execution_status"] != "completed":
                        raise ResearchError("confirmed exploit steps need completed attempts")
                verification_id = _id(_required_text(review, "verification_attempt_id"), "attempt")
                verification = _read(self.attempts / (verification_id + ".json"))
                if (verification_id == candidate["source_attempt_id"] or
                        verification.get("case_id") != candidate["source_case_id"] or
                        verification.get("worker") != reviewer or
                        verification.get("execution_status") != "completed" or
                        verification.get("security_result") != "suspected_vulnerability"):
                    raise ResearchError("confirmed finding needs a separate suspected verification attempt by reviewer")
                refs = review.get("evidence_refs")
                if not isinstance(refs, list) or not refs:
                    raise ResearchError("confirmed finding needs independent evidence_refs")
                self.check_refs(refs)
                if not set(refs).intersection(verification.get("evidence_refs", [])):
                    raise ResearchError("review evidence must include verification attempt evidence")
                source_attempt = _read(self.attempts / (candidate["source_attempt_id"] + ".json"))
                if not set(verification["evidence_refs"]).difference(source_attempt["evidence_refs"]):
                    raise ResearchError("independent verification needs at least one new evidence artifact")
                fid = "v" + secrets.token_hex(10)
                finding = {"id": fid, "candidate_id": candidate_id,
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
                           "exploit_steps": exploit_steps,
                           "reason": review["reason"], "reviewer": reviewer,
                           "confirmed_at": utc_now()}
                _write(self.findings / (fid + ".json"), finding)
                candidate["finding_id"] = fid
            candidate["state"] = decision
            candidate["reviewer"] = reviewer
            candidate["review_reason"] = review["reason"]
            _write(path, candidate)
            self._event("candidate_reviewed", {"candidate_id": candidate_id,
                                               "decision": decision, "reviewer": reviewer})
            return candidate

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
                 f"项目状态：{status['policy_state']}；策略 SHA-256：{ref['sha256']}", "",
                 f"授权目标：{', '.join(t['id'] for t in policy['targets'])}", "",
                 f"测试用例：{status['cases']}；执行尝试：{len(attempts)}；候选：{len(candidates)}；已确认漏洞：{status['findings']}", "",
                 "证据等级 L1–L4 衡量验证进度，不代表严重程度；仅本地复现单独标注。", "",
                 "## 产品画像与威胁边界", ""]
        if self.profile.exists():
            for claim in _read(self.profile)["claims"]:
                lines.append(f"- 画像：{claim['statement']}（{claim['source_type']}；"
                             f"来源 {claim['source']}；{claim['observed_at']}；"
                             f"置信度 {claim['confidence']}）")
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
            lines.extend([f"### {finding['id']}", "",
                          f"入口：{finding['entry_class']}；边界：{finding['boundary_id']}；"
                          f"证据等级：{level}；严重程度：{finding.get('assessed_severity', 'unrated')}", "",
                          f"原权限：{finding['required_capability']}；新增能力：{finding['gained_capability']}", "",
                          f"影响类型：{finding.get('impact_type', 'unrated')}；验证环境：{finding.get('verified_environment', 'unknown')}；"
                          f"最后一跳：{'已验证' if finding.get('last_hop_verified') else '仅本地/未在线上验证'}", "",
                          f"验证理由：{finding['reason']}", "",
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
        lines.extend(["## 待确认与驳回候选", ""])
        pending = [c for c in candidates if c.get("state") != "confirmed"]
        if not pending:
            lines.append("无。")
        for candidate in pending:
            lines.extend([f"- {candidate['id']}：{candidate['state']}；边界 {candidate['boundary_id']}；"
                          f"观察 {candidate['observed']}；复核 {candidate.get('review_reason', '待复核')}"])
        lines.extend(["", "## 失败、中断与策略阻止", ""])
        failures = [a for a in attempts if a["execution_status"] in
                    ("tool_error", "blocked_by_policy", "interrupted") or
                    a.get("security_result") == "negative"]
        if not failures:
            lines.append("无。")
        for attempt in failures:
            result = attempt.get("security_result") or attempt["execution_status"]
            lines.extend([f"- {attempt['id']}：{result}；用例 {attempt['case_id']}；"
                          f"工作者 {attempt['worker']}；原因 {attempt.get('error') or attempt.get('observed') or '未记录'}"])
        lines.extend(["", "## 二进制崩溃样本", ""])
        crashes = [_read(path) for path in sorted((self.root / "crashes").glob("*.json"))]
        if not crashes:
            lines.append("无。")
        for crash in crashes:
            latest_triage = (crash.get("triage_history") or [None])[-1]
            lines.append(f"- {crash['id']}：资产 {crash['asset_id']}；"
                         f"版本 {crash['target_version']}；信号 {crash['signal']}；"
                         f"出现 {len(crash['occurrences'])} 次；状态 {crash['state']}。"
                         f"研判 {latest_triage['reason'] if latest_triage else '待研判'}。"
                         "崩溃记录不等于已确认漏洞。")
        lines.extend(["", "## 账本汇总", "",
                      json.dumps(status["case_results"], ensure_ascii=False, sort_keys=True), ""])
        return "\n".join(lines) + "\n"
