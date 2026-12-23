"""Deduplicated crash corpus records for binary research cases."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from pathlib import Path

from research import ResearchError, ResearchStore, _id, _read, _required_text, _write, utc_now


def record_crash(rs: ResearchStore, value: dict, worker: str) -> dict:
    if not isinstance(value, dict):
        raise ResearchError("crash input must be an object")
    _required_text({"worker": worker}, "worker")
    case_id = _required_text(value, "case_id")
    case = rs.get_case(case_id)
    policy, _ = rs.load_policy()
    target = next((t for t in policy["targets"] if t["id"] == case["spec"]["asset_id"]), None)
    if not target or target.get("type") != "binary":
        raise ResearchError("crash case must reference a configured binary target")
    sample = Path(_required_text(value, "input_path"))
    try:
        if sample.stat().st_size > 10_000_000:
            raise ResearchError("crash input exceeds 10 MB")
        data = sample.read_bytes()
    except OSError as exc:
        raise ResearchError(f"cannot read crash input: {exc}") from exc
    if len(data) > 10_000_000:
        raise ResearchError("crash input exceeds 10 MB")
    signal = _required_text(value, "signal").upper()
    signature = re.sub(r"0x[0-9a-fA-F]+", "0xADDR",
                       _required_text(value, "stack_signature")).lower()
    environment = _required_text(value, "repro_environment")
    reproducible = value.get("reproducible")
    if not isinstance(reproducible, bool):
        raise ResearchError("reproducible must be a boolean")
    source_attempt_id = value.get("source_attempt_id")
    if source_attempt_id is not None:
        _id(source_attempt_id, "attempt")
        attempt = _read(rs.attempts / (source_attempt_id + ".json"))
        if attempt["case_id"] != case_id:
            raise ResearchError("source attempt belongs to another case")
    key = {"asset_id": target["id"], "binary_sha256": target["sha256"].lower(),
           "target_version": case["spec"]["target_version"],
           "signal": signal, "stack_signature": signature}
    fingerprint = hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()
    input_hash = hashlib.sha256(data).hexdigest()
    if value.get("redacted_input") is True:
        input_ref = rs.save_artifact_bytes(data, True)["sha256"]
    else:
        input_ref = None
    occurrence = {"id": "o" + secrets.token_hex(10), "at": utc_now(),
                  "worker": worker, "case_id": case_id,
                  "source_attempt_id": source_attempt_id,
                  "input_sha256": input_hash, "input_bytes": len(data),
                  "input_ref": input_ref, "reproducible": reproducible,
                  "repro_environment": environment,
                  "observed": value.get("observed")}
    crashes = rs.root / "crashes"
    path = crashes / (fingerprint + ".json")
    with rs.store.locked():
        if path.exists():
            group = _read(path)
            created = False
        else:
            group = {"id": fingerprint, **key, "state": "untriaged",
                     "created_at": utc_now(), "occurrences": []}
            created = True
        group["occurrences"].append(occurrence)
        group["updated_at"] = utc_now()
        _write(path, group)
        rs._event("crash_recorded", {"crash_id": fingerprint,
                                     "occurrence_id": occurrence["id"],
                                     "created": created, "case_id": case_id})
    return {"crash_id": fingerprint, "new_group": created,
            "occurrences": len(group["occurrences"]), "input_sha256": input_hash,
            "input_ref": input_ref}


def list_crashes(rs: ResearchStore) -> list[dict]:
    return [_read(path) for path in sorted((rs.root / "crashes").glob("*.json"))]


def triage_crash(rs: ResearchStore, crash_id: str, value: dict, worker: str) -> dict:
    if not isinstance(crash_id, str) or not re.fullmatch(r"[0-9a-f]{64}", crash_id):
        raise ResearchError("invalid crash group id")
    if not isinstance(value, dict):
        raise ResearchError("crash triage must be an object")
    _required_text({"worker": worker}, "worker")
    state = value.get("state")
    if state not in ("needs_reproduction", "non_security", "security_relevant",
                     "potentially_exploitable"):
        raise ResearchError("invalid crash triage state")
    reason = _required_text(value, "reason")
    refs = value.get("evidence_refs", [])
    if not isinstance(refs, list) or any(not isinstance(ref, str) for ref in refs):
        raise ResearchError("evidence_refs must be an array of strings")
    rs.check_refs(refs)
    with rs.store.locked():
        path = rs.root / "crashes" / (crash_id + ".json")
        group = _read(path)
        entry = {"at": utc_now(), "worker": worker, "state": state,
                 "reason": reason, "evidence_refs": refs}
        group.setdefault("triage_history", []).append(entry)
        group["state"] = state
        group["updated_at"] = utc_now()
        _write(path, group)
        rs._event("crash_triaged", {"crash_id": crash_id, "state": state,
                                    "worker": worker})
        return group
