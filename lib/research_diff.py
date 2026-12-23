"""Offline comparison of two black-box responses for an authorization case."""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from research import ResearchError, ResearchStore


def _read_sample(path_text: str) -> bytes:
    if not isinstance(path_text, str) or not path_text:
        raise ResearchError("response path must be a non-empty string")
    path = Path(path_text)
    try:
        if path.stat().st_size > 10_000_000:
            raise ResearchError("response exceeds 10 MB; save a focused excerpt")
        data = path.read_bytes()
    except OSError as exc:
        raise ResearchError(f"cannot read response {path}: {exc}") from exc
    if len(data) > 10_000_000:
        raise ResearchError("response exceeds 10 MB; save a focused excerpt")
    return data


def _status(data: bytes) -> int | None:
    match = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})\b", data[:64])
    return int(match.group(1)) if match else None


def compare_responses(rs: ResearchStore, value: dict, worker: str) -> dict:
    if not isinstance(value, dict):
        raise ResearchError("diff input must be an object")
    case_id = value.get("case_id")
    marker = value.get("marker_text")
    baseline_principal = value.get("baseline_principal")
    probe_principal = value.get("probe_principal")
    if not isinstance(case_id, str):
        raise ResearchError("diff input needs case_id")
    if not isinstance(marker, str) or not 1 <= len(marker) <= 4096:
        raise ResearchError("marker_text must be a short non-empty string")
    if any(not isinstance(item, str) or not item for item in
           (baseline_principal, probe_principal)):
        raise ResearchError("diff needs baseline_principal and probe_principal")
    if not isinstance(value.get("expected_denial"), bool):
        raise ResearchError("diff needs expected_denial boolean")
    save_samples = value.get("save_samples", False)
    if not isinstance(save_samples, bool):
        raise ResearchError("save_samples must be boolean")
    if save_samples and value.get("redacted_samples") is not True:
        raise ResearchError("save_samples requires redacted_samples=true")
    attempt = rs.claim_case(case_id, worker, value.get("retry_reason"), offline=True)
    try:
        baseline = _read_sample(value.get("baseline_path"))
        probe = _read_sample(value.get("probe_path"))
        marker_bytes = marker.encode("utf-8")
        baseline_has = marker_bytes in baseline
        probe_has = marker_bytes in probe
        if not baseline_has or not value["expected_denial"]:
            result = "inconclusive"
        elif probe_has:
            result = "suspected_vulnerability"
        else:
            result = "negative"
        manifest = {
            "case_id": case_id, "at_unix": time.time(),
            "baseline_principal": baseline_principal, "probe_principal": probe_principal,
            "expected_denial": value["expected_denial"],
            "marker_sha256": hashlib.sha256(marker_bytes).hexdigest(),
            "baseline": {"sha256": hashlib.sha256(baseline).hexdigest(),
                         "bytes": len(baseline), "status": _status(baseline),
                         "marker_present": baseline_has},
            "probe": {"sha256": hashlib.sha256(probe).hexdigest(),
                      "bytes": len(probe), "status": _status(probe),
                      "marker_present": probe_has},
            "security_result": result,
        }
        refs = []
        if save_samples:
            manifest["baseline"]["artifact_ref"] = rs.save_artifact_bytes(baseline, True)["sha256"]
            manifest["probe"]["artifact_ref"] = rs.save_artifact_bytes(probe, True)["sha256"]
            refs.extend([manifest["baseline"]["artifact_ref"],
                         manifest["probe"]["artifact_ref"]])
        evidence = rs.save_artifact_bytes(json.dumps(manifest, ensure_ascii=False).encode(), True)
        refs.append(evidence["sha256"])
        observed = (f"baseline marker={baseline_has}; probe marker={probe_has}; "
                    f"expected denial={value['expected_denial']}")
        finished = rs.finish_attempt(attempt["id"], worker, {
            "execution_status": "completed", "security_result": result,
            "observed": observed, "evidence_refs": refs})
        return {"attempt": finished, "comparison": manifest,
                "evidence_ref": evidence["sha256"]}
    except Exception as exc:
        try:
            rs.finish_attempt(attempt["id"], worker, {
                "execution_status": "tool_error", "error": str(exc), "evidence_refs": []})
        except Exception:
            pass
        raise ResearchError(f"response comparison failed: {exc}") from exc
