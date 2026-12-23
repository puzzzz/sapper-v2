"""Focused source search linked to a black-box hypothesis and research case."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from research import ResearchError, ResearchStore
from research_tools import _capture


def search_source(rs: ResearchStore, value: dict, worker: str) -> dict:
    if not isinstance(value, dict):
        raise ResearchError("source input must be an object")
    case_id = value.get("case_id")
    repo_path = value.get("repo_path")
    patterns = value.get("patterns")
    if not isinstance(case_id, str) or not isinstance(repo_path, str):
        raise ResearchError("source input needs case_id and repo_path")
    repo = Path(repo_path)
    if not repo.is_dir():
        raise ResearchError("repo_path must be an existing directory")
    if (not isinstance(patterns, list) or not 1 <= len(patterns) <= 10 or
            any(not isinstance(p, str) or not p or len(p) > 512 for p in patterns)):
        raise ResearchError("patterns must contain 1..10 focused strings")
    mode = value.get("mode", "fixed")
    if mode not in ("fixed", "regex"):
        raise ResearchError("source mode must be fixed or regex")
    maximum = value.get("max_matches_per_file", 30)
    timeout = value.get("timeout_seconds", 120)
    if not isinstance(maximum, int) or isinstance(maximum, bool) or not 1 <= maximum <= 100:
        raise ResearchError("max_matches_per_file must be 1..100")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 900:
        raise ResearchError("timeout_seconds must be 1..900")
    rg = shutil.which("rg")
    if not rg:
        raise ResearchError("ripgrep is unavailable in this environment")
    related_case = value.get("related_case_id")
    if related_case is not None:
        if not isinstance(related_case, str):
            raise ResearchError("related_case_id must be a string")
        rs.get_case(related_case)
    revision = "unversioned"
    try:
        rev = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=5, check=False)
        if rev.returncode == 0:
            revision = rev.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    argv = [rg, "--line-number", "--no-heading", "--color", "never",
            "--max-count", str(maximum)]
    if mode == "fixed":
        argv.append("--fixed-strings")
    for pattern in patterns:
        argv.extend(["-e", pattern])
    include_glob = value.get("include_glob")
    if include_glob is not None:
        if not isinstance(include_glob, str) or not include_glob:
            raise ResearchError("include_glob must be a non-empty string")
        argv.extend(["--glob", include_glob])
    argv.extend(["--", str(repo)])
    attempt = rs.claim_case(case_id, worker, value.get("retry_reason"),
                            lease_seconds=timeout + 60, offline=True)
    try:
        captured = _capture(argv, None, timeout)
        stdout = captured.pop("stdout")
        stderr = captured.pop("stderr")
        output_ref = None
        if value.get("redacted_output") is True:
            output_ref = rs.save_artifact_bytes(stdout["saved"], True)["sha256"]
        manifest = {"case_id": case_id, "related_case_id": related_case,
                    "repo_path": str(repo.resolve()), "revision": revision,
                    "patterns": patterns, "mode": mode, "include_glob": include_glob,
                    "output_ref": output_ref,
                    "stdout_sha256": stdout["sha256"], "stdout_bytes": stdout["bytes"],
                    "stdout_truncated": stdout["truncated"],
                    "stderr_sha256": stderr["sha256"], "stderr_bytes": stderr["bytes"],
                    **captured}
        evidence = rs.save_artifact_bytes(json.dumps(manifest, ensure_ascii=False).encode(), True)
        refs = [evidence["sha256"]] + ([output_ref] if output_ref else [])
        execution = "completed" if captured["exit_code"] in (0, 1) and not captured["timed_out"] else "tool_error"
        result = {"execution_status": execution, "evidence_refs": refs,
                  "observed": ("source matches recorded" if captured["exit_code"] == 0 else
                               "no source matches") if execution == "completed" else None,
                  "error": ("source search timed out" if captured["timed_out"] else
                            f"ripgrep exited {captured['exit_code']}") if execution != "completed" else None}
        if execution == "completed":
            result["security_result"] = "inconclusive"
        finished = rs.finish_attempt(attempt["id"], worker, result)
        return {"attempt": finished, "manifest_ref": evidence["sha256"],
                "matches_ref": output_ref,
                "matches_preview": stdout["saved"][:4000].decode("utf-8", errors="replace")}
    except Exception as exc:
        try:
            rs.finish_attempt(attempt["id"], worker, {
                "execution_status": "tool_error", "error": str(exc), "evidence_refs": []})
        except Exception:
            pass
        raise ResearchError(f"source search failed: {exc}") from exc
