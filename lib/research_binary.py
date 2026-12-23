"""与研究账本关联的二进制静态逆向适配器。"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

from research import ResearchError, ResearchStore
from research_tools import _capture


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1_048_576):
                size += len(chunk)
                if size > 500_000_000:
                    raise ResearchError("二进制样本超过 500 MB")
                digest.update(chunk)
    except OSError as exc:
        raise ResearchError(f"无法读取二进制样本：{exc}") from exc
    return digest.hexdigest(), size


def inspect_binary(rs: ResearchStore, value: dict, worker: str) -> dict:
    if not isinstance(value, dict):
        raise ResearchError("binary 输入必须是对象")
    case_id = value.get("case_id")
    sample_path = value.get("sample_path")
    mode = value.get("mode", "overview")
    if not isinstance(case_id, str) or not isinstance(sample_path, str):
        raise ResearchError("binary 输入需要 case_id 和 sample_path")
    if mode not in ("overview", "pseudocode"):
        raise ResearchError("binary 的 mode 必须是 overview 或 pseudocode")
    address = value.get("address")
    if mode == "pseudocode" and (not isinstance(address, str) or
                                  not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", address)):
        raise ResearchError("pseudocode 模式需要十六进制 address")
    if mode == "overview" and address is not None:
        raise ResearchError("overview 模式不使用 address")
    timeout = value.get("timeout_seconds", 120)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 900:
        raise ResearchError("timeout_seconds 必须在 1 至 900 之间")
    save_output = value.get("save_output", False)
    if not isinstance(save_output, bool):
        raise ResearchError("save_output 必须是布尔值")
    if save_output and value.get("redacted_output") is not True:
        raise ResearchError("save_output 为 true 时必须设置 redacted_output=true")
    case = rs.get_case(case_id)
    policy, _ = rs.load_policy()
    target = next((t for t in policy["targets"] if t["id"] == case["spec"]["asset_id"]), None)
    if not target or target.get("type") != "binary":
        raise ResearchError("二进制用例的资产必须引用二进制目标")
    sample = Path(sample_path)
    actual_hash, size = _hash_file(sample)
    if actual_hash != target["sha256"].lower():
        raise ResearchError("二进制哈希与项目配置的目标版本不一致")
    related_case = value.get("related_case_id")
    if related_case is not None:
        if not isinstance(related_case, str):
            raise ResearchError("related_case_id 必须是字符串")
        rs.get_case(related_case)
    r2 = shutil.which("r2")
    if not r2:
        raise ResearchError("当前环境找不到 radare2")
    command = ("aa; iI; afl" if mode == "overview" else
               f"aa; pdc @ {address}")
    argv = [r2, "-q", "-e", "scr.color=false", "-c", command, str(sample)]
    attempt = rs.claim_case(case_id, worker, value.get("retry_reason"),
                            lease_seconds=timeout + 60, offline=True)
    try:
        captured = _capture(argv, None, timeout)
        stdout = captured.pop("stdout")
        stderr = captured.pop("stderr")
        stdout_ref = rs.save_artifact_bytes(stdout["saved"], True)["sha256"] if save_output else None
        stderr_ref = rs.save_artifact_bytes(stderr["saved"], True)["sha256"] if save_output else None
        manifest = {"case_id": case_id, "related_case_id": related_case,
                    "asset_id": target["id"], "sample_sha256": actual_hash,
                    "sample_bytes": size, "mode": mode, "address": address,
                    "hypothesis": value.get("hypothesis"),
                    "tool": "radare2", "stdout_ref": stdout_ref,
                    "stderr_ref": stderr_ref, "stdout_bytes": stdout["bytes"],
                    "stdout_sha256": stdout["sha256"], "stderr_sha256": stderr["sha256"],
                    "stderr_bytes": stderr["bytes"],
                    "stdout_truncated": stdout["truncated"],
                    "stderr_truncated": stderr["truncated"], **captured}
        evidence = rs.save_artifact_bytes(json.dumps(manifest, ensure_ascii=False).encode(), True)
        execution = "completed" if captured["exit_code"] == 0 and not captured["timed_out"] else "tool_error"
        result = {"execution_status": execution,
                  "evidence_refs": [evidence["sha256"]] +
                                   ([stdout_ref, stderr_ref] if save_output else []),
                  "observed": f"已对项目配置的二进制样本完成 {mode} 静态分析" if execution == "completed" else None,
                  "error": ("分析超时" if captured["timed_out"] else
                            f"radare2 退出码为 {captured['exit_code']}") if execution != "completed" else None}
        if execution == "completed":
            result["security_result"] = "inconclusive"
        finished = rs.finish_attempt(attempt["id"], worker, result)
        return {"attempt": finished, "manifest_ref": evidence["sha256"],
                "pseudocode_ref": stdout_ref,
                "output_preview": stdout["saved"][:4000].decode("utf-8", errors="replace")}
    except Exception as exc:
        try:
            rs.finish_attempt(attempt["id"], worker, {
                "execution_status": "tool_error", "error": str(exc), "evidence_refs": []})
        except Exception:
            pass
        raise ResearchError(f"二进制分析失败：{exc}") from exc
