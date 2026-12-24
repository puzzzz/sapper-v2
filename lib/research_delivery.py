"""在现有 JSON 账本中登记经过重复运行的 EXP，并导出最终交付包。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

from research import ResearchError, _id, _iso, _read, _required_text, _write, utc_now

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MATCH_FIELDS = ("asset_id", "target_version", "principal", "boundary_id", "entry_class",
                "operation", "input_class", "preconditions", "trigger_location",
                "trigger_credentials")


def _exploit_dir(rs) -> Path:
    return rs.root / "exploits"


def list_exploits(rs, finding_id: str | None = None) -> list[dict]:
    if finding_id is not None:
        _id(finding_id, "finding")
    entries = [_read(path) for path in _exploit_dir(rs).glob("*.json")]
    if finding_id is not None:
        entries = [item for item in entries if item.get("finding_id") == finding_id]
    return sorted(entries, key=lambda item: (item.get("recorded_at_ns", 0),
                                             item["recorded_at"], item["id"]))


def _matching_run_manifest(rs, attempt: dict, script_ref: str) -> str | None:
    for ref in attempt.get("evidence_refs", []):
        if ref == script_ref:
            continue
        try:
            value = json.loads((rs.artifacts / ref).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        if (isinstance(value, dict) and value.get("kind") == "research_run"
                and value.get("attempt_id") == attempt["id"]
                and value.get("exp_artifact_ref") == script_ref
                and value.get("case_id") == attempt["case_id"]
                and value.get("exit_code") == 0 and value.get("timed_out") is False
                and value.get("exp_changed") is False
                and value.get("argv_sha256") and value.get("tool")):
            return ref
    return None


def record_exploit(rs, finding_id: str, value: dict, worker: str) -> dict:
    """登记已有脚本与至少两次同条件成功执行，不代替目标侧证据核阅。"""
    _id(finding_id, "finding")
    worker = _required_text({"worker": worker}, "worker")
    if not isinstance(value, dict):
        raise ResearchError("EXP 说明必须是 JSON 对象")
    script_ref = _required_text(value, "artifact_ref")
    filename = _required_text(value, "filename")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", filename):
        raise ResearchError("EXP 文件名只能包含字母、数字、点、下划线和短横线")
    if filename in ("report.md", "manifest.json", "evidence"):
        raise ResearchError("EXP 文件名不能覆盖交付报告、清单或证据目录")
    usage = _required_text(value, "usage")
    if filename not in usage:
        raise ResearchError("usage 需要写明 EXP 文件名与运行参数")
    expected_effect = _required_text(value, "expected_effect")
    preconditions = value.get("preconditions")
    limitations = value.get("limitations", [])
    if (not isinstance(preconditions, list) or not preconditions or
            any(not isinstance(item, str) or not item.strip() for item in preconditions)):
        raise ResearchError("EXP 需要非空的 preconditions 字符串数组")
    if not isinstance(limitations, list) or any(not isinstance(item, str) for item in limitations):
        raise ResearchError("limitations 必须是字符串数组")
    attempt_ids = value.get("validation_attempt_ids")
    if (not isinstance(attempt_ids, list) or len(attempt_ids) < 2 or
            any(not isinstance(item, str) for item in attempt_ids) or
            len(set(attempt_ids)) != len(attempt_ids)):
        raise ResearchError("稳定性证明至少需要两个不同的验证尝试 ID")
    with rs.store.locked():
        rs.check_refs([script_ref])
        finding = _read(rs.findings / (finding_id + ".json"))
        original_case = rs.get_case(finding["source_case_id"])
        original_spec = original_case["spec"]
        prior_effect_refs = set()
        validation_policies = set()
        for attempt_id in attempt_ids:
            _id(attempt_id, "验证尝试")
            attempt = _read(rs.attempts / (attempt_id + ".json"))
            case = rs.get_case(attempt["case_id"])
            if any((sorted(case["spec"].get(key, [])) != sorted(original_spec.get(key, []))
                    if key in ("preconditions", "trigger_credentials") else
                    case["spec"].get(key) != original_spec.get(key)) for key in MATCH_FIELDS):
                raise ResearchError(f"验证尝试 {attempt_id} 与已确认漏洞的触发条件不一致")
            started_after_confirmation = (
                attempt["started_at_ns"] > finding["confirmed_at_ns"]
                if "started_at_ns" in attempt and "confirmed_at_ns" in finding else
                _iso(attempt["started_at"]) > _iso(finding["confirmed_at"]))
            if (not started_after_confirmation or
                    attempt.get("execution_status") != "completed" or
                    attempt.get("security_result") != "suspected_vulnerability"):
                raise ResearchError(f"验证尝试 {attempt_id} 不是确认漏洞后的成功复现")
            rs.check_refs(attempt.get("evidence_refs", []))
            manifest_ref = _matching_run_manifest(rs, attempt, script_ref)
            if script_ref not in attempt.get("evidence_refs", []) or not manifest_ref:
                raise ResearchError(f"验证尝试 {attempt_id} 未证明运行了同一 EXP 文件")
            effect_refs = attempt.get("effect_evidence_refs", [])
            if (not isinstance(effect_refs, list) or not effect_refs or
                    any(not isinstance(ref, str) or ref not in attempt["evidence_refs"] or
                        ref in (script_ref, manifest_ref)
                        for ref in effect_refs)):
                raise ResearchError(f"验证尝试 {attempt_id} 未明确标记实际效果证据")
            if not attempt.get("observed") or not effect_refs:
                raise ResearchError(f"验证尝试 {attempt_id} 缺少可观测效果的独立证据")
            if any((rs.artifacts / ref).stat().st_size == 0 for ref in effect_refs):
                raise ResearchError(f"验证尝试 {attempt_id} 的效果证据为空")
            if not set(effect_refs).difference(prior_effect_refs):
                raise ResearchError(f"验证尝试 {attempt_id} 需要本次运行的新效果证据")
            prior_effect_refs.update(effect_refs)
            validation_policies.add(attempt.get("policy_sha256"))
        if len(validation_policies) != 1 or None in validation_policies:
            raise ResearchError("EXP 重复验证须使用同一项目配置版本")
        record = {"id": "xp" + os.urandom(10).hex(), "finding_id": finding_id,
                  "artifact_ref": script_ref, "filename": filename, "usage": usage,
                  "expected_effect": expected_effect,
                  "preconditions": [item.strip() for item in preconditions],
                  "limitations": [item.strip() for item in limitations],
                  "target_version": original_spec["target_version"],
                  "validation_attempt_ids": attempt_ids,
                  "validation_policy_sha256": validation_policies.pop(),
                  "worker": worker, "recorded_at": utc_now(),
                  "recorded_at_ns": time.time_ns(),
                  "stability": "在所列版本与前置条件下至少两次成功复现"}
        _write(_exploit_dir(rs) / (record["id"] + ".json"), record)
        rs._event("exploit_validated", {"finding_id": finding_id, "exploit_id": record["id"]})
        return record


def deliver(rs, value: dict, output: Path) -> dict:
    """将当前版本最高已评定严重度的 finding 和已验证 EXP 打包。"""
    if not isinstance(value, dict):
        raise ResearchError("交付说明必须是 JSON 对象")
    finding_id = _id(_required_text(value, "primary_finding_id"), "finding")
    selection_reason = _required_text(value, "selection_reason")
    scope_note = _required_text(value, "scope_note")
    output = output.resolve()
    if output.exists():
        raise ResearchError(f"交付目录已存在：{output}")
    if output == rs.root.resolve() or rs.root.resolve() in output.parents:
        raise ResearchError("交付目录应位于可写账本之外")
    with rs.store.locked():
        policy, ref = rs.load_policy()
        current_versions = value.get("current_versions")
        target_ids = {item["id"] for item in policy["targets"]}
        if (not isinstance(current_versions, dict) or set(current_versions) != target_ids or
                any(not isinstance(version, str) or not version.strip()
                    for version in current_versions.values())):
            raise ResearchError("current_versions 必须为每个授权资产提供当前版本")
        current = []
        for path in rs.findings.glob("*.json"):
            item = _read(path)
            spec = rs.get_case(item["source_case_id"])["spec"]
            if spec["target_version"] == current_versions.get(spec["asset_id"]):
                current.append(item)
        if not current:
            raise ResearchError("当前资产版本没有已确认漏洞；不能生成最终交付")
        if any(item.get("assessed_severity") not in SEVERITY_ORDER for item in current):
            raise ResearchError("当前资产版本存在未评定严重度的 finding，尚不能判定最高已验证危害")
        finding = next((item for item in current if item["id"] == finding_id), None)
        if finding is None:
            raise ResearchError("首要漏洞不属于当前资产版本")
        highest = max(SEVERITY_ORDER[item["assessed_severity"]] for item in current)
        if SEVERITY_ORDER[finding["assessed_severity"]] != highest:
            raise ResearchError("所选漏洞不是该版本已确认漏洞中的最高严重度")
        records = list_exploits(rs, finding_id)
        if not records:
            raise ResearchError("首要漏洞缺少经重复执行验证的 EXP")
        exploit = records[-1]
        if exploit["validation_policy_sha256"] != ref["sha256"]:
            raise ResearchError("EXP 验证使用的项目配置已变化；需在当前配置下重新验证")
        rs.check_refs([exploit["artifact_ref"]])
        script = (rs.artifacts / exploit["artifact_ref"]).read_bytes()
        evidence_refs = set(finding["evidence_refs"])
        for key in ("source_attempt_id", "verification_attempt_id"):
            attempt = _read(rs.attempts / (finding[key] + ".json"))
            evidence_refs.update(attempt["evidence_refs"])
        validation_runs = []
        for attempt_id in exploit["validation_attempt_ids"]:
            attempt = _read(rs.attempts / (attempt_id + ".json"))
            manifest_ref = _matching_run_manifest(rs, attempt, exploit["artifact_ref"])
            if not manifest_ref or not attempt.get("effect_evidence_refs"):
                raise ResearchError(f"EXP 验证尝试 {attempt_id} 的运行证据不完整")
            effect_refs = attempt["effect_evidence_refs"]
            evidence_refs.add(manifest_ref)
            evidence_refs.update(effect_refs)
            validation_runs.append({"attempt_id": attempt_id,
                                    "observed": attempt["observed"],
                                    "effect_evidence_refs": effect_refs,
                                    "run_manifest_ref": manifest_ref})
        evidence_refs.discard(exploit["artifact_ref"])
        evidence_refs = sorted(evidence_refs)
        rs.check_refs(evidence_refs)
        detailed = rs._report_locked()
        peer_ids = [item["id"] for item in current
                    if item["id"] != finding_id and SEVERITY_ORDER[item["assessed_severity"]] == highest]
    introduction = [
        f"# {policy['id']} 最高已验证危害与 EXP 交付", "",
        f"首要结论：{finding['id']}；严重程度：{finding['assessed_severity']}；"
        f"影响类型：{finding['impact_type']}；证据等级：{finding['evidence_level'] or '仅本地'}。", "",
        f"当前资产版本：{json.dumps(current_versions, ensure_ascii=False, sort_keys=True)}；"
        f"EXP 适用版本：{exploit['target_version']}；入口：{finding['entry_class']}；"
        f"原权限：{finding['required_capability']}；新增能力：{finding['gained_capability']}。", "",
        f"最后一跳与实际影响：{finding.get('verification_observed') or finding.get('reproduction_summary') or finding['reason']}", "",
        f"选择依据：{selection_reason}", "",
        f"适用范围：{scope_note}", "",
        f"EXP：`{exploit['filename']}`；SHA-256：`{exploit['artifact_ref']}`；运行方式：`{exploit['usage']}`。", "",
        f"预期效果：{exploit['expected_effect']}", "",
        "前置条件：" + "；".join(exploit["preconditions"]), "",
        "稳定性证据：" + "、".join(exploit["validation_attempt_ids"]) + "；仅对上述版本和条件成立。", "",
        f"验证时项目配置 SHA-256：{exploit['validation_policy_sha256']}", "",
        "限制：" + ("；".join(exploit["limitations"]) or "未另行记录"), "",
        "## EXP 重复验证记录", "",
    ]
    for run in validation_runs:
        introduction.extend([
            f"- 尝试 {run['attempt_id']}：{run['observed']}；运行记录 {run['run_manifest_ref']}；"
            f"实际效果证据 {', '.join(run['effect_evidence_refs'])}。", "",
        ])
    introduction.extend(["首要漏洞及重复验证证据原件位于 `evidence/`，文件名为各自的 SHA-256。", ""])
    if peer_ids:
        introduction.extend(["同级严重度的其他已确认漏洞：" + "、".join(peer_ids) + "；详见完整报告。", ""])
    introduction.extend(["## 完整研究报告", "", detailed])
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".sapper-delivery-", dir=output.parent))
    except OSError as exc:
        raise ResearchError(f"无法创建交付目录：{exc}") from exc
    try:
        exp_path = temporary / exploit["filename"]
        exp_path.write_bytes(script)
        exp_path.chmod(0o700)
        evidence_dir = temporary / "evidence"
        evidence_dir.mkdir(mode=0o700)
        for ref_name in evidence_refs:
            data = (rs.artifacts / ref_name).read_bytes()
            if hashlib.sha256(data).hexdigest() != ref_name:
                raise ResearchError(f"交付证据 {ref_name} 已变化")
            evidence_path = evidence_dir / ref_name
            evidence_path.write_bytes(data)
            evidence_path.chmod(0o600)
        report_path = temporary / "report.md"
        report_path.write_text("\n".join(introduction), encoding="utf-8")
        report_path.chmod(0o600)
        manifest = {"engagement": policy["id"], "policy_sha256": ref["sha256"],
                    "current_versions": current_versions, "primary_finding_id": finding_id,
                    "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
                    "exploit_id": exploit["id"], "exploit_file": exploit["filename"],
                    "exploit_sha256": hashlib.sha256(script).hexdigest(),
                    "validation_attempt_ids": exploit["validation_attempt_ids"],
                    "validation_runs": validation_runs,
                    "primary_evidence_refs": evidence_refs,
                    "validation_policy_sha256": exploit["validation_policy_sha256"],
                    "generated_at": utc_now()}
        _write(temporary / "manifest.json", manifest)
        if output.exists():
            raise ResearchError(f"交付目录已存在：{output}")
        os.rename(temporary, output)
    except OSError as exc:
        raise ResearchError(f"无法写入最终交付：{exc}") from exc
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
    return {"directory": str(output), "report": str(output / "report.md"),
            "exploit": str(output / exploit["filename"]),
            "evidence": str(output / "evidence"),
            "manifest": str(output / "manifest.json"), "primary_finding_id": finding_id}
