#!/usr/bin/env python3
"""把研究队列、工作者状态和事实图求助合成一张看板。"""

import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.environ.get("SAPPER_LIB_DIR", "/opt/sapper/lib"))
from research import display_label


def tmux(*args: str) -> str:
    result = subprocess.run(["tmux", *args], text=True, capture_output=True, check=False)
    return result.stdout if result.returncode == 0 else ""


def read_text(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return default


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path: Path, value: dict) -> None:
    fd, name = tempfile.mkstemp(prefix=".board-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.write("\n")
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def ledger_activity(store: Path, now: int) -> tuple[dict[str, tuple[int, str]], dict[str, int]]:
    """用持久记录补充窗格画面，避免把无屏幕输出误判成无进展。"""
    latest: dict[str, tuple[int, str]] = {}
    recent = {"attempts": 0, "facts": 0, "findings": 0}
    for kind, folder, field in (
        ("attempts", store / "tests" / "attempts", "worker"),
        ("facts", store / "facts", "creator"),
        ("findings", store / "findings", "reviewer"),
    ):
        for path in folder.glob("*.json"):
            try:
                modified = int(path.stat().st_mtime)
            except OSError:
                continue
            if now - modified <= 900:
                recent[kind] += 1
            record = read_json(path, {})
            worker = record.get(field) if isinstance(record, dict) else None
            if isinstance(worker, str) and worker and modified > latest.get(worker, (0, ""))[0]:
                latest[worker] = (modified, kind)
    return latest, recent


def collect_workers(root: Path, engagement: str, session: str,
                    activity: dict[str, tuple[int, str]] | None = None) -> list[dict]:
    project = root / engagement
    registry = project / "worker-panes"
    activity_file = project / ".worker-activity.json"
    lock_file = project / ".worker-activity.lock"
    live_names = {line for line in tmux("list-windows", "-t", session, "-F", "#W").splitlines()
                  if line and line != "commander"}
    recorded_names = {path.name for path in registry.glob("*") if path.is_file()
                      and not (Path(read_text(path)) / ".worker-stopped").exists()}
    names = sorted(live_names | recorded_names)
    now = int(time.time())
    activity = activity or {}
    result = []
    with lock_file.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = read_json(activity_file, {})
        updated = {}
        for name in names:
            directory = Path(read_text(registry / name, str(root / f"{engagement}-{name}")))
            window_exists = name in live_names
            pane = tmux("capture-pane", "-p", "-t", f"{session}:{name}") if window_exists else ""
            digest = hashlib.sha256(pane.encode("utf-8")).hexdigest()
            old = previous.get(name, {})
            since = old.get("since", now) if old.get("digest") == digest else now
            updated[name] = {"digest": digest, "since": since}
            recorded_at, recorded_kind = activity.get(name, (0, ""))
            quiet_since = max(since, recorded_at)
            metadata = read_json(directory / ".pane.json", {})
            last_exit = read_json(directory / ".last-exit.json", {})
            mode = metadata.get("mode", read_text(directory / ".mode", "tui"))
            exited = "DRIVE_PANE_EXITED" in pane
            if (directory / ".worker-done").exists():
                state = "任务已交接"
            elif (directory / ".recovery-exhausted").exists():
                state = "需人工处理"
            elif not window_exists:
                state = "窗口消失"
            elif exited and mode == "bounded":
                state = "限时任务结束"
            elif exited:
                state = "等待续跑"
            elif now - quiet_since >= int(os.environ.get("SAPPER_STALL_SECONDS", "600")):
                state = "可能停滞"
            else:
                state = "运行中"
            result.append({
                "pane": name,
                "state": state,
                "idle_seconds": now - since,
                "recorded_seconds": now - recorded_at if recorded_at else None,
                "last_record_kind": recorded_kind or None,
                "asset_id": read_text(directory / ".asset-id", "未知"),
                "tier": metadata.get("tier", read_text(directory / ".tier", "未知")),
                "role": metadata.get("role", read_text(directory / ".role", "未知")),
                "mode": mode,
                "engine": metadata.get("engine", read_text(directory / ".engine", "csc")),
                "model": read_text(directory / ".active-model", read_text(directory / ".model", "配置默认")),
                "gateway": read_text(directory / ".active-gateway",
                                     metadata.get("gateway", read_text(directory / ".gateway", "default"))),
                "primary_gateway": metadata.get("gateway", read_text(directory / ".gateway", "default")),
                "exit_status": last_exit.get("status"),
                "restarts": int(read_text(directory / ".restart-count", "0")),
                "directory": str(directory),
            })
        write_json(activity_file, updated)
    return result


def collect_notes(store: Path) -> tuple[list[dict], list[dict]]:
    facts = []
    for path in sorted((store / "facts").glob("*.json")):
        fact = read_json(path, {})
        if isinstance(fact, dict) and fact.get("kind") == "note":
            facts.append(fact)
    resolved = {fact.get("data", {}).get("resolves") for fact in facts
                if fact.get("description", "").startswith("[HELP-RESOLVED]")}
    help_notes = [fact for fact in facts
                  if fact.get("description", "").startswith("[HELP]") and fact.get("id") not in resolved]
    reports = [fact for fact in facts if fact.get("description", "").startswith("[REPORT]")]
    return help_notes, reports


def collect_hints(store: Path) -> list[dict]:
    result = []
    for path in sorted((store / "hints").glob("*.json")):
        hint = read_json(path, {})
        if isinstance(hint, dict) and "content" in hint:
            result.append(hint)
    return result


def collect_intents(store: Path) -> list[dict]:
    result = []
    for path in sorted((store / "intents").glob("*.json")):
        intent = read_json(path, {})
        if isinstance(intent, dict) and intent.get("to") is None:
            result.append(intent)
    return result


def main() -> None:
    store, root, session, output = sys.argv[1:5]
    status = json.load(sys.stdin)
    engagement = status["engagement"]
    activity, recent = ledger_activity(Path(store), int(time.time()))
    workers = collect_workers(Path(root), engagement, session, activity)
    help_notes, reports = collect_notes(Path(store))
    hints = collect_hints(Path(store))
    open_intents = collect_intents(Path(store))
    status.update({
        "workers": workers,
        "recent_ledger_15m": recent,
        "graph_open_intents": [{"id": item.get("id"), "worker": item.get("worker"),
                                "description": item.get("description", "")[:160]}
                               for item in open_intents],
        "open_help": [{"id": item.get("id"), "creator": item.get("creator"),
                       "description": item.get("description", "")[:160]} for item in help_notes],
        "recent_reports": [{"id": item.get("id"), "creator": item.get("creator"),
                            "description": item.get("description", "")[:160]} for item in reports[-5:]],
        "recent_hints": [{"id": item.get("id"), "creator": item.get("creator"),
                          "content": item.get("content", "")[:160]} for item in hints[-5:]],
    })
    if output == "--json":
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return
    print("[看板] 项目=%s 策略=%s 用例=%s 候选=%s 已确认漏洞=%s 崩溃组=%s" %
          (engagement, display_label(status["policy_state"]), status["cases"], status["candidates"],
           status["findings"], status["crash_groups"]))
    print("产品画像=%s 主体=%s 数据流=%s 权限边界=%s" %
          (status["profile_claims"], status["principals"], status["data_flows"], status["boundaries"]))
    print("用例结果：", {display_label(key): value for key, value in status["case_results"].items()})
    print("近 15 分钟记账：尝试=%s 事实=%s 已确认漏洞=%s" %
          (recent["attempts"], recent["facts"], recent["findings"]))
    for item in status.get("priority_queue", []):
        print("待研究 %s 资产=%s 优先级=%s 最近结果=%s" %
              (item["case_id"][:12], item["asset_id"], item["score"], display_label(item["last_result"])))
    for item in status.get("review_queue", []):
        print("待复核 %s 边界=%s 状态=%s" %
              (item["candidate_id"], item["boundary_id"], display_label(item["state"])))
    print("工作者=%s 未结束工作单=%s 未解决求助=%s 持久提示=%s" %
          (len(workers), len(open_intents), len(help_notes), len(hints)))
    for worker in workers:
        print("  %s %s 屏幕静默=%ss 最近记账=%s 资产=%s 层级=%s 角色=%s 模式=%s 引擎=%s 模型=%s 网关=%s 续跑=%s" %
              (worker["pane"], worker["state"], worker["idle_seconds"],
               (str(worker["recorded_seconds"]) + "s/" + worker["last_record_kind"])
               if worker["recorded_seconds"] is not None else "无", worker["asset_id"],
               worker["tier"], worker["role"], worker["mode"], worker["engine"],
               worker["model"], worker["gateway"], worker["restarts"]))
    for item in status["open_help"][-5:]:
        print("  求助 %s 作者=%s %s" % (item["id"], item["creator"], item["description"]))
    for item in status["graph_open_intents"][-5:]:
        print("  工作单 %s 领取=%s %s" %
              (item["id"], item["worker"] or "待领取", item["description"]))
    for item in status["recent_reports"][-3:]:
        print("  汇报 %s 作者=%s %s" % (item["id"], item["creator"], item["description"]))
    for item in status["recent_hints"][-3:]:
        print("  提示 %s 作者=%s %s" % (item["id"], item["creator"], item["content"]))


if __name__ == "__main__":
    main()
