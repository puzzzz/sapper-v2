#!/usr/bin/env python3
"""Sapper 持续渗透研究账本和共享事实图。

.sapper 目录中的节点逐条保存为 JSON；指挥官、工作者和研究记录共用
fcntl 文件锁。运行时只有持续渗透研究这一种工作流。
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

__version__ = "2.0.0-pentest"
DEFAULT_STORE = ".sapper"
FACT_KINDS = {"asset", "service", "identity", "boundary", "evidence", "vuln", "note"}
NODE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,24}$")


class FGError(Exception):
    """面向操作者的存储或命令错误。"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise FGError(f"无法读取 {path}：{exc}") from exc
    if not isinstance(value, dict):
        raise FGError(f"{path} 应为 JSON 对象")
    return value


def atomic_write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


class Store:
    """基于 JSON 文件和 flock 文件锁的渗透研究存储。"""

    def __init__(self, root: Path):
        self.root = root
        self.project_file = root / "project.json"
        self.lock_file = root / ".lock"
        self.facts_dir = root / "facts"
        self.intents_dir = root / "intents"
        self.hints_dir = root / "hints"

    @contextmanager
    def locked(self):
        self.root.mkdir(parents=True, exist_ok=True)
        with self.lock_file.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def exists(self) -> bool:
        return self.project_file.exists()

    def require(self) -> None:
        if not self.exists():
            raise FGError(f"{self.root} 中没有项目；请先运行 `sapper research init`")

    def init(self, origin: str, goal: str) -> None:
        if origin != "pentest" or not isinstance(goal, str) or not goal.strip():
            raise FGError("渗透研究项目需要非空目标")
        with self.locked():
            if self.exists():
                raise FGError(f"项目已存在：{self.root}")
            if any(path.name != ".lock" for path in self.root.iterdir()):
                raise FGError(f"项目目录不为空：{self.root}")
            for directory in (self.facts_dir, self.intents_dir, self.hints_dir):
                directory.mkdir(parents=True, exist_ok=True)
            atomic_write_json(self.project_file, {
                "id": "proj", "origin": "pentest", "goal": goal.strip(),
                "status": "active", "created_at": now_iso(),
                "counters": {"fact": 0, "intent": 0, "hint": 0, "run": 0},
            })
            atomic_write_json(self.facts_dir / "goal.json", {
                "id": "goal", "kind": "note", "description": goal.strip(),
                "created_at": now_iso(), "creator": "system", "source_intent": None,
            })

    def load_project(self) -> dict:
        project = read_json(self.project_file)
        if project.get("origin") != "pentest" or project.get("status") != "active":
            raise FGError("当前项目不是正在进行的渗透研究项目")
        if not isinstance(project.get("counters"), dict):
            raise FGError("项目计数器无效")
        return project

    def _next_id(self, kind: str, prefix: str) -> str:
        project = self.load_project()
        counters = project["counters"]
        number = counters.get(kind, 0)
        if not isinstance(number, int) or number < 0:
            raise FGError(f"{kind} 计数器无效")
        directory = {"fact": self.facts_dir, "intent": self.intents_dir,
                     "hint": self.hints_dir}[kind]
        while True:
            number += 1
            candidate = f"{prefix}{number:04d}"
            if not (directory / f"{candidate}.json").exists():
                break
        counters[kind] = number
        atomic_write_json(self.project_file, project)
        return candidate

    def list_facts(self) -> list[dict]:
        return [read_json(path) for path in sorted(self.facts_dir.glob("*.json"))]

    def list_intents(self) -> list[dict]:
        return [read_json(path) for path in sorted(self.intents_dir.glob("*.json"))]

    def frontier(self) -> list[dict]:
        return [intent for intent in self.list_intents()
                if intent.get("to") is None and not intent.get("worker")]

    def _load_intent(self, intent_id: str) -> tuple[Path, dict]:
        if not NODE_ID.fullmatch(intent_id):
            raise FGError("工作单 ID 无效")
        path = self.intents_dir / f"{intent_id}.json"
        if not path.exists():
            raise FGError(f"工作单不存在：{intent_id}")
        return path, read_json(path)

    def claim_intent(self, intent_id: str, worker: str) -> dict:
        if not worker.strip():
            raise FGError("领取工作单需要工作者名称")
        worker = worker.strip()
        with self.locked():
            path, intent = self._load_intent(intent_id)
            if intent.get("to") is not None:
                raise FGError("工作单已经结束")
            owner = intent.get("worker")
            if owner and owner != worker:
                raise FGError(f"工作单已由 {owner} 领取")
            intent.update({"worker": worker.strip(), "status": "claimed"})
            atomic_write_json(path, intent)
            return intent

    def release_intent(self, intent_id: str, worker: str) -> dict:
        if not worker.strip():
            raise FGError("释放工作单需要工作者名称")
        worker = worker.strip()
        with self.locked():
            path, intent = self._load_intent(intent_id)
            if intent.get("to") is not None:
                raise FGError("工作单已经结束")
            if intent.get("worker") != worker:
                raise FGError("只能由当前领取者释放工作单")
            intent.update({"worker": None, "status": "open"})
            atomic_write_json(path, intent)
            return intent

    def pick_intent(self, worker: str | None = None) -> dict:
        if worker is not None and not worker.strip():
            raise FGError("领取工作单需要工作者名称")
        with self.locked():
            for path in sorted(self.intents_dir.glob("*.json")):
                intent = read_json(path)
                if intent.get("to") is not None or intent.get("worker"):
                    continue
                if worker:
                    intent.update({"worker": worker.strip(), "status": "claimed"})
                    atomic_write_json(path, intent)
                return intent
        raise FGError("没有可领取的工作单")

    def list_hints(self) -> list[dict]:
        return [read_json(path) for path in sorted(self.hints_dir.glob("*.json"))]

    def add_hint(self, content: str, creator: str) -> dict:
        if not isinstance(content, str) or not content.strip() or not isinstance(creator, str) or not creator.strip():
            raise FGError("提示需要非空内容和创建者")
        with self.locked():
            hid = self._next_id("hint", "h")
            hint = {"id": hid, "content": content.strip(), "creator": creator.strip(),
                    "created_at": now_iso()}
            atomic_write_json(self.hints_dir / f"{hid}.json", hint)
            return hint

    def add_fact(self, description: str, creator: str, kind: str, data: dict | None = None,
                 title: str | None = None, doc: str | None = None) -> dict:
        if not description.strip() or not creator.strip():
            raise FGError("事实记录需要说明和创建者")
        if kind not in FACT_KINDS:
            raise FGError(f"事实类型必须是以下值之一：{', '.join(sorted(FACT_KINDS))}")
        if data is not None and (not isinstance(data, dict) or any(
                not isinstance(key, str) or not isinstance(value, (str, int, float, bool))
                for key, value in data.items())):
            raise FGError("事实附加数据必须是只含标量值的扁平对象")
        with self.locked():
            fid = self._next_id("fact", "f")
            fact = {"id": fid, "kind": kind, "description": description.strip(),
                    "title": title.strip() if title else None, "doc": doc.strip() if doc else None,
                    "creator": creator.strip(), "data": data or {}, "created_at": now_iso(),
                    "source_intent": None}
            atomic_write_json(self.facts_dir / f"{fid}.json", fact)
            return fact

    def add_intent(self, from_ids: list[str], description: str, creator: str,
                   title: str | None = None, doc: str | None = None) -> dict:
        if not description.strip() or not creator.strip():
            raise FGError("工作单需要说明和创建者")
        if not isinstance(from_ids, list) or any(not NODE_ID.fullmatch(fid) for fid in from_ids):
            raise FGError("工作单的 from_ids 必须是事实 ID")
        with self.locked():
            facts = {fact["id"] for fact in self.list_facts()}
            if any(fid not in facts or fid == "goal" for fid in from_ids):
                raise FGError("工作单引用了不存在的事实或项目目标")
            iid = self._next_id("intent", "i")
            intent = {"id": iid, "from": list(dict.fromkeys(from_ids)), "to": None,
                      "description": description.strip(), "creator": creator.strip(),
                      "title": title.strip() if title else None, "doc": doc.strip() if doc else None,
                      "worker": None, "status": "open", "created_at": now_iso()}
            atomic_write_json(self.intents_dir / f"{iid}.json", intent)
            return intent

    def finish_intent(self, intent_id: str, worker: str, description: str, kind: str,
                      title: str | None = None, doc: str | None = None) -> dict:
        if not NODE_ID.fullmatch(intent_id) or not worker.strip() or not description.strip():
            raise FGError("完成工作单需要工作单 ID、工作者和观察到的事实")
        worker = worker.strip()
        if kind not in FACT_KINDS:
            raise FGError("事实类型无效")
        with self.locked():
            path, intent = self._load_intent(intent_id)
            if intent.get("to") is not None:
                raise FGError("工作单已经结束")
            if intent.get("worker") and intent["worker"] != worker:
                raise FGError(f"工作单已由 {intent['worker']} 领取")
            fid = self._next_id("fact", "f")
            fact = {"id": fid, "kind": kind, "description": description.strip(),
                    "title": title.strip() if title else None, "doc": doc.strip() if doc else None,
                    "creator": worker.strip(), "data": {}, "created_at": now_iso(),
                    "source_intent": intent_id}
            atomic_write_json(self.facts_dir / f"{fid}.json", fact)
            intent.update({"to": fid, "worker": worker.strip(), "status": "done",
                           "concluded_at": now_iso()})
            atomic_write_json(path, intent)
            return {"intent": intent, "fact": fact}


def cmd_graph(args) -> int:
    store = Store(Path(args.store))
    store.require()
    facts = store.list_facts()
    intents = store.list_intents()
    if not args.full:
        facts = [{key: value for key, value in item.items() if key != "doc"} for item in facts]
        intents = [{key: value for key, value in item.items() if key != "doc"} for item in intents]
    graph = {"project": store.load_project(), "facts": facts,
             "intents": intents, "hints": store.list_hints()}
    if args.format == "text":
        print(f"项目：{graph['project']['goal']}")
        print("事实：")
        for item in facts:
            print(f"  {item['id']} [{item['kind']}] {item.get('title') or item['description']}")
            if args.full and item.get("doc"):
                print(f"    {item['doc']}")
        print("工作单：")
        for item in intents:
            print(f"  {item['id']} [{item.get('status', 'open')}] {item.get('title') or item['description']}")
            if args.full and item.get("doc"):
                print(f"    {item['doc']}")
        print("提示：")
        for item in graph["hints"]:
            print(f"  {item['id']} {item['content']}")
        return 0
    print(json.dumps(graph, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args) -> int:
    store = Store(Path(args.store))
    store.require()
    project = store.load_project()
    intents = store.list_intents()
    open_intents = [item for item in intents if item.get("to") is None]
    frontier = [item for item in open_intents if not item.get("worker")]
    print(f"项目：{project['goal']}  状态：持续研究")
    print(f"事实：{len(store.list_facts())}  工作单：{len(intents)}  待领取：{len(frontier)}  已领取：{len(open_intents) - len(frontier)}  提示：{len(store.list_hints())}")
    for item in open_intents:
        print(f"  {item['id']}  {item.get('worker') or '待领取'}  {item.get('title') or item['description']}")
    return 0


def read_doc_arg(args) -> str | None:
    if args.doc and args.doc_file:
        raise FGError("--doc 与 --doc-file 只能使用一个")
    if args.doc_file:
        try:
            return Path(args.doc_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise FGError(f"无法读取详细文档：{exc}") from exc
    return args.doc.strip() if args.doc else None


def graph_node(store: Store, kind: str, node_id: str | None) -> dict:
    if kind == "project":
        return store.load_project()
    if not node_id or not NODE_ID.fullmatch(node_id):
        raise FGError("需要有效的节点 ID")
    directory = {"fact": store.facts_dir, "intent": store.intents_dir,
                 "hint": store.hints_dir}[kind]
    path = directory / f"{node_id}.json"
    if not path.exists():
        raise FGError(f"节点不存在：{kind} {node_id}")
    return read_json(path)


def cmd_show(args) -> int:
    store = Store(Path(args.store))
    store.require()
    print(json.dumps(graph_node(store, args.kind, args.id), ensure_ascii=False, indent=2))
    return 0


def cmd_doc(args) -> int:
    store = Store(Path(args.store))
    store.require()
    if not NODE_ID.fullmatch(args.id):
        raise FGError("节点 ID 无效")
    for kind in ("fact", "intent"):
        directory = store.facts_dir if kind == "fact" else store.intents_dir
        path = directory / f"{args.id}.json"
        if path.exists():
            node = read_json(path)
            if not node.get("doc"):
                raise FGError(f"节点 {args.id} 没有详细文档")
            print(node["doc"])
            return 0
    raise FGError(f"节点不存在：{args.id}")


def cmd_fact(args) -> int:
    store = Store(Path(args.store))
    store.require()
    data = {}
    for item in args.data:
        if "=" not in item:
            raise FGError("--data 需要 key=value 格式")
        key, value = item.split("=", 1)
        if not key or not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            raise FGError("事实附加数据的键名无效")
        data[key] = value
    result = store.add_fact(args.description, args.creator, args.kind, data,
                            args.title, read_doc_arg(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_intent(args) -> int:
    store = Store(Path(args.store))
    store.require()
    from_ids = [part for value in args.from_ids for part in re.split(r"[,\s]+", value) if part]
    result = store.add_intent(from_ids, args.description, args.creator,
                              args.title, read_doc_arg(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_frontier(args) -> int:
    store = Store(Path(args.store))
    store.require()
    print(json.dumps(store.frontier(), ensure_ascii=False, indent=2))
    return 0


def cmd_pick(args) -> int:
    store = Store(Path(args.store))
    store.require()
    if args.claim and (not args.worker or not args.worker.strip()):
        raise FGError("--claim 需要 --worker")
    print(store.pick_intent(args.worker if args.claim else None)["id"])
    return 0


def cmd_claim(args) -> int:
    store = Store(Path(args.store))
    store.require()
    print(json.dumps(store.claim_intent(args.id, args.worker), ensure_ascii=False, indent=2))
    return 0


def cmd_release(args) -> int:
    store = Store(Path(args.store))
    store.require()
    print(json.dumps(store.release_intent(args.id, args.worker), ensure_ascii=False, indent=2))
    return 0


def cmd_done(args) -> int:
    store = Store(Path(args.store))
    store.require()
    intent_id = args.id or args.intent_id
    if not intent_id:
        raise FGError("done 需要工作单 ID")
    result = store.finish_intent(intent_id, args.worker, args.fact, args.kind,
                                 args.title, read_doc_arg(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_hint(args) -> int:
    store = Store(Path(args.store))
    store.require()
    if args.list:
        for hint in store.list_hints():
            print(f"{hint['id']}\t({hint['creator']})\t{hint['content']}")
        return 0
    if not args.content:
        raise FGError("请输入提示内容，或使用 --list")
    print(store.add_hint(args.content, args.creator)["id"])
    return 0


def cmd_research(args) -> int:
    import research

    store = Store(Path(args.store))
    action = args.action

    def input_path() -> Path:
        if not args.file:
            raise research.ResearchError(f"{action} 需要 --file")
        return Path(args.file)

    def item_id() -> str:
        if not args.id:
            raise research.ResearchError(f"{action} 需要 --id")
        return args.id

    try:
        rs = research.ResearchStore(store)
        if action == "init":
            if not args.policy:
                raise research.ResearchError("init 需要 --policy")
            policy_path = Path(args.policy).resolve()
            if store.root.resolve() in policy_path.parents:
                raise research.ResearchError("项目配置文件必须放在工作者可写的账本目录之外")
            policy = research.validate_policy(research._read(policy_path))
            if store.exists():
                project = store.load_project()
                if project["origin"] != "pentest" or rs.policy_ref.exists():
                    raise research.ResearchError("项目已经初始化")
            else:
                store.init(origin="pentest", goal=f"持续评估授权项目 {policy['id']}")
            result = rs.init_policy(policy_path)
        else:
            store.require()
            if action == "status":
                result = rs.status()
            elif action == "policy-refresh":
                result = rs.refresh_policy()
            elif action == "profile":
                result = rs.set_profile(research._read(input_path()))
            elif action == "threat":
                result = rs.set_threat(research._read(input_path()))
            elif action == "case":
                result, created = rs.propose_case(research._read(input_path()), args.creator)
                result = {"case": result, "created": created}
            elif action == "prioritize":
                result = rs.prioritize_case(item_id(), research._read(input_path()))
            elif action == "cases":
                result = rs.list_cases()
            elif action == "attempts":
                result = rs.list_attempts(args.result)
            elif action == "events":
                result = rs.list_events(args.kind)
            elif action == "candidates":
                result = rs.list_candidates()
            elif action == "coverage":
                record, created = rs.record_coverage(research._read(input_path()), args.worker)
                result = {"record": record, "created": created}
            elif action == "coverages":
                result = rs.list_coverage()
            elif action == "coverage-history":
                result = rs.list_coverage(item_id(), latest_only=False)
            elif action == "retest":
                record, created = rs.record_retest(item_id(), research._read(input_path()), args.worker)
                result = {"record": record, "created": created}
            elif action == "retests":
                result = rs.list_retests(args.id)
            elif action == "claim":
                result = rs.claim_case(item_id(), args.worker, args.reason, args.lease_seconds,
                                       offline=args.offline)
            elif action == "finish":
                result = rs.finish_attempt(item_id(), args.worker, research._read(input_path()))
            elif action == "assess":
                result = rs.assess_attempt(item_id(), args.worker, research._read(input_path()))
            elif action == "renew":
                result = rs.renew_attempt(item_id(), args.worker, args.lease_seconds)
            elif action == "reconcile":
                result = {"interrupted_attempts": rs.reconcile()}
            elif action == "history":
                result = rs.attempt_history(item_id())
            elif action == "artifact":
                result = rs.save_artifact(input_path(), args.redacted)
            elif action == "http":
                import research_http
                result = research_http.probe(rs, research._read(input_path()), args.worker)
            elif action == "run":
                import research_tools
                result = research_tools.run_command(rs, research._read(input_path()), args.worker)
            elif action == "diff":
                import research_diff
                result = research_diff.compare_responses(rs, research._read(input_path()), args.worker)
            elif action == "binary":
                import research_binary
                result = research_binary.inspect_binary(rs, research._read(input_path()), args.worker)
            elif action == "source":
                import research_source
                result = research_source.search_source(rs, research._read(input_path()), args.worker)
            elif action == "crash":
                import research_crash
                result = research_crash.record_crash(rs, research._read(input_path()), args.worker)
            elif action == "crashes":
                import research_crash
                result = research_crash.list_crashes(rs)
            elif action == "crash-triage":
                import research_crash
                result = research_crash.triage_crash(rs, item_id(), research._read(input_path()), args.worker)
            elif action == "candidate":
                result = rs.add_candidate(research._read(input_path()), args.creator)
            elif action == "review":
                result = rs.review_candidate(item_id(), research._read(input_path()), args.worker)
            elif action == "report":
                report = rs.report()
                if args.output:
                    path = Path(args.output)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(report, encoding="utf-8")
                    result = {"report": str(path)}
                else:
                    print(report, end="")
                    return 0
            else:
                raise research.ResearchError(f"未知研究命令：{action}")
    except research.ResearchError as exc:
        raise FGError(str(exc)) from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sapper", description="持续渗透研究指挥官")
    parser.add_argument("--store", default=DEFAULT_STORE, help="项目 .sapper 账本目录")
    parser.add_argument("--version", action="version", version=f"sapper {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    research_parser = commands.add_parser("research", help="持久化的渗透研究账本")
    research_parser.add_argument("action", choices=[
        "init", "status", "policy-refresh", "profile", "threat", "case", "prioritize",
        "cases", "attempts", "events", "candidates", "claim", "finish", "assess",
        "coverage", "coverages", "coverage-history", "retest", "retests",
        "renew", "reconcile", "history", "artifact", "http", "run", "diff", "binary",
        "source", "crash", "crashes", "crash-triage", "candidate", "review", "report",
    ])
    research_parser.add_argument("--policy", help="初始化时使用的项目配置文件")
    research_parser.add_argument("--file", help="JSON 输入或已检查的证据文件")
    research_parser.add_argument("--id", help="用例、尝试、候选、漏洞、覆盖单元或崩溃组 ID")
    research_parser.add_argument("--creator", default="user")
    research_parser.add_argument("--worker", default="user")
    research_parser.add_argument("--reason", help="重复执行用例的理由")
    research_parser.add_argument("--result", help="按结果筛选尝试")
    research_parser.add_argument("--kind", help="按类型筛选事件")
    research_parser.add_argument("--lease-seconds", type=int, default=900)
    research_parser.add_argument("--offline", action="store_true")
    research_parser.add_argument("--redacted", action="store_true")
    research_parser.add_argument("--output", help="写入生成的报告")
    research_parser.set_defaults(func=cmd_research)

    graph_parser = commands.add_parser("graph", help="读取共享事实、工作单和提示")
    graph_parser.add_argument("--format", choices=["json", "text"], default="json",
                              help="输出格式；默认 JSON")
    graph_parser.add_argument("--full", action="store_true", help="同时输出详细文档；默认只显示摘要")
    graph_parser.set_defaults(func=cmd_graph)
    status_parser = commands.add_parser("status", help="查看共享事实图的工作单摘要")
    status_parser.set_defaults(func=cmd_status)
    show_parser = commands.add_parser("show", help="读取事实图节点完整 JSON")
    show_parser.add_argument("kind", choices=["project", "fact", "intent", "hint"])
    show_parser.add_argument("id", nargs="?")
    show_parser.set_defaults(func=cmd_show)
    doc_parser = commands.add_parser("doc", help="读取事实或工作单的详细文档")
    doc_parser.add_argument("id")
    doc_parser.set_defaults(func=cmd_doc)
    fact_parser = commands.add_parser("fact", help="记录已确认的渗透研究观察")
    fact_parser.add_argument("description")
    fact_parser.add_argument("--title", "-t", help="简短中文标题")
    fact_parser.add_argument("--doc", help="详细说明；不得包含未脱敏的秘密")
    fact_parser.add_argument("--doc-file", help="从文件读取详细说明")
    fact_parser.add_argument("--kind", "-k", choices=sorted(FACT_KINDS), default="note")
    fact_parser.add_argument("--creator", default="user")
    fact_parser.add_argument("--data", "-d", action="append", default=[], help="key=value 格式的附加信息")
    fact_parser.set_defaults(func=cmd_fact)
    intent_parser = commands.add_parser("intent", help="记录渗透研究工作单")
    intent_parser.add_argument("description")
    intent_parser.add_argument("--title", "-t", help="简短中文标题")
    intent_parser.add_argument("--doc", help="详细任务说明")
    intent_parser.add_argument("--doc-file", help="从文件读取详细任务说明")
    intent_parser.add_argument("--from", dest="from_ids", action="append", default=[])
    intent_parser.add_argument("--creator", default="user")
    intent_parser.set_defaults(func=cmd_intent)
    frontier_parser = commands.add_parser("frontier", help="列出未领取的共享工作单")
    frontier_parser.set_defaults(func=cmd_frontier)
    pick_parser = commands.add_parser("pick", help="选取最早的未领取工作单")
    pick_parser.add_argument("--claim", action="store_true", help="同时原子领取")
    pick_parser.add_argument("--worker", help="领取者名称")
    pick_parser.set_defaults(func=cmd_pick)
    claim_parser = commands.add_parser("claim", help="领取共享事实图工作单")
    claim_parser.add_argument("id")
    claim_parser.add_argument("--worker", required=True)
    claim_parser.set_defaults(func=cmd_claim)
    release_parser = commands.add_parser("release", help="释放共享事实图工作单")
    release_parser.add_argument("id")
    release_parser.add_argument("--worker", required=True)
    release_parser.set_defaults(func=cmd_release)
    done_parser = commands.add_parser("done", help="用已确认事实结束工作单")
    done_parser.add_argument("intent_id", nargs="?", help="工作单 ID；也可使用 --id")
    done_parser.add_argument("--id")
    done_parser.add_argument("--fact", required=True)
    done_parser.add_argument("--title", "-t", help="结果事实的简短中文标题")
    done_parser.add_argument("--doc", help="结果事实的详细说明")
    done_parser.add_argument("--doc-file", help="从文件读取详细说明")
    done_parser.add_argument("--kind", choices=sorted(FACT_KINDS), default="note")
    done_parser.add_argument("--worker", required=True)
    done_parser.set_defaults(func=cmd_done)
    hint_parser = commands.add_parser("hint", help="写入或列出持久协作提示")
    hint_parser.add_argument("content", nargs="?")
    hint_parser.add_argument("--creator", default="user")
    hint_parser.add_argument("--list", action="store_true")
    hint_parser.set_defaults(func=cmd_hint)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FGError as exc:
        sys.stderr.write(f"sapper: {exc}\n")
        return 1
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
