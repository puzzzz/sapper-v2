#!/usr/bin/env python3
"""Sapper 持续渗透研究账本和共享事实图。

.sapper 目录中的节点逐条保存为 JSON；指挥官、工作者和研究记录共用
fcntl 文件锁。运行时只有持续渗透研究这一种工作流。
"""
from __future__ import annotations

import argparse
import difflib
import fcntl
import json
import os
import re
import shlex
import subprocess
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
        return self._list_nodes(self.facts_dir)

    def list_intents(self) -> list[dict]:
        return self._list_nodes(self.intents_dir)

    def _list_nodes(self, directory: Path) -> list[dict]:
        """保留可读历史；坏节点交给 validate 报告，不使整轮工作中断。"""
        result = []
        for path in sorted(directory.glob("*.json")):
            try:
                node = read_json(path)
                if node.get("id") != path.stem:
                    raise FGError("文件名与节点 ID 不一致")
                result.append(node)
            except FGError as exc:
                print(f"sapper: 警告：跳过损坏节点 {path}：{exc}", file=sys.stderr)
        return result

    def frontier(self) -> list[dict]:
        fact_ids = {fact["id"] for fact in self.list_facts()}
        return [intent for intent in self.list_intents()
                if intent.get("to") is None and not intent.get("worker")
                and set(intent.get("from", [])).issubset(fact_ids)]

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
            if not set(intent.get("from", [])).issubset({fact["id"] for fact in self.list_facts()}):
                raise FGError("工作单依赖的事实缺失")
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
            fact_ids = {fact["id"] for fact in self.list_facts()}
            for path in sorted(self.intents_dir.glob("*.json")):
                try:
                    intent = read_json(path)
                except FGError:
                    continue
                if intent.get("to") is not None or intent.get("worker"):
                    continue
                if not set(intent.get("from", [])).issubset(fact_ids):
                    continue
                if worker:
                    intent.update({"worker": worker.strip(), "status": "claimed"})
                    atomic_write_json(path, intent)
                return intent
        raise FGError("没有可领取的工作单")

    def list_hints(self) -> list[dict]:
        return self._list_nodes(self.hints_dir)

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
                   title: str | None = None, doc: str | None = None,
                   asset_id: str | None = None) -> dict:
        if not description.strip() or not creator.strip():
            raise FGError("工作单需要说明和创建者")
        if not isinstance(from_ids, list) or any(not NODE_ID.fullmatch(fid) for fid in from_ids):
            raise FGError("工作单的 from_ids 必须是事实 ID")
        if asset_id is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+", asset_id):
            raise FGError("工作单资产 ID 无效")
        with self.locked():
            facts = {fact["id"] for fact in self.list_facts()}
            if any(fid not in facts or fid == "goal" for fid in from_ids):
                raise FGError("工作单引用了不存在的事实或项目目标")
            iid = self._next_id("intent", "i")
            intent = {"id": iid, "from": list(dict.fromkeys(from_ids)), "to": None,
                      "description": description.strip(), "creator": creator.strip(),
                      "title": title.strip() if title else None, "doc": doc.strip() if doc else None,
                      "asset_id": asset_id,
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
    operations = sum((args.set is not None, bool(args.set_file), args.edit))
    if operations > 1:
        raise FGError("--set、--set-file 和 --edit 只能使用一个")
    for kind in ("fact", "intent"):
        directory = store.facts_dir if kind == "fact" else store.intents_dir
        path = directory / f"{args.id}.json"
        if path.exists():
            node = read_json(path)
            if operations:
                if args.set_file:
                    try:
                        new_doc = Path(args.set_file).read_text(encoding="utf-8")
                    except OSError as exc:
                        raise FGError(f"无法读取文档文件：{exc}") from exc
                elif args.edit:
                    descriptor, name = tempfile.mkstemp(prefix="sapper-doc-", suffix=".md")
                    try:
                        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                            stream.write(node.get("doc") or "")
                        editor = shlex.split(os.environ.get("EDITOR") or os.environ.get("VISUAL") or "vi")
                        if not editor:
                            raise FGError("编辑器命令为空")
                        subprocess.run([*editor, name], check=True)
                        new_doc = Path(name).read_text(encoding="utf-8")
                    except (OSError, subprocess.CalledProcessError) as exc:
                        raise FGError(f"编辑文档失败：{exc}") from exc
                    finally:
                        Path(name).unlink(missing_ok=True)
                else:
                    new_doc = args.set
                with store.locked():
                    latest = read_json(path)
                    if latest.get("doc") != node.get("doc"):
                        raise FGError("文档已由其他工作者更新；请重新读取后再写入")
                    latest["doc"] = new_doc.strip() or None
                    atomic_write_json(path, latest)
                print(f"已更新 {args.id} 的详细文档")
                return 0
            if not node.get("doc"):
                raise FGError(f"节点 {args.id} 没有详细文档")
            print(node["doc"])
            return 0
    raise FGError(f"节点不存在：{args.id}")


def _recall_tokens(value: str) -> set[str]:
    result = set()
    for word in re.findall(r"[\w一-鿿]+", value.lower()):
        if any("一" <= char <= "鿿" for char in word):
            result.update(word)
        else:
            result.add(word)
    return result


def recall_nodes(store: Store, query: str, limit: int = 5, kind: str = "all") -> list[dict]:
    query_tokens = _recall_tokens(query)
    if not query_tokens:
        return []
    nodes = []
    if kind in ("all", "fact"):
        nodes.extend(("fact", node) for node in store.list_facts() if node.get("id") != "goal")
    if kind in ("all", "intent"):
        nodes.extend(("intent", node) for node in store.list_intents())
    matches = []
    for node_kind, node in nodes:
        title = str(node.get("title") or "")
        description = str(node.get("description") or "")
        haystack = f"{title} {title} {description}".lower()
        overlap = len(query_tokens & _recall_tokens(haystack))
        ratio = difflib.SequenceMatcher(None, query.lower(), haystack).ratio()
        score = (overlap / len(query_tokens) + 0.2 * ratio) if overlap else (ratio if ratio >= 0.45 else 0)
        if score > 0:
            matches.append({"id": node["id"], "kind": node_kind, "title": node.get("title"),
                            "description": description, "has_doc": bool(node.get("doc")),
                            "score": round(score, 3)})
    matches.sort(key=lambda item: (-item["score"], item["id"]))
    return matches[:limit]


def cmd_recall(args) -> int:
    store = Store(Path(args.store))
    store.require()
    if args.limit < 1 or args.limit > 100:
        raise FGError("--limit 必须在 1 至 100 之间")
    matches = recall_nodes(store, args.query, args.limit, args.kind)
    if args.json:
        print(json.dumps(matches, ensure_ascii=False, indent=2))
    else:
        for item in matches:
            print(f"{item['id']} [{item['kind']}] {item['title'] or item['description']}  分数={item['score']:.3f}")
        if not matches:
            print("没有找到相似的既往记录")
    return 0


def cmd_validate(args) -> int:
    store = Store(Path(args.store))
    store.require()
    errors = []
    project = store.load_project()
    if project.get("status") != "active":
        errors.append("长期项目状态应为 active")
    nodes = {}
    for kind, directory in (("fact", store.facts_dir), ("intent", store.intents_dir),
                            ("hint", store.hints_dir)):
        nodes[kind] = {}
        for path in sorted(directory.glob("*.json")):
            try:
                node = read_json(path)
                if node.get("id") != path.stem or not NODE_ID.fullmatch(str(node.get("id", ""))):
                    raise FGError("文件名或节点 ID 无效")
                nodes[kind][node["id"]] = node
            except FGError as exc:
                errors.append(f"{path}: {exc}")
    facts = nodes["fact"]
    intents = nodes["intent"]
    if "goal" not in facts or facts["goal"].get("description") != project.get("goal"):
        errors.append("项目目标事实缺失或与项目目标不一致")
    for intent_id, intent in intents.items():
        sources = intent.get("from")
        if not isinstance(sources, list) or any(fid not in facts or fid == "goal" for fid in sources):
            errors.append(f"{intent_id}: from 引用了不存在的事实")
        target = intent.get("to")
        if target is not None and (target not in facts or facts[target].get("source_intent") != intent_id):
            errors.append(f"{intent_id}: 结果事实或反向引用无效")
    for fact_id, fact in facts.items():
        source = fact.get("source_intent")
        if source is not None and (source not in intents or intents[source].get("to") != fact_id):
            errors.append(f"{fact_id}: 来源工作单或反向引用无效")
    for error in errors:
        print(error)
    print(f"图检查：{len(errors)} 个问题")
    return 1 if errors else 0


def cmd_setup(args) -> int:
    from project_hooks import read_settings, update
    from research import ResearchStore, ResearchError, validate_policy

    project_dir = Path.cwd()
    store = Store(Path(args.store))
    settings = project_dir / ".claude" / "settings.json"
    try:
        read_settings(settings)
        policy_path = Path(args.policy).resolve()
        policy = validate_policy(read_json(policy_path))
        if store.root.resolve() in policy_path.parents:
            raise FGError("项目配置文件必须位于账本目录之外")
        if not store.exists():
            store.init("pentest", f"持续评估授权项目 {policy['id']}")
        rs = ResearchStore(store)
        if not rs.policy_ref.exists():
            rs.init_policy(policy_path)
        else:
            current, _ = rs.load_policy()
            if current["id"] != policy["id"]:
                raise FGError("现有账本的项目 ID 与配置文件不一致")
        update(project_dir, True)
    except (OSError, ValueError, ResearchError) as exc:
        raise FGError(str(exc)) from exc
    if args.agents:
        agents = project_dir / "AGENTS.md"
        if not agents.exists():
            source = Path(__file__).resolve().parent.parent / "AGENTS.md"
            agents.write_text("<!-- SAPPER_PENTEST_GENERATED -->\n" + source.read_text(encoding="utf-8"), encoding="utf-8")
    print(f"已启用项目级长期记忆：{store.root}")
    return 0


def cmd_teardown(args) -> int:
    from project_hooks import update

    try:
        update(Path.cwd(), False)
    except (OSError, ValueError) as exc:
        raise FGError(str(exc)) from exc
    agents = Path.cwd() / "AGENTS.md"
    if agents.exists() and agents.read_text(encoding="utf-8").startswith("<!-- SAPPER_PENTEST_GENERATED -->"):
        agents.unlink()
    print("已停用当前目录的 Sapper 项目钩子；研究账本保留")
    return 0


def cmd_dispatch(args) -> int:
    from graph_agents import AgentError, dispatch

    store = Store(Path(args.store))
    store.require()
    try:
        result = dispatch(store, args)
    except AgentError as exc:
        raise FGError(str(exc)) from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if args.target == "verify" and result.get("verified") is False else 0


def cmd_auto(args) -> int:
    from graph_agents import AgentError, auto

    store = Store(Path(args.store))
    store.require()
    try:
        result = auto(store, args)
    except AgentError as exc:
        raise FGError(str(exc)) from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") in ("handoff", None) else 1


def cmd_brainstorm_pick(args) -> int:
    from graph_agents import AgentError, brainstorm_pick

    store = Store(Path(args.store))
    store.require()
    try:
        result = brainstorm_pick(store, args.id, args.worker)
    except AgentError as exc:
        raise FGError(str(exc)) from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_kb(args) -> int:
    from kb import KBError, KnowledgeBase, import_markdown

    base = Path(args.root) if args.root else KnowledgeBase.default_root()
    kb = KnowledgeBase(base)
    try:
        if args.action == "root":
            print(kb.root)
            return 0
        if args.action == "list":
            result = [{"id": item["id"], "title": item.get("title"),
                       "tags": item.get("tags", [])} for item in kb.list_entries()]
        elif args.action == "search":
            if not args.value:
                raise KBError("search 需要查询词")
            result = kb.search(args.value, args.tag, args.limit)
        elif args.action == "show":
            if not args.value:
                raise KBError("show 需要条目 ID")
            result = kb.get(args.value)
        elif args.action == "add":
            if not args.file:
                raise KBError("add 需要 --file JSON")
            value = read_json(Path(args.file))
            result = kb.add(value.get("title", ""), value.get("description", ""),
                            value.get("detail", ""), value.get("commands", []),
                            value.get("tags", []), value.get("source", ""))
        elif args.action == "import":
            if not args.file:
                raise KBError("import 需要 --file Markdown")
            value = import_markdown(Path(args.file), [args.tag] if args.tag else [], args.source or "")
            result = kb.add(**value)
        else:
            raise KBError("未知知识库操作")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (KBError, OSError, ValueError) as exc:
        raise FGError(str(exc)) from exc


def cmd_view(args) -> int:
    from graph_view import render, serve, snapshot

    store = Store(Path(args.store))
    store.require()
    if args.serve:
        try:
            serve(store, args.host, args.port)
        except (OSError, ValueError) as exc:
            raise FGError(str(exc)) from exc
    elif args.print:
        print(render(store))
    else:
        try:
            path = snapshot(store, Path(args.out) if args.out else store.root.parent / "sapper-graph.html")
        except OSError as exc:
            raise FGError(f"无法写入事实图页面：{exc}") from exc
        print(f"已写入只读事实图：{path}")
    return 0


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
                              args.title, read_doc_arg(args), args.asset)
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
            elif action == "exploit":
                import research_delivery
                result = research_delivery.record_exploit(rs, item_id(),
                                                          research._read(input_path()), args.worker)
            elif action == "exploits":
                import research_delivery
                result = research_delivery.list_exploits(rs, args.id)
            elif action == "deliver":
                import research_delivery
                if not args.output:
                    raise research.ResearchError("deliver 需要 --output 交付目录")
                result = research_delivery.deliver(rs, research._read(input_path()), Path(args.output))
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
        "exploit", "exploits", "deliver",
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
    research_parser.add_argument("--output", help="report 写入报告文件；deliver 写入新的交付目录")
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
    doc_parser.add_argument("--set", help="补写或替换详细文档")
    doc_parser.add_argument("--set-file", help="从文件补写详细文档")
    doc_parser.add_argument("--edit", action="store_true", help="用本地编辑器修改详细文档")
    doc_parser.set_defaults(func=cmd_doc)
    recall_parser = commands.add_parser("recall", help="按标题和摘要检索相似既往工作")
    recall_parser.add_argument("query")
    recall_parser.add_argument("--kind", choices=["all", "fact", "intent"], default="all")
    recall_parser.add_argument("--limit", type=int, default=5)
    recall_parser.add_argument("--json", action="store_true")
    recall_parser.set_defaults(func=cmd_recall)
    validate_parser = commands.add_parser("validate", help="按需诊断事实图损坏和悬空引用")
    validate_parser.set_defaults(func=cmd_validate)
    setup_parser = commands.add_parser("setup", help="为当前 pentest 项目启用项目级上下文钩子")
    setup_parser.add_argument("--policy", required=True, help="项目配置文件路径")
    setup_parser.add_argument("--agents", action="store_true", help="在没有 AGENTS.md 时写入中文说明")
    setup_parser.set_defaults(func=cmd_setup)
    teardown_parser = commands.add_parser("teardown", help="停用当前目录的项目级钩子，保留账本")
    teardown_parser.set_defaults(func=cmd_teardown)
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
    intent_parser.add_argument("--asset", help="限定工作单所属的授权资产")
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
    dispatch_parser = commands.add_parser("dispatch", help="结构化规划、执行、复核或盲点审查")
    dispatch_parser.add_argument("target", help="reason、brainstorm、blindspot、verify 或工作单 ID")
    dispatch_parser.add_argument("--intent", help="verify 时指定工作单 ID")
    dispatch_parser.add_argument("--asset", help="限定本轮资产")
    dispatch_parser.add_argument("--engine", choices=["claude", "codex"], default="claude")
    dispatch_parser.add_argument("--model", default="")
    dispatch_parser.add_argument("--codex-provider", default="", help="Codex 已配置的 model_provider 名称")
    dispatch_parser.add_argument("--timeout", type=int, default=600)
    dispatch_parser.add_argument("--worker", default="")
    dispatch_parser.add_argument("--role-file")
    dispatch_parser.add_argument("--mission-file")
    dispatch_parser.add_argument("--dry-run", action="store_true")
    dispatch_parser.set_defaults(func=cmd_dispatch)
    brainstorm_parser = commands.add_parser("brainstorm-pick", help="将一个待选研究方案转为工作单")
    brainstorm_parser.add_argument("id")
    brainstorm_parser.add_argument("--worker", default="user")
    brainstorm_parser.set_defaults(func=cmd_brainstorm_pick)
    kb_parser = commands.add_parser("kb", help="离线渗透研究参考；内容需按当前目标核实")
    kb_parser.add_argument("action", choices=["search", "show", "list", "add", "import", "root"])
    kb_parser.add_argument("value", nargs="?", help="查询词或条目 ID")
    kb_parser.add_argument("--root")
    kb_parser.add_argument("--tag")
    kb_parser.add_argument("--limit", type=int, default=5)
    kb_parser.add_argument("--file")
    kb_parser.add_argument("--source")
    kb_parser.set_defaults(func=cmd_kb)
    view_parser = commands.add_parser("view", help="生成或在本机展示只读事实图页面")
    view_parser.add_argument("--serve", action="store_true")
    view_parser.add_argument("--print", action="store_true")
    view_parser.add_argument("--out")
    view_parser.add_argument("--host", default="127.0.0.1")
    view_parser.add_argument("--port", type=int, default=8765)
    view_parser.set_defaults(func=cmd_view)
    auto_parser = commands.add_parser("auto", help="对单一授权资产运行有界研究闭环并交接")
    auto_parser.add_argument("--asset", required=True)
    auto_parser.add_argument("--minutes", type=int, default=15)
    auto_parser.add_argument("--max-cycles", type=int, default=6)
    auto_parser.add_argument("--max-intents-per-cycle", type=int, default=2)
    auto_parser.add_argument("--engine", choices=["claude", "codex"], default="claude")
    auto_parser.add_argument("--model", default="")
    auto_parser.add_argument("--codex-provider", default="", help="Codex 已配置的 model_provider 名称")
    auto_parser.add_argument("--timeout", type=int, default=600)
    auto_parser.add_argument("--worker", default="")
    auto_parser.add_argument("--role-file")
    auto_parser.add_argument("--mission-file")
    auto_parser.add_argument("--dry-run", action="store_true")
    auto_parser.set_defaults(func=cmd_auto, target="reason", intent=None)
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
