#!/usr/bin/env python3
"""独立 Web 控制层：填写项目、启动既有指挥官容器、读取现有账本。"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "lib"))
from graph_view import render as render_graph  # noqa: E402
from research import ResearchError, validate_policy  # noqa: E402
from sapper import FGError, Store  # noqa: E402

PROJECT_ID = re.compile(r"^[a-z][a-z0-9_-]{0,30}$")
PACKAGE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
WEB_URL = re.compile(r"https?://[^\s<>，,；;]+", re.IGNORECASE)
STATE_LABEL = {"running": "运行中", "exited": "已退出", "created": "已创建", "paused": "已暂停",
               "restarting": "重启中", "dead": "已停止", "尚未启动": "尚未启动"}
ACTION_LABEL = {"passive": "被动收集", "bounded_discovery": "限定发现", "test_account_read": "测试账号读取",
                "test_account_write": "测试账号写入", "capture_test_data": "保存脱敏测试数据",
                "local_analysis": "本地分析", "live_exploit": "验证性在线利用"}
TIER_LABEL = {"scout": "侦察兵", "soldier": "士兵", "general": "将军", "commander": "指挥官"}
ROLE_LABEL = {"recon": "产品情报员", "threat": "威胁建模员", "blackbox": "黑盒研究员",
              "binary": "二进制逆向员", "source": "源码辅助员", "verify": "独立验证者", "report": "报告员"}
DATA_ROOT = Path(os.environ.get("SAPPER_WEB_DATA_ROOT", "/var/lib/sapper-web"))
PROJECTS = DATA_ROOT / "projects"
MODELS = DATA_ROOT / "models"
IMAGE = os.environ.get("SAPPER_WEB_IMAGE", "sapper-pentest:latest")
PASSWORD = os.environ.get("SAPPER_WEB_PASSWORD", "")
CSRF_SECRET = os.environ.get("SAPPER_WEB_CSRF_SECRET", "")
HOST = os.environ.get("SAPPER_WEB_HOST", "127.0.0.1")
PORT = int(os.environ.get("SAPPER_WEB_PORT", "18766"))
CERT = os.environ.get("SAPPER_WEB_CERT", "")
KEY = os.environ.get("SAPPER_WEB_KEY", "")
STYLE = (Path(__file__).parent / "style.css").read_bytes()
APP_JS = (Path(__file__).parent / "app.js").read_bytes()


class WebError(Exception):
    pass


def esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def one(form: dict[str, list[str]], name: str) -> str:
    return form.get(name, [""])[0].strip()


def lines(value: str) -> list[str]:
    return [part.strip() for part in value.replace(",", "\n").splitlines() if part.strip()]


def safe_project(identifier: str) -> Path:
    if not PROJECT_ID.fullmatch(identifier):
        raise WebError("项目 ID 只能包含小写字母、数字、下划线和连字符")
    return PROJECTS / identifier


def safe_model(identifier: str) -> Path:
    if not PROJECT_ID.fullmatch(identifier):
        raise WebError("模型配置 ID 无效")
    return MODELS / identifier


def read_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise WebError("项目文件格式错误")
    return value


def model_profiles() -> list[dict]:
    profiles = []
    for directory in sorted(MODELS.iterdir()):
        if directory.is_dir() and PROJECT_ID.fullmatch(directory.name):
            try:
                profiles.append(read_json(directory / "profile.json"))
            except (OSError, ValueError, WebError):
                continue
    return profiles


def profile_config(identifier: str) -> tuple[dict, str]:
    directory = safe_model(identifier)
    if not (directory / "profile.json").is_file():
        raise WebError("请选择已保存的模型配置")
    return read_json(directory / "profile.json"), (directory / "model.env").read_text(encoding="utf-8")


def write_private(path: Path, content: str, mode: int = 0o600) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def shared_kb_root() -> Path:
    """跨任务只读参考库；新增条目由宿主机操作者审核后写入。"""
    root = DATA_ROOT / "knowledgebase"
    entries = root / "entries"
    entries.mkdir(mode=0o755, parents=True, exist_ok=True)
    root.chmod(0o755)
    entries.chmod(0o755)
    for source in (REPO / "kb" / "entries").glob("*.json"):
        target = entries / source.name
        if not target.exists():
            descriptor, temporary = tempfile.mkstemp(prefix=".kb-", dir=entries)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(source.read_bytes())
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temporary, 0o644)
                try:
                    os.link(temporary, target)
                except FileExistsError:
                    pass
            finally:
                Path(temporary).unlink(missing_ok=True)
    return root


def docker(*args: str, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(["docker", *args], text=True, capture_output=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WebError(f"Docker 操作失败：{exc}") from exc


def container_name(identifier: str) -> str:
    safe_project(identifier)
    return f"sapper-pentest-{identifier}"


def container_state(identifier: str) -> str:
    result = docker("inspect", "--format", "{{.State.Status}}", container_name(identifier))
    return result.stdout.strip() if result.returncode == 0 else "尚未启动"


def normalize_gateway(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise WebError("模型网关必须是 HTTPS 地址，且不能在 URL 中放凭据")
    if parsed.query or parsed.fragment:
        raise WebError("模型网关地址不能包含查询参数或片段")
    path = parsed.path.rstrip("/")
    if path and not path.endswith("/v1"):
        raise WebError("模型网关地址须以 /v1 结尾")
    return value.rstrip("/") + ("" if path else "/v1")


def chat_call(gateway: str, model: str, key: str, payload: dict) -> dict:
    if not model or not key:
        raise WebError("请先填写模型网关、模型 ID 和 API 密钥")
    request = urllib.request.Request(
        gateway + "/chat/completions",
        data=json.dumps({"model": model, "stream": False, **payload}).encode("utf-8"),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        raise WebError(f"模型网关返回 HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise WebError(f"模型网关连接失败：{type(exc).__name__}") from exc
    if not isinstance(result, dict) or not isinstance(result.get("choices"), list) or not result["choices"]:
        raise WebError("模型网关未返回有效的 Chat Completions 响应")
    message = result["choices"][0].get("message")
    if not isinstance(message, dict):
        raise WebError("模型网关响应缺少 message")
    return message


def model_probe(base_url: str, model: str, key: str) -> None:
    """用真实 Chat Completions 文本及工具调用确认 CSC 所需的两条基本路径。"""
    gateway = normalize_gateway(base_url)
    text_reply = chat_call(gateway, model, key, {"messages": [{"role": "user", "content": "只回复 OK"}]})
    if not isinstance(text_reply.get("content"), str) or not text_reply["content"].strip():
        raise WebError("模型文本调用未返回内容")
    tool_reply = chat_call(gateway, model, key, {
        "messages": [{"role": "user", "content": "请调用 probe 工具，把 value 设置为 ok。"}],
        "tools": [{"type": "function", "function": {"name": "probe", "description": "测试工具调用",
                  "parameters": {"type": "object", "properties": {"value": {"type": "string"}},
                                 "required": ["value"]}}}],
        "tool_choice": "auto",
    })
    calls = tool_reply.get("tool_calls")
    if isinstance(calls, list):
        for item in calls:
            function = item.get("function") if isinstance(item, dict) else None
            if isinstance(function, dict) and function.get("name") == "probe":
                try:
                    arguments = json.loads(function.get("arguments", ""))
                except (TypeError, ValueError):
                    continue
                if isinstance(arguments, dict) and arguments.get("value") == "ok":
                    return
    raise WebError("文本调用成功，但工具调用参数未通过")


def create_model(form: dict[str, list[str]]) -> str:
    name = one(form, "profile_name")
    if not name or len(name) > 80:
        raise WebError("模型配置名称不能为空，且不能超过 80 字")
    gateway = normalize_gateway(one(form, "model_base_url"))
    model, key = one(form, "model_id"), one(form, "model_key")
    tier_models = {tier: one(form, "model_" + tier) for tier in ("scout", "soldier", "general")}
    if not model or not key or any("\n" in value or "\r" in value or "\x00" in value
                                    for value in (gateway, model, key, *tier_models.values())):
        raise WebError("请填写有效的模型 ID 和 API 密钥")
    try:
        concurrency = int(one(form, "model_concurrency") or "8")
    except ValueError as exc:
        raise WebError("并发工作者数必须是整数") from exc
    if not 1 <= concurrency <= 32:
        raise WebError("并发工作者数必须在 1 到 32 之间")
    if any(item.get("name") == name for item in model_profiles()):
        raise WebError("模型配置名称已存在，请换一个名称")
    for candidate in dict.fromkeys((model, *tier_models.values())):
        if candidate:
            model_probe(gateway, candidate, key)
    identifier = f"model-{secrets.token_hex(4)}"
    directory = safe_model(identifier)
    directory.mkdir(mode=0o700)
    profile = {"id": identifier, "name": name, "model_base_url": gateway,
               "model_id": model, "model_concurrency": concurrency,
               "tier_models": tier_models,
               "created_at": datetime.now(timezone.utc).isoformat()}
    env_text = (f"OPENAI_BASE_URL={gateway}\nOPENAI_API_KEY={key}\nSAPPER_MODEL={model}\n"
                f"SAPPER_MAX_WORKERS={concurrency}\n")
    for tier, candidate in tier_models.items():
        if candidate:
            env_text += f"SAPPER_MODEL_{tier.upper()}={candidate}\n"
    write_private(directory / "profile.json", json.dumps(profile, ensure_ascii=False, indent=2) + "\n")
    write_private(directory / "model.env", env_text)
    return identifier


def extract_target_urls(context: str, gateway: str, model: str, key: str) -> list[str]:
    """从自由文本中识别测试入口；只接受在原文中出现过的 URL。"""
    candidates = []
    for line in context.splitlines():
        if re.search(r"产品介绍|代码仓库|源码仓库|参考文档|参考资料|介绍[：:]", line) \
                and not re.search(r"测试目标|目标环境|Web|web|控制台|用户面", line):
            continue
        candidates.extend(match.group(0).rstrip(")）]。") for match in WEB_URL.finditer(line))
    candidates = list(dict.fromkeys(candidates))
    if not candidates:
        return []
    instructions = (
        "你是项目输入整理员，只负责从操作者原文识别明确作为本次渗透测试目标的 Web URL。"
        "产品介绍、参考文档、代码仓库地址不是测试目标；SSH 地址只保留在原始上下文，"
        "不要伪装成 Web 入口。不要根据 IP 或域名猜测新 URL。"
        "必须调用 select_targets 工具，只填原文出现的完整 URL，不要输出凭据。"
    )
    response = chat_call(gateway, model, key, {
        "messages": [{"role": "system", "content": instructions},
                     {"role": "user", "content": context}],
        "tools": [{"type": "function", "function": {
            "name": "select_targets", "description": "选择本次明确授权的 Web 测试入口",
            "parameters": {"type": "object", "properties": {"urls": {
                "type": "array", "items": {"type": "string", "enum": candidates}}},
                "required": ["urls"]}}}],
        "tool_choice": "auto",
    })
    calls = response.get("tool_calls")
    if isinstance(calls, list):
        for item in calls:
            function = item.get("function") if isinstance(item, dict) else None
            if not isinstance(function, dict) or function.get("name") != "select_targets":
                continue
            try:
                selected = json.loads(function.get("arguments", "")).get("urls")
            except (AttributeError, TypeError, ValueError):
                continue
            if isinstance(selected, list) and all(isinstance(url, str) and url in candidates for url in selected):
                return list(dict.fromkeys(selected))
    raise WebError("模型没有可靠地识别测试入口；请在任务描述中明确指出要测试的 Web 地址")


def context_values(context: str, *labels: str) -> list[str]:
    pattern = re.compile(r"^\s*(?:" + "|".join(map(re.escape, labels)) + r")\s*[：:]\s*(.+?)\s*$")
    return [match.group(1).strip() for line in context.splitlines()
            if (match := pattern.match(line))]


def _container_mount(host_value: str, destination: str, mounts: list[list[str]]) -> str:
    path = Path(host_value)
    if not path.is_absolute() or not path.exists():
        raise WebError(f"源码或资料路径不存在：{host_value}")
    resolved = path.resolve()
    mounts.append([str(resolved), destination])
    return destination


def prepare_project(form: dict[str, list[str]]) -> tuple[dict, dict, str, str]:
    task_name = one(form, "task_name")
    if not task_name or len(task_name) > 100:
        raise WebError("任务名称不能为空，且不能超过 100 字")
    context = one(form, "task_context")
    if not context or len(context) > 60000:
        raise WebError("请填写不超过 60000 字的任务上下文")
    profile_id = one(form, "model_profile")
    profile, env_text = profile_config(profile_id)
    fallback_id = one(form, "fallback_profile")
    fallback_name = ""
    if fallback_id:
        if fallback_id == profile_id:
            raise WebError("后备模型配置需要与主模型不同")
        fallback, fallback_env = profile_config(fallback_id)
        fallback_key = next((line.split("=", 1)[1] for line in fallback_env.splitlines()
                             if line.startswith("OPENAI_API_KEY=")), "")
        if not fallback_key:
            raise WebError("后备模型配置缺少 API 密钥")
        fallback_name = fallback["name"]
        backup_entry = {"gateway": "fallback_1", "base_url": fallback["model_base_url"],
                        "api_key": fallback_key, "model": fallback["model_id"],
                        "models": fallback.get("tier_models", {})}
        env_text += "SAPPER_KEY_POOL=" + json.dumps([backup_entry], ensure_ascii=False,
                                                     separators=(",", ":")) + "\n"
        env_text += 'SAPPER_FALLBACK_GATEWAYS={"default":["fallback_1"]}\n'
    gateway = profile["model_base_url"]
    model = profile["model_id"]
    model_concurrency = profile["model_concurrency"]
    key = next((line.split("=", 1)[1] for line in env_text.splitlines()
                if line.startswith("OPENAI_API_KEY=")), "")
    if not key:
        raise WebError("所选模型配置缺少 API 密钥")
    identifier = f"pentest-{datetime.now(timezone.utc):%y%m%d}-{secrets.token_hex(3)}"
    safe_project(identifier)
    refs = context_values(context, "授权依据", "授权编号", "授权单号")
    authorization_ref = refs[0] if refs else "Web 操作者提交任务：" + identifier
    input_notes: list[str] = []
    try:
        raw_urls = extract_target_urls(context, gateway, model, key)
    except WebError as exc:
        # 入口提取只是给专用 HTTP 工具准备结构化线索，不能阻断自由文本任务。
        raw_urls = []
        input_notes.append(f"Web 入口结构化未完成：{exc}；原文已交给指挥官拆解")
    binary_paths = context_values(context, "二进制样本", "样本路径")
    allowed_ips = lines("\n".join(context_values(context, "允许IP", "允许 IP", "目标IP段")))
    excluded_paths = lines("\n".join(context_values(context, "排除路径")))
    # 每个任务都有原文环境资产。识别出的 Web/二进制入口是其补充，不是启动前提。
    targets: list[dict] = [{"id": "environment-1", "type": "environment",
                            "context_document": "/work/inputs/context.md"}]
    for raw in dict.fromkeys(raw_urls):
        try:
            parsed = urlsplit(raw)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            input_notes.append("有一条 Web 地址未能结构化；原文仍交给指挥官")
            continue
        if (parsed.scheme not in {"http", "https"} or not host or parsed.username or parsed.password
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) or ".." in host):
            input_notes.append("有一条 Web 地址未能结构化；原文仍交给指挥官")
            continue
        targets.append({"id": f"web-{len(targets) + 1}", "type": "web", "scheme": parsed.scheme,
                        "host": host, "ports": [port], "allowed_ips": allowed_ips,
                        "excluded_paths": excluded_paths})
    mounts: list[list[str]] = []
    for raw in binary_paths:
        sample = Path(raw.strip('"\''))
        if not sample.is_absolute() or not sample.is_file():
            input_notes.append("有一条本地二进制样本路径不可读取；已保留在任务原文中")
            continue
        digest = hashlib.sha256()
        with sample.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        target_id = f"binary-{len([t for t in targets if t['type'] == 'binary']) + 1}"
        mapped = _container_mount(str(sample), f"/work/inputs/{target_id}", mounts)
        targets.append({"id": target_id, "type": "binary", "sha256": digest.hexdigest(),
                        "sample_path": mapped})
    repositories = []
    for index, source in enumerate(context_values(context, "源码目录", "代码目录", "仓库路径"), 1):
        source_path = Path(source.strip('"\''))
        if not source_path.is_absolute() or not source_path.is_dir():
            input_notes.append("有一条本地源码目录不可读取；已保留在任务原文中")
            continue
        mapped = _container_mount(str(source_path), f"/work/inputs/source-{index}", mounts)
        repositories.append({"asset_id": targets[0]["id"], "path": mapped})
    documents = ["/work/inputs/context.md"]
    for index, source in enumerate(context_values(context, "资料路径", "参考资料"), 1):
        try:
            documents.append(_container_mount(source.strip('"\''), f"/work/inputs/document-{index}", mounts))
        except WebError:
            input_notes.append("有一条本地资料路径不可读取；已保留在任务原文中")
    policy: dict = {"id": identifier, "mode": "pentest", "authorization_ref": authorization_ref,
                    "targets": targets, "inputs": {"business_background": {"document_paths": documents}},
                    "allowed_actions": [],
                    "excluded_hosts": lines("\n".join(context_values(context, "排除主机"))),
                    "limits": {"requests_per_second": 1, "concurrent_requests": 1}}
    if repositories:
        policy["inputs"]["source_repositories"] = repositories
    starts = context_values(context, "授权开始")
    ends = context_values(context, "授权结束")
    if starts or ends:
        if len(starts) != 1 or len(ends) != 1:
            raise WebError("授权时间窗口需要各写一行「授权开始」和「授权结束」")
        policy["window"] = {"start": starts[0], "end": ends[0]}
    rps = context_values(context, "每秒请求上限")
    concurrency = context_values(context, "并发请求上限")
    try:
        if rps:
            policy["limits"]["requests_per_second"] = float(rps[0])
        if concurrency:
            policy["limits"]["concurrent_requests"] = int(concurrency[0])
    except ValueError as exc:
        raise WebError("请求速率和并发数必须是数字") from exc
    if not math.isfinite(policy["limits"]["requests_per_second"]):
        raise WebError("每秒请求上限必须是有限数值")
    try:
        validate_policy(policy)
    except ResearchError as exc:
        raise WebError(str(exc)) from exc
    metadata = {"id": identifier, "name": task_name, "model_base_url": gateway, "model_id": model,
                "model_profile": profile_id, "model_profile_name": profile["name"],
                "fallback_profile": fallback_id, "fallback_profile_name": fallback_name,
                "model_concurrency": model_concurrency,
                "input_notes": input_notes,
                "mounts": mounts, "created_at": datetime.now(timezone.utc).isoformat()}
    return policy, metadata, env_text, context


def create_project(form: dict[str, list[str]]) -> str:
    policy, metadata, env_text, context = prepare_project(form)
    identifier = policy["id"]
    directory = safe_project(identifier)
    if directory.exists() or directory.is_symlink():
        raise WebError("项目 ID 已存在")
    directory.mkdir(mode=0o700, parents=False)
    write_private(directory / "policy.json", json.dumps(policy, ensure_ascii=False, indent=2) + "\n", 0o644)
    write_private(directory / "metadata.json", json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
    write_private(directory / "model.env", env_text)
    context_path = directory / "context.md"
    write_private(context_path, context + "\n")
    os.chown(context_path, 1000, 1000)
    runs = directory / "runs"
    runs.mkdir(mode=0o700)
    os.chown(runs, 1000, 1000)
    deliveries = directory / "deliveries"
    deliveries.mkdir(mode=0o700)
    os.chown(deliveries, 1000, 1000)
    return identifier


def start_project(identifier: str) -> None:
    directory = safe_project(identifier)
    if not (directory / "metadata.json").is_file():
        raise WebError("项目不存在")
    state = container_state(identifier)
    if state == "running":
        return
    if state != "尚未启动":
        result = docker("start", container_name(identifier), timeout=40)
    else:
        if docker("image", "inspect", IMAGE).returncode:
            raise WebError(f"指挥官镜像 {IMAGE} 尚未构建")
        metadata = read_json(directory / "metadata.json")
        args = ["run", "-d", "--name", container_name(identifier), "--restart", "unless-stopped",
                "--env-file", str(directory / "model.env"),
                "-e", "SAPPER_POLICY_PATH=/work/engagement.json",
                "-e", "SAPPER_DELIVERIES_DIR=/work/deliveries",
                "-e", "SAPPER_KB_ROOT=/work/knowledgebase",
                "-v", f"{directory / 'policy.json'}:/work/engagement.json:ro",
                "-v", f"{directory / 'context.md'}:/work/inputs/context.md:ro",
                "-v", f"{directory / 'runs'}:/work/runs",
                "-v", f"{directory / 'deliveries'}:/work/deliveries",
                "-v", f"{shared_kb_root()}:/work/knowledgebase:ro"]
        for source, destination in metadata.get("mounts", []):
            args += ["-v", f"{source}:{destination}:ro"]
        result = docker(*args, IMAGE, timeout=60)
    if result.returncode:
        raise WebError("指挥官启动失败：" + (result.stderr or result.stdout).strip()[-400:])


def stop_project(identifier: str) -> None:
    if not (safe_project(identifier) / "metadata.json").is_file():
        raise WebError("项目不存在")
    if container_state(identifier) == "running":
        result = docker("stop", "--time", "15", container_name(identifier), timeout=35)
        if result.returncode:
            raise WebError("指挥官停止失败：" + result.stderr.strip()[-300:])


def detail_data(identifier: str) -> tuple[dict, dict, str, dict, dict, str]:
    directory = safe_project(identifier)
    metadata = read_json(directory / "metadata.json")
    policy = read_json(directory / "policy.json")
    state = container_state(identifier)
    store = directory / "runs" / identifier / ".sapper"
    status: dict = {}
    if (store / "project.json").exists():
        result = subprocess.run([sys.executable, str(REPO / "lib" / "sapper.py"),
                                 "--store", str(store), "research", "status"],
                                capture_output=True, text=True, timeout=10, check=False)
        if result.returncode == 0:
            status = json.loads(result.stdout)
    board: dict = {}
    if state == "running":
        result = docker("exec", "-e", f"SAPPER_PENTEST_STORE=/work/runs/{identifier}/.sapper",
                        "-e", "SAPPER_ROOT=/work/runs", "-e", "SAPPER_POLICY_PATH=/work/engagement.json",
                        container_name(identifier), "/opt/sapper/docker/commander/worker.sh",
                        "board", "--json", timeout=12)
        if result.returncode == 0:
            try:
                board = json.loads(result.stdout)
            except ValueError:
                pass
    logs_result = docker("logs", "--tail", "80", container_name(identifier), timeout=10) \
        if state != "尚未启动" else None
    logs = (logs_result.stdout + logs_result.stderr)[-24000:] if logs_result else ""
    return metadata, policy, state, status, board, logs


def csrf_token() -> str:
    return hmac.new(CSRF_SECRET.encode(), b"sapper-web-form", hashlib.sha256).hexdigest()


def action_form(path: str, caption: str, danger: bool = False) -> str:
    cls = "danger" if danger else "button"
    return (f'<form method="post" action="{esc(path)}" class="inline">'
            f'<input type="hidden" name="csrf" value="{csrf_token()}">'
            f'<button class="{cls}" type="submit">{esc(caption)}</button></form>')


def page(title: str, body: str, message: str = "", error: bool = False) -> bytes:
    notice = f'<div class="notice {"error" if error else "ok"}">{esc(message)}</div>' if message else ""
    return (f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)} · Sapper</title><link rel="stylesheet" href="/style.css">'
            f'<script defer src="/app.js"></script></head>'
            f'<body><header class="top"><a class="brand" href="/">SAPPER <span>渗透研究控制台</span></a>'
            f'<nav><a href="/">项目</a><a href="/new">新建任务</a><a href="/models">模型配置</a></nav></header>'
            f'<main>{notice}{body}</main><footer>指挥官仍使用 CSC、tmux 和原有 JSON 账本。</footer>'
            f'</body></html>').encode("utf-8")


def dashboard(message: str = "", error: bool = False) -> bytes:
    rows = []
    for directory in sorted(PROJECTS.iterdir()):
        if not directory.is_dir() or not PROJECT_ID.fullmatch(directory.name):
            continue
        try:
            metadata = read_json(directory / "metadata.json")
            policy = read_json(directory / "policy.json")
            state = container_state(directory.name)
        except (OSError, ValueError, WebError):
            continue
        rows.append(f'<tr><td><a href="/projects/{esc(directory.name)}">{esc(metadata.get("name", directory.name))}</a></td>'
                    f'<td>{esc(", ".join(t.get("id", "") for t in policy["targets"]))}</td>'
                    f'<td>{esc(metadata.get("model_id"))}</td><td><span class="status">{esc(STATE_LABEL.get(state, state))}</span></td>'
                    f'<td><a href="/projects/{esc(directory.name)}">查看</a></td></tr>')
    listing = (f'<div class="card"><div class="cardhead"><h2>项目列表</h2><a class="button" href="/new">新建项目</a></div>'
               f'<div class="scroll"><table><thead><tr><th>项目</th><th>目标资产</th><th>模型</th><th>指挥官</th><th></th></tr></thead>'
               f'<tbody>{"".join(rows) if rows else "<tr><td colspan=5>尚无项目。请先填写目标和模型配置。</td></tr>"}</tbody>'
               f'</table></div></div>')
    return page("项目", '<section class="hero"><p class="eyebrow">PENTEST · COMMANDER</p>'
                '<h1>从目标环境开始，持续记录每一步研究</h1>'
                '<p>在网页创建授权项目，指挥官通过原有容器入口派工。黑盒为主，源码和二进制分析按需辅助。</p>'
                '<div class="heroactions"><a class="button" href="/new">创建任务</a>'
                '<a class="button subtle" href="/models">模型配置</a></div></section>'
                '<div class="stats"><div><strong>项目</strong><b>' + str(len(rows)) + '</b></div>'
                '<div><strong>引擎</strong><b>CSC</b></div><div><strong>运行方式</strong><b>长期任务</b></div></div>'
                + listing, message, error)


def input_box(name: str, label: str, placeholder: str = "", value: str = "", required: bool = False,
              kind: str = "text", hint: str = "") -> str:
    required_flag = " required" if required else ""
    hint_html = f'<small>{esc(hint)}</small>' if hint else ""
    return (f'<label><span>{esc(label)}</span><input name="{name}" type="{kind}"'
            f' placeholder="{esc(placeholder)}" value="{esc(value)}"{required_flag}>{hint_html}</label>')


def models_page(message: str = "", error: bool = False, form: dict[str, list[str]] | None = None) -> bytes:
    form = form or {}
    get = lambda name, default="": one(form, name) or default
    profiles = model_profiles()
    rows = "".join(f'<tr><td>{esc(item["name"])}</td><td>{esc(item["model_id"])}</td>'
                   f'<td>{esc(item["model_base_url"])}</td>'
                   f'<td>{esc(item["model_concurrency"])}</td>'
                   f'<td>{esc(" / ".join(item.get("tier_models", {}).get(tier) or "默认"
                                      for tier in ("scout", "soldier", "general")))}</td></tr>'
                   for item in profiles)
    body = f'''<div class="heading"><p class="eyebrow">模型配置</p><h1>保存模型，任务直接复用</h1>
<p>模型配置只需填写一次。保存前会检查文本回复和工具调用；任务创建时选择一个已保存的配置。</p></div>
<section class="card"><h2>已保存的模型</h2><div class="scroll"><table><thead><tr>
<th>配置名称</th><th>默认模型 ID</th><th>网关</th><th>并发工作者数</th><th>侦察／普通／攻坚</th></tr></thead><tbody>
{rows or '<tr><td colspan="5">尚无模型配置，请先在下方添加。</td></tr>'}</tbody></table></div></section>
<form method="post" action="/models" class="formgrid" autocomplete="off">
<input type="hidden" name="csrf" value="{csrf_token()}">
<section class="card"><h2>添加模型配置</h2><div class="fields">
{input_box("profile_name", "配置名称", "内网 DeepSeek", get("profile_name"), True)}
{input_box("model_base_url", "OpenAI 兼容网关 /v1", "https://gateway.example/v1", get("model_base_url"), True)}
{input_box("model_id", "模型 ID", "deepseek-v4.1-flash-local", get("model_id"), True)}
{input_box("model_key", "API 密钥", "仅存入服务器私有配置", "", True, "password")}
{input_box("model_concurrency", "并发工作者数", "8", get("model_concurrency", "8"), True, "number",
           "可同时运行 1–32 个工作者，指挥官另占一个模型会话。")}
{input_box("model_scout", "侦察兵模型 ID（可选）", "空白则用默认模型", get("model_scout"))}
{input_box("model_soldier", "士兵模型 ID（可选）", "空白则用默认模型", get("model_soldier"))}
{input_box("model_general", "将军模型 ID（可选）", "空白则用默认模型", get("model_general"))}
</div><div class="heroactions"><button class="button subtle" id="model-probe" type="button">测试模型连接</button>
<span id="model-probe-status" role="status" class="muted"></span></div>
<p class="muted">默认模型供指挥官和未单独指定的工作者使用。保存时会检查每个不同的模型 ID；密钥不在页面回显。已有任务使用创建时选中的配置副本。</p>
<button class="button large" type="submit">保存模型配置</button></section></form>'''
    return page("模型配置", body, message, error)


def new_project(message: str = "", error: bool = False, form: dict[str, list[str]] | None = None) -> bytes:
    form = form or {}
    get = lambda name, default="": one(form, name) or default
    example = ("某产品测试环境：\n\n"
               "Web 控制台：https://test.example.com:8443/  测试账号 admin / 密码请填实际值\n"
               "用户入口：https://test.example.com:8444/portal/\n"
               "SSH：test.example.com:2222，供环境调研使用。\n\n"
               "这是我授权的测试环境。请先梳理产品和角色权限，黑盒为主，源码/二进制作为辅助，"
               "记录失败与成功的测试，验证最高危害并交付稳定 EXP。\n"
               "如果允许创建用户、修改配置或验证性利用，请在这里写明；如果有排除项也直接写明。")
    profiles = model_profiles()
    options = "".join(f'<option value="{esc(item["id"])}"'
                      f'{" selected" if get("model_profile") == item["id"] else ""}>'
                      f'{esc(item["name"])} · {esc(item["model_id"])} · {esc(item["model_concurrency"])} 工作者</option>'
                      for item in profiles)
    fallback_options = "".join(f'<option value="{esc(item["id"])}"'
                               f'{" selected" if get("fallback_profile") == item["id"] else ""}>'
                               f'{esc(item["name"])} · {esc(item["model_id"])}</option>'
                               for item in profiles)
    body = f'''<div class="heading"><p class="eyebrow">新建研究任务</p><h1>把任务直接贴进来</h1>
<p>格式不限：目标网址、SSH、账号、源码地址、产品背景和测试要求可以混在一段文字里。指挥官负责拆解任务并持续研究。</p></div>
<form method="post" action="/projects" class="formgrid" autocomplete="off">
<input type="hidden" name="csrf" value="{csrf_token()}">
<section class="card"><h2>01 · 任务输入</h2>
<div class="fields">{input_box("task_name", "任务名称", "例如：AD 测试环境高危漏洞研究", get("task_name"), True)}</div>
<label class="context-label"><span>任务上下文</span>
<textarea name="task_context" rows="17" maxlength="60000" required placeholder="{esc(example)}">{esc(get("task_context"))}</textarea></label>
<p class="muted">提交后完整任务原文交给指挥官拆解；能识别出的 Web 和本地样本入口会额外关联专用工具，未识别到也会启动任务。含有网址时，原文会发送到所选模型用于入口识别。若有排除项或禁止动作，请直接写进任务说明。</p></section>
<section class="card"><h2>02 · 选择模型配置</h2><div class="fields"><label><span>主模型配置</span>
<select name="model_profile" required><option value="">请选择</option>{options}</select></label>
<label><span>后备模型配置（可选）</span><select name="fallback_profile"><option value="">不配置</option>{fallback_options}</select>
<small>主模型出现明确配额或鉴权故障时，才切换到该配置的网关与模型；任务并发数始终取主配置。</small></label></div>
<p class="muted">{'' if profiles else '还没有模型配置。'}<a href="/models">配置或检查模型连接</a>。点击开始后会创建项目并启动 CSC 指挥官。</p>
<button class="button large" type="submit"{' disabled' if not profiles else ''}>开始任务</button></section></form>'''
    return page("新建项目", body, message, error)


def project_page(identifier: str, message: str = "", error: bool = False) -> bytes:
    metadata, policy, state, status, board, logs = detail_data(identifier)
    targets = "".join(f'<li><b>{esc(item["id"])}</b> · {esc(item.get("type", "web"))} · '
                      f'{esc(item.get("host", item.get("sha256", "任务原文")))}</li>' for item in policy["targets"])
    stats = "".join(f'<div><strong>{name}</strong><b>{esc(status.get(key, "—"))}</b></div>'
                    for name, key in (("用例", "cases"), ("候选", "candidates"),
                                      ("已确认", "findings"), ("EXP", "validated_exploits")))
    workers = board.get("workers", []) if isinstance(board, dict) else []
    worker_rows = "".join(f'<tr><td>{esc(w.get("pane"))}</td><td>{esc(STATE_LABEL.get(w.get("state"), w.get("state")))}</td>'
                          f'<td>{esc(TIER_LABEL.get(w.get("tier"), w.get("tier")))} / '
                          f'{esc(ROLE_LABEL.get(w.get("role"), w.get("role")))}</td>'
                          f'<td>{esc(w.get("asset_id"))}</td><td>{esc(w.get("model"))}</td></tr>'
                          for w in workers)
    delivery_root = safe_project(identifier) / "deliveries"
    packages = [p for p in sorted(delivery_root.iterdir()) if p.is_dir() and
                PACKAGE_ID.fullmatch(p.name) and (p / "manifest.json").is_file()]
    delivery_items = "".join(f'<li><a href="/projects/{identifier}/deliveries/{esc(p.name)}.zip">'
                             f'{esc(p.name)} · 下载报告、EXP 与证据包</a></li>' for p in packages)
    control = action_form(f"/projects/{identifier}/stop", "停止指挥官", True) if state == "running" \
        else action_form(f"/projects/{identifier}/start", "启动指挥官")
    graph_link = f'<a class="button subtle" href="/projects/{identifier}/graph">查看事实图</a>' if status else ""
    input_notes = "".join(f'<p class="muted">{esc(note)}</p>' for note in metadata.get("input_notes", []))
    body = f'''<div class="heading"><p class="eyebrow">项目 · {esc(identifier)}</p><h1>{esc(metadata.get("name", identifier))}</h1>
<p>主模型 {esc(metadata.get("model_id"))} · 后备 {esc(metadata.get("fallback_profile_name") or "未配置")} · 并发工作者 {esc(metadata.get("model_concurrency", 8))} · 网关 {esc(metadata.get("model_base_url"))} · 指挥官状态 <b>{esc(STATE_LABEL.get(state, state))}</b></p>
<div class="heroactions">{control}{graph_link}<a class="button subtle" href="/projects/{identifier}">刷新</a></div></div>
<div class="stats">{stats}</div><div class="columns"><section class="card"><h2>授权目标</h2><ul>{targets}</ul>
{input_notes}
<p class="muted">授权依据：{esc(policy.get("authorization_ref"))}</p><p class="muted">动作类别：{esc("、".join(ACTION_LABEL.get(item, item) for item in policy.get("allowed_actions", [])) or "按任务说明执行，未额外限制类别")}</p></section>
<section class="card"><h2>运行状态</h2><p>研究状态：{esc(status.get("policy_state", "尚未启动"))}</p>
<p>工作者：{len(workers)} · 运行目录：{esc(str(safe_project(identifier) / "runs"))}</p>
<p class="muted">容器采用原有 CSC 指挥官、tmux 工作者与持久 JSON 账本。</p></section></div>
<section class="card"><h2>工作者看板</h2><div class="scroll"><table><thead><tr><th>窗口</th><th>状态</th><th>层级 / 角色</th><th>资产</th><th>模型</th></tr></thead>
<tbody>{worker_rows or "<tr><td colspan=5>暂无工作者记录。</td></tr>"}</tbody></table></div></section>
<section class="card"><h2>最终交付</h2><ul>{delivery_items or "<li>尚无已验证的报告与 EXP 交付包。</li>"}</ul></section>
<section class="card"><h2>最近运行日志</h2><pre class="logs">{esc(logs or "暂无日志。")}</pre></section>'''
    return page(identifier, body, message, error)


class Handler(BaseHTTPRequestHandler):
    server_version = "SapperWeb/1"

    def log_message(self, fmt: str, *args) -> None:
        print(f"[Web] {self.address_string()} {fmt % args}", flush=True)

    def send_data(self, code: int, value: bytes, content_type: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(value)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(value)

    def authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        try:
            raw = base64.b64decode(header.removeprefix("Basic "), validate=True).decode("utf-8") \
                if header.startswith("Basic ") else ""
            username, password = raw.split(":", 1)
            valid = username == "operator" and hmac.compare_digest(password, PASSWORD)
        except (ValueError, UnicodeError, binascii.Error):
            valid = False
        if valid:
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Sapper Pentest"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_data(200, b"ok\n", "text/plain; charset=utf-8")
            return
        if not self.authorized():
            return
        try:
            if self.path == "/":
                body = dashboard()
            elif self.path == "/new":
                body = new_project()
            elif self.path == "/models":
                body = models_page()
            elif self.path == "/style.css":
                self.send_data(200, STYLE, "text/css; charset=utf-8")
                return
            elif self.path == "/app.js":
                self.send_data(200, APP_JS, "text/javascript; charset=utf-8")
                return
            elif re.fullmatch(r"/projects/[a-z][a-z0-9_-]{0,30}/deliveries/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.zip", self.path):
                _, _, identifier, _, archive = self.path.split("/")
                directory = safe_project(identifier) / "deliveries" / archive.removesuffix(".zip")
                if not (directory / "manifest.json").is_file():
                    raise WebError("交付包不存在")
                buffer = BytesIO()
                total = 0
                with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as package:
                    for path in directory.rglob("*"):
                        if path.is_symlink():
                            raise WebError("交付包中存在符号链接")
                        if path.is_file():
                            total += path.stat().st_size
                            if total > 100 * 1024 * 1024:
                                raise WebError("交付包超过 Web 下载上限，请从持久目录获取")
                            package.write(path, path.relative_to(directory))
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{archive}"')
                self.send_header("Content-Length", str(buffer.tell()))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(buffer.getvalue())
                return
            elif re.fullmatch(r"/projects/[a-z][a-z0-9_-]{0,30}/graph", self.path):
                identifier = self.path.split("/")[2]
                root = safe_project(identifier) / "runs" / identifier / ".sapper"
                store = Store(root)
                store.require()
                self.send_data(200, render_graph(store).encode("utf-8"))
                return
            elif re.fullmatch(r"/projects/[a-z][a-z0-9_-]{0,30}", self.path):
                body = project_page(self.path.split("/")[2])
            else:
                self.send_data(404, page("未找到", '<div class="card"><h1>页面不存在</h1></div>'))
                return
            self.send_data(200, body)
        except (OSError, ValueError, WebError, ResearchError, FGError) as exc:
            self.send_data(500, page("读取失败", '<div class="card"><h1>页面读取失败</h1></div>', str(exc), True))

    def do_POST(self) -> None:
        if not self.authorized():
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 262144:
                raise WebError("提交内容为空或过大")
            origin = self.headers.get("Origin", "")
            if origin and origin != f"https://{self.headers.get('Host', '')}":
                raise WebError("请求来源不匹配")
            if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
                raise WebError("表单格式不支持")
            form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            if not hmac.compare_digest(one(form, "csrf"), csrf_token()):
                raise WebError("表单令牌无效；请刷新页面后重试")
            if self.path == "/model/check":
                try:
                    if not one(form, "model_id"):
                        raise WebError("请填写默认模型 ID")
                    models = dict.fromkeys((one(form, "model_id"),
                                            *(one(form, "model_" + tier)
                                              for tier in ("scout", "soldier", "general"))))
                    for candidate in models:
                        if candidate:
                            model_probe(one(form, "model_base_url"), candidate,
                                        one(form, "model_key"))
                    code, message = 200, "所填模型的文本与工具调用均通过，可以保存配置"
                except WebError as exc:
                    code, message = 400, str(exc)
                self.send_data(code, json.dumps({"message": message}, ensure_ascii=False).encode("utf-8"),
                               "application/json; charset=utf-8")
                return
            if self.path == "/models":
                try:
                    create_model(form)
                except (OSError, ValueError, WebError) as exc:
                    self.send_data(400, models_page(str(exc), True, form))
                    return
                self.redirect("/models")
                return
            if self.path == "/projects":
                try:
                    identifier = create_project(form)
                except (OSError, ValueError, ResearchError, WebError) as exc:
                    self.send_data(400, new_project(str(exc), True, form))
                    return
                try:
                    start_project(identifier)
                except (OSError, ValueError, WebError) as exc:
                    self.send_data(400, project_page(identifier, str(exc), True))
                    return
                self.redirect(f"/projects/{identifier}")
                return
            match = re.fullmatch(r"/projects/([a-z][a-z0-9_-]{0,30})/(start|stop)", self.path)
            if not match:
                raise WebError("操作不存在")
            identifier, action = match.groups()
            try:
                start_project(identifier) if action == "start" else stop_project(identifier)
            except (OSError, ValueError, WebError) as exc:
                self.send_data(400, project_page(identifier, str(exc), True))
                return
            self.redirect(f"/projects/{identifier}")
        except (OSError, ValueError, WebError, UnicodeError) as exc:
            self.send_data(400, page("操作失败", '<div class="card"><h1>操作未完成</h1></div>', str(exc), True))

    def redirect(self, path: str) -> None:
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main() -> None:
    if not PASSWORD or len(PASSWORD) < 20 or not CSRF_SECRET or len(CSRF_SECRET) < 32:
        raise SystemExit("必须设置长度足够的 SAPPER_WEB_PASSWORD 和 SAPPER_WEB_CSRF_SECRET")
    if HOST != "127.0.0.1" and (not CERT or not KEY):
        raise SystemExit("远程监听必须配置 TLS 证书与私钥")
    DATA_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    PROJECTS.mkdir(mode=0o700, exist_ok=True)
    MODELS.mkdir(mode=0o700, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    if CERT and KEY:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(CERT, KEY)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    scheme = "https" if CERT and KEY else "http"
    print(f"Sapper Web 已启动：{scheme}://{HOST}:{PORT}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
