#!/usr/bin/env python3
"""模型网关选择与凭据轮换；状态仍保存在项目目录的 JSON 文件中。"""

import fcntl
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path


def pool() -> list[dict]:
    if bool(os.environ.get("OPENAI_BASE_URL")) != bool(os.environ.get("OPENAI_API_KEY")):
        raise ValueError("OPENAI_BASE_URL 与 OPENAI_API_KEY 必须同时设置；账户登录时都不设置")
    initial = {
        "gateway": "default",
        "base_url": os.environ.get("OPENAI_BASE_URL", ""),
        "token": "",
        "api_key": os.environ.get("OPENAI_API_KEY", ""),
    }
    items: list[dict] = [initial] if any(initial.get(key) for key in ("base_url", "token", "api_key")) else []
    if os.environ.get("DEEPSEEK_API_KEY"):
        items.append({
            "gateway": "ds",
            "base_url": os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1"),
            "token": os.environ["DEEPSEEK_API_KEY"],
            "model": os.environ.get("SAPPER_MODEL_DS") or "deepseek-chat",
        })
    source = os.environ.get("SAPPER_KEY_POOL_FILE")
    raw = Path(source).read_text(encoding="utf-8") if source else (os.environ.get("SAPPER_KEY_POOL") or "[]")
    loaded = json.loads(raw)
    if isinstance(loaded, dict):
        loaded = loaded.get("keys", [])
    if not isinstance(loaded, list):
        raise ValueError("模型凭据池必须是 JSON 数组或含 keys 数组的对象")
    for entry in loaded:
        if not isinstance(entry, dict):
            raise ValueError("模型凭据池条目必须是对象")
        token_env = entry.get("token_env")
        api_key_env = entry.get("api_key_env")
        item = {
            "gateway": entry.get("gateway") or entry.get("gw") or "default",
            "base_url": entry.get("base_url", ""),
            "token": os.environ.get(token_env, "") if token_env else entry.get("token", ""),
            "api_key": os.environ.get(api_key_env, "") if api_key_env else entry.get("api_key", ""),
            "model": entry.get("model", ""),
            "models": entry.get("models", {}),
        }
        if not isinstance(item["gateway"], str) or not item["gateway"]:
            raise ValueError("模型网关名称无效")
        if not isinstance(item["base_url"], str) or not isinstance(item["token"], str) or not isinstance(item["api_key"], str):
            raise ValueError("模型网关地址和凭据必须是字符串")
        if not isinstance(item["model"], str):
            raise ValueError("模型名称必须是字符串")
        if not isinstance(item["models"], dict):
            raise ValueError("models 必须是对象")
        if any(not isinstance(key, str) or not isinstance(value, str) for key, value in item["models"].items()):
            raise ValueError("models 的键和值必须是字符串")
        if not item["token"] and not item["api_key"]:
            raise ValueError(f"网关 {item['gateway']} 缺少凭据")
        if not item["base_url"]:
            raise ValueError(f"网关 {item['gateway']} 缺少 base_url")
        duplicate = next((old for old in items if all(
            item.get(key) == old.get(key) for key in ("gateway", "base_url", "token", "api_key"))), None)
        if duplicate is None:
            items.append(item)
        else:
            # 环境变量和凭据池可能指向同一把密钥；保留池文件里的分层模型配置。
            if item["model"]:
                duplicate["model"] = item["model"]
            if item["models"]:
                duplicate["models"] = {**duplicate.get("models", {}), **item["models"]}
    if not any(item["gateway"] == "default" for item in items):
        items.insert(0, initial)  # 允许 CSC 使用已登录的本地账户。
    return items


def candidates(gateway: str) -> list[dict]:
    result = [entry for entry in pool() if entry["gateway"] == gateway]
    if not result:
        raise ValueError(f"未配置模型网关：{gateway}")
    return result


def fallback_gateways(primary: str) -> list[str]:
    """只有显式配置的网关可以在凭据故障后接管主网关。"""
    raw = os.environ.get("SAPPER_FALLBACK_GATEWAYS", "")
    if not raw:
        return []
    configured = json.loads(raw)
    if not isinstance(configured, dict):
        raise ValueError("SAPPER_FALLBACK_GATEWAYS 必须是以主网关为键的 JSON 对象")
    names = configured.get(primary, [])
    if not isinstance(names, list) or any(
        not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", name)
        for name in names
    ):
        raise ValueError(f"网关 {primary} 的后备网关列表无效")
    return list(dict.fromkeys(name for name in names if name != primary))


def state_paths(store: Path) -> tuple[Path, Path]:
    root = store.parent
    return root / ".model-route-state.json", root / ".model-route-state.lock"


def read_state(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            return value
    except (OSError, ValueError):
        pass
    return {"active": {}, "tried": {}, "route": {}}


def write_state(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".model-route-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def current(store: Path, gateway: str) -> tuple[dict, int]:
    path, lock_path = state_paths(store)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        state = read_state(path)
        selected = state.get("route", {}).get(gateway, gateway)
        if selected not in [gateway, *fallback_gateways(gateway)]:
            selected = gateway
        choices = candidates(selected)
        index = state.get("active", {}).get(selected, 0)
    if not isinstance(index, int) or not 0 <= index < len(choices):
        index = 0
    return choices[index], index


def _recent_history(tried: dict, gateway: str, now: float, window: int) -> list[dict]:
    return [item for item in tried.get(gateway, [])
            if isinstance(item, dict) and isinstance(item.get("index"), int)
            and isinstance(item.get("at"), (int, float)) and now - item["at"] < window]


def recover(store: Path, gateway: str, used_index: int, used_gateway: str | None = None) -> str:
    routes = [gateway, *fallback_gateways(gateway)]
    used_gateway = used_gateway or gateway
    if used_gateway not in routes:
        return "already"
    path, lock_path = state_paths(store)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read_state(path)
        active = state.setdefault("active", {})
        tried = state.setdefault("tried", {})
        route = state.setdefault("route", {})
        selected = route.get(gateway, gateway)
        if selected != used_gateway:
            return "already"
        choices = candidates(selected)
        index = active.get(selected, 0)
        if not isinstance(index, int) or not 0 <= index < len(choices):
            index = 0
        if used_index != index:
            return "already"
        now = time.time()
        window = int(os.environ.get("SAPPER_ROTATION_WINDOW_SECONDS", "3600"))
        history = _recent_history(tried, selected, now, window)
        history.append({"index": index, "at": now})
        tried[selected] = history
        blocked = {item["index"] for item in history}
        for offset in range(1, len(choices)):
            next_index = (index + offset) % len(choices)
            if next_index not in blocked:
                active[selected] = next_index
                write_state(path, state)
                return "rotated"
        for offset in range(1, len(routes)):
            next_gateway = routes[(routes.index(selected) + offset) % len(routes)]
            next_choices = candidates(next_gateway)
            other_history = _recent_history(tried, next_gateway, now, window)
            other_blocked = {item["index"] for item in other_history}
            available = next((i for i in range(len(next_choices)) if i not in other_blocked), None)
            if available is not None:
                route[gateway] = next_gateway
                active[next_gateway] = available
                write_state(path, state)
                return "fallback"
        write_state(path, state)
        return "exhausted"


def runtime_env(entry: dict) -> dict:
    env = dict(os.environ)
    env["COSTRICT_SKIP_WEB_FETCH_CONNECTIVITY_CHECK"] = "1"
    if entry.get("base_url"):
        for key in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"):
            env.pop(key, None)
        base_url = entry["base_url"].rstrip("/")
        env["OPENAI_BASE_URL"] = (base_url if base_url.endswith("/v1") else base_url + "/v1") + "/"
    if entry.get("token"):
        env["OPENAI_API_KEY"] = entry["token"]
    elif entry.get("api_key"):
        env["OPENAI_API_KEY"] = entry["api_key"]
    return env


def model_for(entry: dict, tier: str, fallback: str, override: str) -> str:
    route_model = entry.get("models", {}).get(tier) or entry.get("model")
    if entry.get("gateway", "default") != "default" and not (override or route_model):
        raise ValueError(f"网关 {entry['gateway']} 需要在凭据池配置模型或派工时指定 --model")
    return override or route_model or fallback


def main() -> int:
    if len(sys.argv) < 3:
        raise ValueError("用法：model_routes.py check <网关> | recover <工作目录>")
    action = sys.argv[1]
    if action == "check":
        gateway = sys.argv[2]
        entry, _ = current(Path(os.environ.get("SAPPER_PENTEST_STORE", "/work/runs/unknown/.sapper")), gateway)
        if len(sys.argv) >= 6:
            model_for(entry, sys.argv[3], sys.argv[4], sys.argv[5])
            for backup in fallback_gateways(gateway):
                for choice in candidates(backup):
                    model_for(choice, sys.argv[3], "", "")
        return 0
    if action == "recover":
        directory = Path(sys.argv[2])
        metadata = json.loads((directory / ".pane.json").read_text(encoding="utf-8"))
        if metadata.get("engine") != "csc":
            print("unsupported")
            return 2
        gateway = metadata.get("gateway", "default")
        try:
            used_index = int((directory / ".route-index").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            used_index = 0
        try:
            used_gateway = (directory / ".active-gateway").read_text(encoding="utf-8").strip()
        except OSError:
            used_gateway = gateway
        result = recover(Path(metadata["store"]), gateway, used_index, used_gateway)
        print(result)
        return 0 if result in {"already", "rotated", "fallback"} else 2
    raise ValueError(f"未知操作：{action}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError) as exc:
        print(f"[模型路由] {exc}", file=sys.stderr)
        raise SystemExit(2)
