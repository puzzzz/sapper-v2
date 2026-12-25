"""仅在当前 pentest 项目中增删 CSC 上下文与压缩钩子。"""
from __future__ import annotations

import json
import os
import shlex
import sys
import tempfile
from pathlib import Path

EVENTS = {"SessionStart": "sessionstart", "UserPromptSubmit": "userpromptsubmit",
          "PreCompact": "precompact"}


def _owned(command: object, script: Path, action: str) -> bool:
    if not isinstance(command, str):
        return False
    try:
        parts = shlex.split(command)
    except ValueError:
        return False
    return (len(parts) == 3 and Path(parts[1]).resolve() == script.resolve()
            and parts[2] == action)


def read_settings(path: Path) -> dict:
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("CSC 项目设置必须是 JSON 对象")
    hooks = value.get("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError("CSC 项目设置的 hooks 必须是对象")
    for event in EVENTS:
        groups = hooks.get(event, [])
        if not isinstance(groups, list) or any(
            not isinstance(group, dict) or not isinstance(group.get("hooks", []), list)
            or any(not isinstance(hook, dict) for hook in group.get("hooks", []))
            for group in groups
        ):
            raise ValueError(f"CSC 项目设置的 hooks.{event} 格式无效")
    return value


def _write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".sapper-settings-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _update_path(path: Path, enabled: bool, script: Path) -> bool:
    data = read_settings(path)
    before = json.dumps(data, ensure_ascii=False, sort_keys=True)
    hooks = data.setdefault("hooks", {})
    for event, action in EVENTS.items():
        groups = hooks.setdefault(event, [])
        kept = []
        for group in groups:
            existing = group.get("hooks", [])
            remaining = [item for item in existing if not _owned(item.get("command"), script, action)]
            if remaining:
                kept.append({**group, "hooks": remaining})
        if enabled:
            command = " ".join((shlex.quote(sys.executable), shlex.quote(str(script.resolve())), action))
            kept.append({"matcher": "", "hooks": [{"type": "command", "command": command}]})
        if kept:
            hooks[event] = kept
        else:
            hooks.pop(event, None)
    if not hooks:
        data.pop("hooks", None)
    changed = json.dumps(data, ensure_ascii=False, sort_keys=True) != before
    if changed:
        _write(path, data)
    return changed


def update(project: Path, enabled: bool, hook_script: Path | None = None) -> bool:
    script = hook_script or Path(__file__).with_name("sapper-hook.py")
    changed = _update_path(project / ".costrict" / "settings.json", enabled, script)
    legacy = project / ".claude" / "settings.json"
    if legacy.exists():
        try:
            changed = _update_path(legacy, False, script) or changed
        except ValueError:
            pass  # 损坏的旧设置不应阻断 CSC 项目钩子。
    return changed


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("enable", "disable"):
        print("用法：project_hooks.py enable|disable <项目目录>", file=sys.stderr)
        return 2
    try:
        changed = update(Path(sys.argv[2]), sys.argv[1] == "enable")
    except (OSError, ValueError) as exc:
        print(f"项目钩子配置失败：{exc}", file=sys.stderr)
        return 1
    print("项目钩子已更新" if changed else "项目钩子无需更新")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
