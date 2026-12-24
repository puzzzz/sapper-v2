#!/usr/bin/env python3
"""将旧 Claude 工作者接续到 CSC，保留任务、账本和原始会话文件。"""

import json
import os
import sys
import tempfile
from pathlib import Path

from project_hooks import update


def migrate(directory: Path) -> None:
    metadata_path = directory / ".pane.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    old_engine = metadata.get("engine")
    if old_engine == "csc":
        return
    if old_engine == "codex":
        previous = directory / ".session-started"
        marker = directory / ".codex-session-started"
        if previous.is_file() and not marker.exists():
            marker.write_text(previous.read_text(encoding="utf-8"), encoding="utf-8")
        return
    if old_engine != "claude":
        raise ValueError(f"未知旧引擎：{old_engine}")
    tier = metadata.get("tier", "soldier").upper()
    model = os.environ.get(f"SAPPER_MODEL_{tier}") or os.environ.get("SAPPER_MODEL", "sonnet")
    metadata.update(engine="csc", gateway="default", model=model, model_override="",
                    prompt=metadata.get("resume_prompt") or metadata["prompt"])
    settings = directory / ".costrict" / "settings.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    if not settings.exists():
        settings.write_text(json.dumps({
            "permissions": {"defaultMode": "bypassPermissions"},
            "autoCompactEnabled": True, "skipWebFetchPreflight": True,
        }, ensure_ascii=False) + "\n", encoding="utf-8")
    update(directory, True)
    fd, name = tempfile.mkstemp(prefix=".pane-migrate-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(metadata, stream, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, metadata_path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    (directory / ".engine").write_text("csc\n", encoding="utf-8")
    (directory / ".gateway").write_text("default\n", encoding="utf-8")
    (directory / ".model").write_text(model + "\n", encoding="utf-8")
    print(f"[CSC 迁移] {directory}: 从交接提示和账本开启新会话")


def main() -> int:
    registry = Path(sys.argv[1])
    if not registry.is_dir():
        return 0
    failures = 0
    for record in registry.iterdir():
        if not record.is_file():
            continue
        try:
            directory = Path(record.read_text(encoding="utf-8").strip())
            if directory.is_dir() and (directory / ".pane.json").is_file():
                migrate(directory)
        except (OSError, ValueError, KeyError) as exc:
            failures += 1
            print(f"[CSC 迁移] {record}: {exc}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
