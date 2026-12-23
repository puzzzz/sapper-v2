#!/usr/bin/env python3
"""在独立工作目录中运行一个 tmux 智能体，并留下可恢复的退出状态。"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Thread

from model_routes import current, model_for, runtime_env


def write_text(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")
    path.chmod(0o600)


def write_json(path: Path, value: dict) -> None:
    fd, name = tempfile.mkstemp(prefix=".pane-state-", dir=path.parent)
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


def command(metadata: dict, model: str, resume: bool) -> list[str]:
    engine = metadata["engine"]
    mode = metadata["mode"]
    prompt = metadata["resume_prompt"] if resume else metadata["prompt"]
    if metadata.get("auto_loop") == "1":
        result = [os.environ.get("SAPPER_BIN", "sapper"), "--store", metadata["store"],
                  "auto", "--asset", metadata["asset_id"], "--minutes", metadata["minutes"],
                  "--engine", engine, "--worker", metadata["pane"],
                  "--mission-file", metadata["mission_file"]]
        if Path(metadata["role_file"]).is_file():
            result += ["--role-file", metadata["role_file"]]
        if model:
            result += ["--model", model]
        if engine == "codex" and metadata.get("gateway", "default") != "default":
            result += ["--codex-provider", metadata["gateway"]]
        return result
    if engine == "claude":
        result = ["claude"]
        if model:
            result += ["--model", model]
        result += ["--dangerously-skip-permissions"]
        if mode == "bounded":
            result += ["-p", prompt]
        elif resume:
            result += ["--resume", metadata["session_name"], prompt]
        else:
            result += ["--name", metadata["session_name"], prompt]
        return result
    if engine == "codex":
        result = ["codex"]
        if metadata.get("gateway", "default") != "default":
            result += ["-c", f"model_provider={metadata['gateway']}"]
        if mode == "bounded":
            result += ["exec", "--skip-git-repo-check"]
        elif resume:
            result += ["resume", "--last"]
        if model:
            result += ["--model", model]
        return result + ["--dangerously-bypass-approvals-and-sandbox", prompt]
    raise ValueError(f"不支持的引擎：{engine}")


def run(directory: Path, resume_requested: bool) -> None:
    metadata = json.loads((directory / ".pane.json").read_text(encoding="utf-8"))
    os.chdir(directory)
    mode = metadata["mode"]
    engine = metadata["engine"]
    resume = resume_requested and mode == "tui" and (directory / ".session-started").exists()
    env = dict(os.environ)
    index = 0
    entry = {}
    if engine == "claude":
        entry, index = current(Path(metadata["store"]), metadata.get("gateway", "default"))
        env = runtime_env(entry)
    model = model_for(entry, metadata.get("tier", "soldier"), metadata.get("model", ""),
                      metadata.get("model_override", ""))
    write_text(directory / ".active-model", model or "配置默认")
    write_text(directory / ".route-index", str(index))
    (directory / ".last-exit.json").unlink(missing_ok=True)
    args = command(metadata, model, resume)
    began = datetime.now(timezone.utc).isoformat()
    status = "exited"
    code = 1
    try:
        if mode == "bounded":
            output_path = directory / ".bounded-output.txt"
            fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb", buffering=0) as output:
                process = subprocess.Popen(args, env=env, cwd=directory,
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           start_new_session=True, bufsize=0)

                def forward() -> None:
                    assert process.stdout is not None
                    while chunk := process.stdout.read(65536):
                        output.write(chunk)
                        try:
                            os.write(sys.stdout.fileno(), chunk)
                        except OSError:
                            pass

                stream = Thread(target=forward, daemon=True)
                stream.start()
                try:
                    allowance = 30 if metadata.get("auto_loop") == "1" else 0
                    code = process.wait(timeout=int(metadata["minutes"]) * 60 + allowance)
                    status = "completed" if code == 0 else "failed"
                except subprocess.TimeoutExpired:
                    status = "timed_out"
                    child_marker = directory / ".active-dispatch-pgid"
                    try:
                        child_group = int(child_marker.read_text(encoding="ascii"))
                    except (OSError, ValueError):
                        child_group = None
                    if child_group:
                        try:
                            os.killpg(child_group, signal.SIGINT)
                        except ProcessLookupError:
                            pass
                    try:
                        os.killpg(process.pid, signal.SIGINT)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        if child_group:
                            try:
                                os.killpg(child_group, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait()
                    child_marker.unlink(missing_ok=True)
                    code = 124
                stream.join(timeout=5)
        else:
            process = subprocess.Popen(args, env=env, cwd=directory)
            write_text(directory / ".session-started", datetime.now(timezone.utc).isoformat())
            code = process.wait()
    except FileNotFoundError:
        print(f"[智能体运行时] 找不到 {engine} CLI", file=sys.stderr)
        code = 127
        status = "failed"
    write_json(directory / ".last-exit.json", {
        "status": status,
        "exit_code": code,
        "started_at": began,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "resume_requested": resume,
    })
    print(f"DRIVE_PANE_EXITED status={status} rc={code}", flush=True)


if __name__ == "__main__":
    try:
        run(Path(sys.argv[1]).resolve(), "--resume" in sys.argv[2:])
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[智能体运行时] 启动失败：{exc}", file=sys.stderr)
        print("DRIVE_PANE_EXITED status=failed rc=2", flush=True)
    while True:
        time.sleep(3600)
