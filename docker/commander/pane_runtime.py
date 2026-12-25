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


def prefilled_pipe(value: str) -> int:
    read_fd, write_fd = os.pipe()
    data = value.encode("utf-8")

    def write() -> None:
        position = 0
        try:
            while position < len(data):
                position += os.write(write_fd, data[position:])
        except BrokenPipeError:
            pass
        finally:
            os.close(write_fd)

    Thread(target=write, daemon=True).start()
    return read_fd


def command(metadata: dict, model: str, resume: bool, csc_settings: str = "") -> list[str]:
    engine = metadata["engine"]
    mode = metadata["mode"]
    migrated_session = engine == "csc" and (Path.cwd() / ".session-started").exists()
    prompt = metadata["resume_prompt"] if resume or migrated_session else metadata["prompt"]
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
    if engine == "csc":
        result = ["csc"]
        if csc_settings:
            result += ["--settings", csc_settings]
        if model:
            result += ["--model", model]
        result += ["--dangerously-skip-permissions"]
        if mode == "bounded":
            result += ["-p", "请执行标准输入中的完整任务。"]
        elif resume:
            result += ["--resume", metadata["session_name"], prompt]
        else:
            result += ["--name", metadata["session_name"], prompt]
        return result
    if engine == "codex":
        result = ["codex"]
        if metadata.get("gateway", "default") != "default":
            result += ["-c", f"model_provider={metadata['gateway']}"]
        if model:
            result += ["--model", model]
        result += ["--dangerously-bypass-approvals-and-sandbox"]
        if mode == "bounded":
            result += ["exec", "--skip-git-repo-check"]
        elif resume:
            result += ["resume", "--last"]
        return result + [prompt]
    raise ValueError(f"不支持的引擎：{engine}")


def run(directory: Path, resume_requested: bool) -> None:
    metadata = json.loads((directory / ".pane.json").read_text(encoding="utf-8"))
    os.chdir(directory)
    mode = metadata["mode"]
    engine = metadata["engine"]
    session_marker = directory / (".csc-session-started" if engine == "csc" else ".codex-session-started")
    resume = resume_requested and mode == "tui" and session_marker.exists()
    env = dict(os.environ)
    entry, index = {}, 0
    if engine == "csc":
        entry, index = current(Path(metadata["store"]), metadata.get("gateway", "default"))
        env = runtime_env(entry)
    # 主网关的单次 --model 覆盖不应带到另一个模型家族。
    override = metadata.get("model_override", "")
    if engine == "csc" and entry.get("gateway") != metadata.get("gateway", "default"):
        override = ""
    model = model_for(entry, metadata.get("tier", "soldier"), metadata.get("model", ""), override)
    if engine == "csc" and entry.get("base_url") and model:
        env["OPENAI_MODEL"] = model
    write_text(directory / ".active-model", model or "配置默认")
    write_text(directory / ".route-index", str(index))
    write_text(directory / ".active-gateway", entry.get("gateway", metadata.get("gateway", "default")))
    (directory / ".last-exit.json").unlink(missing_ok=True)
    csc_settings = json.dumps({"modelType": "openai", "skipWebFetchPreflight": True}) \
        if engine == "csc" and entry.get("base_url") else ""
    args = command(metadata, model, resume, csc_settings)
    began = datetime.now(timezone.utc).isoformat()
    status = "exited"
    code = 1
    try:
        if mode == "bounded":
            output_path = directory / ".bounded-output.txt"
            fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb", buffering=0) as output:
                input_fd = prefilled_pipe(metadata["prompt"]) if engine == "csc" and metadata.get("auto_loop") != "1" else None
                try:
                    process = subprocess.Popen(args, env=env, cwd=directory, stdin=input_fd,
                                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                               start_new_session=True, bufsize=0)
                finally:
                    if input_fd is not None:
                        os.close(input_fd)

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
            write_text(session_marker, datetime.now(timezone.utc).isoformat())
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
