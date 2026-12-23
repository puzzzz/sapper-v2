"""供现有渗透工作者使用的命令执行与记账入口。

直接使用 argv，限制内存中的输出量，并将每次结果写入用例账本。
此入口不限制工作者原有的 shell 能力。
"""
from __future__ import annotations

import hashlib
import json
import os
import selectors
import signal
import subprocess
import time
from pathlib import Path

from research import ResearchError, ResearchStore


def _command_spec(value: dict) -> tuple[list[str], Path | None, int, bool]:
    if not isinstance(value, dict):
        raise ResearchError("run 输入必须是对象")
    argv = value.get("argv")
    if (not isinstance(argv, list) or not argv or len(argv) > 64 or
            any(not isinstance(arg, str) or not arg or "\x00" in arg or len(arg) > 8192
                for arg in argv)):
        raise ResearchError("argv 必须包含 1 至 64 个非空字符串参数")
    timeout = value.get("timeout_seconds", 300)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 3600:
        raise ResearchError("timeout_seconds 必须是 1 至 3600 的整数")
    cwd = value.get("cwd")
    if cwd is not None:
        if not isinstance(cwd, str) or not Path(cwd).is_dir():
            raise ResearchError("cwd 必须是已存在的目录")
        cwd = Path(cwd)
    save_output = value.get("save_output", False)
    if not isinstance(save_output, bool):
        raise ResearchError("save_output 必须是布尔值")
    if save_output and value.get("redacted_output") is not True:
        raise ResearchError("save_output 为 true 时必须设置 redacted_output=true")
    redacted_command = value.get("redacted_command")
    if redacted_command is not None and (not isinstance(redacted_command, str) or
                                         not 1 <= len(redacted_command) <= 4096):
        raise ResearchError("redacted_command 必须是非空且较短的字符串")
    if not isinstance(value.get("offline_analysis", False), bool):
        raise ResearchError("offline_analysis 必须是布尔值")
    return argv, cwd, timeout, save_output


def _capture(argv: list[str], cwd: Path | None, timeout: int) -> dict:
    started = time.monotonic()
    deadline = started + timeout
    process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    streams = {"stdout": process.stdout, "stderr": process.stderr}
    states = {name: {"digest": hashlib.sha256(), "count": 0, "saved": bytearray()}
              for name in streams}
    timed_out = False
    with selectors.DefaultSelector() as selector:
        for name, pipe in streams.items():
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        try:
            while selector.get_map():
                if time.monotonic() >= deadline and not timed_out:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if timed_out and time.monotonic() >= deadline + 5:
                    break
                for key, _ in selector.select(timeout=0.2):
                    name = key.data
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    state = states[name]
                    state["digest"].update(chunk)
                    state["count"] += len(chunk)
                    remaining = max(0, 1_048_576 - len(state["saved"]))
                    if remaining:
                        state["saved"].extend(chunk[:remaining])
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait()
            for pipe in streams.values():
                if not pipe.closed:
                    pipe.close()
    return {"exit_code": process.returncode, "timed_out": timed_out,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            **{name: {"sha256": state["digest"].hexdigest(),
                      "bytes": state["count"],
                      "truncated": state["count"] > len(state["saved"]),
                      "saved": bytes(state["saved"])}
               for name, state in states.items()}}


def run_command(rs: ResearchStore, value: dict, worker: str) -> dict:
    argv, cwd, timeout, save_output = _command_spec(value)
    case_id = value.get("case_id")
    if not isinstance(case_id, str):
        raise ResearchError("run 输入需要 case_id")
    observed = value.get("observed", "命令已结束，请检查证据后评定结果")
    if not isinstance(observed, str) or not observed:
        raise ResearchError("observed 必须是非空字符串")
    attempt = rs.claim_case(case_id, worker, value.get("retry_reason"),
                            lease_seconds=timeout + 60,
                            offline=value.get("offline_analysis", False))
    try:
        captured = _capture(argv, cwd, timeout)
        stdout = captured.pop("stdout")
        stderr = captured.pop("stderr")
        metadata = {"case_id": case_id, "tool": Path(argv[0]).name,
                    "argv_sha256": hashlib.sha256(json.dumps(argv).encode()).hexdigest(),
                    "redacted_command": value.get("redacted_command"),
                    "cwd": str(cwd) if cwd else None, **captured,
                    "stdout": {k: v for k, v in stdout.items() if k != "saved"},
                    "stderr": {k: v for k, v in stderr.items() if k != "saved"}}
        refs = []
        if save_output:
            metadata["stdout"]["artifact_ref"] = rs.save_artifact_bytes(stdout["saved"], True)["sha256"]
            metadata["stderr"]["artifact_ref"] = rs.save_artifact_bytes(stderr["saved"], True)["sha256"]
            refs.extend([metadata["stdout"]["artifact_ref"], metadata["stderr"]["artifact_ref"]])
        manifest = rs.save_artifact_bytes(json.dumps(metadata, ensure_ascii=False).encode(), True)
        refs.append(manifest["sha256"])
        execution = "completed" if captured["exit_code"] == 0 and not captured["timed_out"] else "tool_error"
        result = {"execution_status": execution, "evidence_refs": refs,
                  "observed": observed if execution == "completed" else None,
                  "error": ("命令执行超时" if captured["timed_out"] else
                            f"退出码 {captured['exit_code']}") if execution != "completed" else None}
        if execution == "completed":
            result["security_result"] = "inconclusive"
        finished = rs.finish_attempt(attempt["id"], worker, result)
        return {"attempt": finished, "manifest_ref": manifest["sha256"],
                "stdout_ref": metadata["stdout"].get("artifact_ref"),
                "stderr_ref": metadata["stderr"].get("artifact_ref"),
                "stdout_preview": stdout["saved"][:4000].decode("utf-8", errors="replace"),
                "stderr_preview": stderr["saved"][:4000].decode("utf-8", errors="replace"),
                "exit_code": captured["exit_code"], "timed_out": captured["timed_out"]}
    except Exception as exc:
        try:
            current = rs.attempt_history(case_id)
            if any(item["id"] == attempt["id"] and item["execution_status"] == "running"
                   for item in current):
                rs.finish_attempt(attempt["id"], worker, {
                    "execution_status": "tool_error", "error": str(exc), "evidence_refs": []})
        except Exception:
            pass
        raise ResearchError(f"命令执行失败，结果已记录：{exc}") from exc
