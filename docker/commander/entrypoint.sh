#!/usr/bin/env bash
# 持续渗透研究指挥官入口。
set -euo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
POLICY="${SAPPER_POLICY_PATH:?请将 SAPPER_POLICY_PATH 设为操作者提供的项目配置文件}"
SAPPER="${SAPPER_BIN:-sapper}"
LIB_DIR="${SAPPER_LIB_DIR:-/opt/sapper/lib}"
MODEL="${SAPPER_MODEL:-sonnet}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
RUNTIME="${SAPPER_PANE_RUNTIME:-/opt/sapper/docker/commander/pane_runtime.py}"
WATCHDOG="${SAPPER_PENTEST_WATCHDOG:-/opt/sapper/docker/commander/watchdog.sh}"
SKILL="${SAPPER_PENTEST_SKILL:-/opt/sapper/docker/commander/SKILL.md}"
LOG="$ROOT/drive.log"

log() { printf '[pentest] %s\n' "$*" | tee -a "$LOG" >&2; }
mkdir -p "$ROOT"
mkdir -p "${REA_GHIDRA_CHECKPOINT_DIR:-$ROOT/rea-checkpoints}"
[[ -f "$POLICY" ]] || { log "项目配置文件不存在：$POLICY"; exit 1; }
[[ -f "$SKILL" ]] || { log "指挥官提示词不存在：$SKILL"; exit 1; }
command -v "$SAPPER" >/dev/null || { log "找不到 sapper 命令：$SAPPER"; exit 1; }
command -v claude >/dev/null || { log "找不到 claude 命令"; exit 1; }
command -v tmux >/dev/null || { log "找不到 tmux 命令"; exit 1; }
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 \
       DISABLE_ERROR_REPORTING=1 DISABLE_AUTOUPDATER=1 IS_SANDBOX=1

ENGAGEMENT_ID=$(PYTHONPATH="$LIB_DIR" python3 - "$POLICY" <<'PY'
import json, re, sys
from research import validate_policy
policy = validate_policy(json.load(open(sys.argv[1], encoding="utf-8")))
value = policy["id"]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value):
    raise SystemExit("项目 ID 不符合安全路径格式")
print(value)
PY
)
STORE="$ROOT/$ENGAGEMENT_ID/.sapper"
CMD_HOME="$ROOT/$ENGAGEMENT_ID/commander-home"
STATE="$ROOT/$ENGAGEMENT_ID/commander-state.md"
CLI_STATE="$ROOT/$ENGAGEMENT_ID/cli-state"
export CLAUDE_CONFIG_DIR="${CLAUDE_CONFIG_DIR:-$CLI_STATE/claude}"
export CODEX_HOME="${CODEX_HOME:-$CLI_STATE/codex}"
mkdir -p "$CLAUDE_CONFIG_DIR/skills" "$CODEX_HOME/skills"
for skill_name in pwn-chain rea sapper-setup; do
  skill_path="/opt/sapper/skills/$skill_name"
  if [[ "$skill_name" == sapper-setup ]]; then skill_path=/opt/sapper/skill; fi
  if [[ ! -e "$CLAUDE_CONFIG_DIR/skills/$skill_name" && ! -L "$CLAUDE_CONFIG_DIR/skills/$skill_name" ]]; then
    ln -s "$skill_path" "$CLAUDE_CONFIG_DIR/skills/$skill_name"
  fi
  if [[ ! -e "$CODEX_HOME/skills/$skill_name" && ! -L "$CODEX_HOME/skills/$skill_name" ]]; then
    ln -s "$skill_path" "$CODEX_HOME/skills/$skill_name"
  fi
done
export SAPPER_ROOT="$ROOT" SAPPER_PENTEST_STORE="$STORE"
export SAPPER_POLICY_PATH="$POLICY" SAPPER_PENTEST_SKILL="$SKILL" SAPPER_PENTEST_STATE="$STATE"
python3 "${SAPPER_MODEL_ROUTES:-/opt/sapper/docker/commander/model_routes.py}" check "${SAPPER_GATEWAY:-default}" commander "$MODEL" "" \
  || { log '指挥官模型网关配置不可用'; exit 1; }

if [[ ! -f "$STORE/project.json" ]]; then
  "$SAPPER" --store "$STORE" research init --policy "$POLICY" >>"$LOG"
fi
if ! "$SAPPER" --store "$STORE" research status >>"$LOG" 2>&1; then
  "$SAPPER" --store "$STORE" research policy-refresh >>"$LOG" 2>&1 || \
    log "项目配置需要检查；指挥官继续运行"
fi
"$SAPPER" --store "$STORE" research reconcile >>"$LOG"
if [[ ! -f "$STATE" ]]; then
  printf '# 项目交接\n\n项目：%s\n状态：首次启动，待指挥官填写资产、边界、用例、结果与下一步。\n' \
    "$ENGAGEMENT_ID" > "$STATE"
fi

mkdir -p "$CMD_HOME/.claude"
ln -sfn ../.sapper "$CMD_HOME/.sapper"
cp /opt/sapper/AGENTS.md "$CMD_HOME/AGENTS.md"
cp /opt/sapper/AGENTS.md "$CMD_HOME/CLAUDE.md"
printf '%s\n' '{"permissions":{"defaultMode":"bypassPermissions"},"autoCompactEnabled":true}' \
  > "$CMD_HOME/.claude/settings.json"
python3 "$LIB_DIR/project_hooks.py" enable "$CMD_HOME" >/dev/null \
  || { log '无法安装指挥官项目级上下文钩子'; exit 1; }
python3 - "$CMD_HOME" <<'PYTRUST'
import json, os, sys
path = os.path.join(os.environ["CLAUDE_CONFIG_DIR"], ".claude.json") if os.environ.get("CLAUDE_CONFIG_DIR") else os.path.expanduser("~/.claude.json")
try: data = json.load(open(path))
except Exception: data = {"hasCompletedOnboarding": True}
data.setdefault("projects", {})[sys.argv[1]] = {
    "hasTrustDialogAccepted": True, "bypassPermissionsModeAccepted": True}
with open(path, "w", encoding="utf-8") as stream: json.dump(data, stream)
PYTRUST

python3 - "$CMD_HOME" "$STORE" "$SKILL" "$STATE" "$MODEL" <<'PYMETA'
import json, os, sys
from pathlib import Path
directory, store, skill, state, model = sys.argv[1:]
metadata = {
    "store": store, "pane": "commander", "mode": "tui", "engine": "claude",
    "gateway": os.environ.get("SAPPER_GATEWAY", "default"), "tier": "commander",
    "role": "commander", "model": model, "model_override": "", "minutes": "0",
    "session_name": Path(directory).parent.name + "-commander",
    "prompt": f"请阅读 {skill}，继续项目的长期渗透研究。先查看 {state}，再运行 sapper --store {store} research status。只执行指挥官职责，持续运行直到操作者停止。",
    "resume_prompt": f"你从异常退出恢复。请阅读 {skill} 和 {state}，运行 sapper --store {store} research status，核对工作者与已执行用例后继续派工；不要重复测试。",
}
fd = os.open(Path(directory) / ".pane.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(metadata, stream, ensure_ascii=False)
    stream.write("\n")
PYMETA
printf '%s\n' claude > "$CMD_HOME/.engine"
printf '%s\n' tui > "$CMD_HOME/.mode"
printf '%s\n' "${SAPPER_GATEWAY:-default}" > "$CMD_HOME/.gateway"
printf '%s\n' "$MODEL" > "$CMD_HOME/.model"

launch_commander() {
  local q_home q_runtime command
  printf -v q_home '%q' "$CMD_HOME"
  printf -v q_runtime '%q' "$RUNTIME"
  command="python3 $q_runtime $q_home --resume"
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    tmux new-session -d -s "$SESSION" -n commander "$command"
  elif ! tmux list-windows -t "$SESSION" -F '#W' | grep -qx commander; then
    tmux new-window -d -t "$SESSION" -n commander "$command"
  fi
}

launch_commander
log "项目=$ENGAGEMENT_ID 账本=$STORE 模式=pentest"
log "已加载项目配置；项目没有总截止时间"

watchdog_pid=""
tail_pid=""
cleanup() {
  [[ -n "$watchdog_pid" ]] && kill "$watchdog_pid" 2>/dev/null || true
  [[ -n "$tail_pid" ]] && kill "$tail_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 0' INT TERM

start_watchdog() {
  bash "$WATCHDOG" >>"$LOG" 2>&1 &
  watchdog_pid=$!
  log "看门狗已启动，进程号=$watchdog_pid"
}

touch "$LOG"
tail -F -n0 "$LOG" &
tail_pid=$!
start_watchdog
backoff=5
while true; do
  sleep 15
  if kill -0 "$watchdog_pid" 2>/dev/null; then
    backoff=5
    continue
  fi
  log "看门狗已退出；${backoff} 秒后重启"
  sleep "$backoff"
  start_watchdog
  if (( backoff < 300 )); then backoff=$(( backoff * 2 )); fi
done
