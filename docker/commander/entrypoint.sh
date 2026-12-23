#!/usr/bin/env bash
# 持续渗透研究指挥官入口。
set -euo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
POLICY="${SAPPER_POLICY_PATH:?请将 SAPPER_POLICY_PATH 设为操作者提供的项目配置文件}"
SAPPER="${SAPPER_BIN:-sapper}"
LIB_DIR="${SAPPER_LIB_DIR:-/opt/sapper/lib}"
MODEL="${SAPPER_MODEL:-sonnet}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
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
export SAPPER_ROOT="$ROOT" SAPPER_PENTEST_STORE="$STORE"
export SAPPER_POLICY_PATH="$POLICY" SAPPER_PENTEST_SKILL="$SKILL" SAPPER_PENTEST_STATE="$STATE"

if [[ ! -f "$STORE/project.json" ]]; then
  "$SAPPER" --store "$STORE" research init --policy "$POLICY" >>"$LOG"
fi
if ! "$SAPPER" --store "$STORE" research status >>"$LOG" 2>&1; then
  "$SAPPER" --store "$STORE" research policy-refresh >>"$LOG" 2>&1 || \
    log "项目配置需要检查；指挥官继续运行"
fi
"$SAPPER" --store "$STORE" research reconcile >>"$LOG"

mkdir -p "$CMD_HOME/.claude"
ln -sfn ../.sapper "$CMD_HOME/.sapper"
cp /opt/sapper/AGENTS.md "$CMD_HOME/AGENTS.md"
cp /opt/sapper/AGENTS.md "$CMD_HOME/CLAUDE.md"
printf '%s\n' '{"permissions":{"defaultMode":"bypassPermissions"},"autoCompactEnabled":true}' \
  > "$CMD_HOME/.claude/settings.json"
python3 - "$CMD_HOME" <<'PYTRUST'
import json, os, sys
path = os.path.expanduser("~/.claude.json")
try: data = json.load(open(path))
except Exception: data = {"hasCompletedOnboarding": True}
data.setdefault("projects", {})[sys.argv[1]] = {
    "hasTrustDialogAccepted": True, "bypassPermissionsModeAccepted": True}
json.dump(data, open(path, "w"))
PYTRUST

launch_commander() {
  local q_home q_model command
  printf -v q_home '%q' "$CMD_HOME"
  printf -v q_model '%q' "$MODEL"
  command="cd $q_home && claude --model $q_model --dangerously-skip-permissions 2>&1; echo DRIVE_PANE_EXITED; exec sleep infinity"
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    tmux new-session -d -s "$SESSION" -n commander "$command"
  elif ! tmux list-windows -t "$SESSION" -F '#W' | grep -qx commander; then
    tmux new-window -d -t "$SESSION" -n commander "$command"
  fi
}

launch_commander
log "项目=$ENGAGEMENT_ID 账本=$STORE 模式=pentest"
log "已加载项目配置；项目没有总截止时间"

bootstrap="请阅读 $SKILL，继续项目 $ENGAGEMENT_ID 的长期渗透研究。派工前先查看 $STATE，并运行 $SAPPER --store $STORE research status。保持项目运行，直到操作者明确停止。"
for _ in $(seq 1 75); do
  pane=$(tmux capture-pane -pt "$SESSION:commander" 2>/dev/null || true)
  if printf '%s' "$pane" | grep -q '❯'; then
    tmux send-keys -t "$SESSION:commander" -l -- "$bootstrap"
    tmux send-keys -t "$SESSION:commander" Enter
    break
  fi
  sleep 1
done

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
  (( backoff < 300 )) && backoff=$(( backoff * 2 ))
done
