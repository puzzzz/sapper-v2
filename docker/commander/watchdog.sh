#!/usr/bin/env bash
# 指挥官和 TUI 工作者的进程监护；研究决策仍由指挥官负责。
set -uo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
STORE="${SAPPER_PENTEST_STORE:?请设置 SAPPER_PENTEST_STORE}"
SAPPER="${SAPPER_BIN:-sapper}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
RUNTIME="${SAPPER_PANE_RUNTIME:-/opt/sapper/docker/commander/pane_runtime.py}"
ROUTES="${SAPPER_MODEL_ROUTES:-/opt/sapper/docker/commander/model_routes.py}"
WORKER_SCRIPT="${SAPPER_WORKER_SCRIPT:-/opt/sapper/docker/commander/worker.sh}"
ENGAGEMENT_DIR=$(dirname "$STORE")
CMD_HOME="$ENGAGEMENT_DIR/commander-home"
REGISTRY="$ENGAGEMENT_DIR/worker-panes"
MAX_RESTARTS="${SAPPER_WORKER_RESTARTS:-3}"
SNAPSHOT_SECONDS="${SAPPER_SNAPSHOT_SECONDS:-300}"
[[ "$SNAPSHOT_SECONDS" =~ ^[0-9]+$ ]] || SNAPSHOT_SECONDS=300
SNAPSHOT_SECONDS=$((10#$SNAPSHOT_SECONDS))
(( SNAPSHOT_SECONDS >= 30 )) || SNAPSHOT_SECONDS=30
last_commander_launch=0
last_policy_state=""
last_snapshot_at=0

log() { printf '[pentest-watch] %s\n' "$*"; }
exists() { tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -qx -- "$1"; }
pane_text() { tmux capture-pane -pt "$SESSION:$1" 2>/dev/null || true; }

accept_csc_trust_dialog() {
  local pane=$1 output=$2
  [[ "$output" == *"Yes, I accept"* && "$output" == *"No, exit"* ]] || return 1
  if printf '%s\n' "$output" | grep -Eq '❯[^[:cntrl:]]*No, exit'; then
    tmux send-keys -t "$SESSION:$pane" Down || return 1
  fi
  tmux send-keys -t "$SESSION:$pane" Enter || return 1
  log "$pane: 已确认 CSC 工作目录信任对话框"
}

launch_commander() {
  local now q_dir q_runtime command
  now=$(date +%s)
  (( now - last_commander_launch >= 30 )) || return 0
  last_commander_launch=$now
  [[ -f "$CMD_HOME/.pane.json" ]] || { log '指挥官运行元数据不存在'; return 1; }
  printf -v q_dir '%q' "$CMD_HOME"
  printf -v q_runtime '%q' "$RUNTIME"
  command="python3 $q_runtime $q_dir --resume"
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    tmux new-session -d -s "$SESSION" -n commander "$command" || return 1
  elif exists commander; then
    tmux respawn-pane -k -t "$SESSION:commander" "$command" || return 1
  else
    tmux new-window -d -t "$SESSION" -n commander "$command" || return 1
  fi
  log '指挥官已恢复；先读取交接文件与账本'
}

recover_worker() {
  local pane=$1 dir=$2 reason=$3 budget=${4:-1} count q_dir q_runtime command
  [[ -f "$dir/.pane.json" ]] || { log "$pane: 元数据不存在，交由指挥官处理"; return 1; }
  [[ ! -f "$dir/.worker-stopped" && ! -f "$dir/.worker-done" ]] || return 0
  [[ ! -f "$dir/.recovery-exhausted" ]] || return 0
  count=$(cat "$dir/.restart-count" 2>/dev/null || printf 0)
  [[ "$count" =~ ^[0-9]+$ ]] || count=0
  if (( budget && count >= MAX_RESTARTS )); then
    : > "$dir/.recovery-exhausted"
    log "$pane: 已达 $MAX_RESTARTS 次续跑上限，保留窗口和账本供指挥官处理"
    return 0
  fi
  if (( budget )); then
    count=$((count + 1))
    printf '%s\n' "$count" > "$dir/.restart-count"
  fi
  printf -v q_dir '%q' "$dir"
  printf -v q_runtime '%q' "$RUNTIME"
  command="python3 $q_runtime $q_dir --resume"
  if exists "$pane"; then
    tmux respawn-pane -k -t "$SESSION:$pane" "$command" || return 1
  else
    tmux new-window -d -t "$SESSION" -n "$pane" "$command" || return 1
  fi
  log "$pane: 因 $reason 续跑 ($count/$MAX_RESTARTS)，先核对目标副作用"
}

maybe_rotate() {
  local pane=$1 dir=$2 output result
  [[ "$(cat "$dir/.engine" 2>/dev/null)" == csc ]] || return 1
  [[ -f "$dir/.last-exit.json" ]] || return 1
  if python3 - "$dir/.last-exit.json" <<'PY'
import json, sys
try:
    raise SystemExit(0 if json.load(open(sys.argv[1], encoding="utf-8")).get("exit_code") == 0 else 1)
except (OSError, ValueError):
    raise SystemExit(0)
PY
  then
    return 1
  fi
  output=$(tmux capture-pane -pt "$SESSION:$pane" -S -80 2>/dev/null || true)
  # 仅依据 CLI 退出附近的明确服务端错误轮换；目标业务的普通 401 不作为凭据错误。
  if ! printf '%s\n' "$output" | grep -Eiq 'API Error:.*(quota|balance|billing|authentication|unauthorized)|credit balance is too low|authentication_error|insufficient_quota'; then
    return 1
  fi
  if printf '%s\n' "$output" | grep -Eiq 'rate.?limit|too many requests|429'; then
    log "$pane: 临时速率限制，保留原网关并按续跑预算重试"
    return 1
  fi
  result=$(python3 "$ROUTES" recover "$dir" 2>/dev/null) || {
    log "$pane: 模型凭据池已耗尽或路由不可用，交由指挥官处理"
    return 1
  }
  log "$pane: 模型网关状态=$result；续跑时重新读取对应凭据"
  return 0
}

maybe_reset_resume() {
  local pane=$1 dir=$2 output
  output=$(tmux capture-pane -pt "$SESSION:$pane" -S -60 2>/dev/null || true)
  if printf '%s\n' "$output" | grep -Eiq '(session|conversation).{0,60}(not found|does not exist)|no (previous|saved) (session|conversation)'; then
    rm -f "$dir/.csc-session-started" "$dir/.codex-session-started"
    log "$pane: 原 CLI 会话记录不可用，下次从持久交接与账本重新进入"
  fi
}

snapshot_state() {
  local now temporary
  now=$(date +%s)
  (( now - last_snapshot_at >= SNAPSHOT_SECONDS )) || return 0
  temporary=$(mktemp "$ENGAGEMENT_DIR/.commander-snapshot.XXXXXX") || return 1
  if "$WORKER_SCRIPT" board --json > "$temporary" 2>/dev/null; then
    mv -f "$temporary" "$ENGAGEMENT_DIR/commander-snapshot.json"
    last_snapshot_at=$now
  else
    rm -f "$temporary"
  fi
}

log "开始监护：账本=$STORE 会话=$SESSION"
while true; do
  status=$("$SAPPER" --store "$STORE" research status 2>&1)
  if [[ $? -ne 0 ]]; then
    "$SAPPER" --store "$STORE" research policy-refresh >/dev/null 2>&1 || true
    status=$("$SAPPER" --store "$STORE" research status 2>&1) || log "研究状态读取失败：${status:0:200}"
  fi
  policy_state=$(printf '%s\n' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_state"])' 2>/dev/null || printf degraded)
  if [[ "$policy_state" != "$last_policy_state" ]]; then
    log "项目策略状态=$policy_state"
    last_policy_state=$policy_state
  fi
  "$SAPPER" --store "$STORE" research reconcile >/dev/null 2>&1 || true

  if ! tmux has-session -t "$SESSION" 2>/dev/null || ! exists commander; then
    launch_commander || true
  elif [[ "$(pane_text commander)" == *DRIVE_PANE_EXITED* ]]; then
    maybe_reset_resume commander "$CMD_HOME"
    maybe_rotate commander "$CMD_HOME" || true
    launch_commander || true
  else
    accept_csc_trust_dialog commander "$(pane_text commander)" || true
  fi

  if [[ -d "$REGISTRY" ]] && tmux has-session -t "$SESSION" 2>/dev/null; then
    for record in "$REGISTRY"/*; do
      [[ -f "$record" ]] || continue
      pane=$(basename "$record")
      dir=$(cat "$record" 2>/dev/null || true)
      [[ -n "$dir" && -d "$dir" ]] || continue
      [[ ! -f "$dir/.worker-stopped" && ! -f "$dir/.worker-done" ]] || continue
      mode=$(cat "$dir/.mode" 2>/dev/null || printf tui)
      if ! exists "$pane"; then
        if [[ "$mode" == tui ]]; then
          recover_worker "$pane" "$dir" '窗口消失' || true
        else
          : > "$dir/.recovery-exhausted"
          log "$pane: 限时任务窗口中断，需先核对目标副作用，不自动重跑"
        fi
        continue
      fi
      pane=$(pane_text "$pane")
      if [[ "$pane" == *DRIVE_PANE_EXITED* && "$mode" == tui ]]; then
        name=$(basename "$record")
        maybe_reset_resume "$name" "$dir"
        if maybe_rotate "$name" "$dir"; then
          recover_worker "$name" "$dir" '模型凭据轮换' 0 || true
        else
          recover_worker "$name" "$dir" '进程退出' || true
        fi
      elif [[ "$(cat "$dir/.engine" 2>/dev/null || true)" == csc ]]; then
        accept_csc_trust_dialog "$(basename "$record")" "$pane" || true
      fi
    done
  fi
  snapshot_state || true
  sleep 15
done
