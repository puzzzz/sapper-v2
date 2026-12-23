#!/usr/bin/env bash
# 持续渗透研究指挥官的进程看门狗，不负责研究决策。
set -uo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
STORE="${SAPPER_PENTEST_STORE:?请设置 SAPPER_PENTEST_STORE}"
SAPPER="${SAPPER_BIN:-sapper}"
MODEL="${SAPPER_MODEL:-sonnet}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
ENGAGEMENT_DIR=$(dirname "$STORE")
CMD_HOME="$ENGAGEMENT_DIR/commander-home"
STATE="${SAPPER_PENTEST_STATE:-$ENGAGEMENT_DIR/commander-state.md}"
SKILL="${SAPPER_PENTEST_SKILL:-/opt/sapper/docker/commander/SKILL.md}"

log() { printf '[pentest-watch] %s\n' "$*"; }
last_launch=0
last_state=""

launch_commander() {
  local now q_home q_model command bootstrap pane
  now=$(date +%s)
  (( now - last_launch >= 30 )) || return 0
  last_launch=$now
  printf -v q_home '%q' "$CMD_HOME"
  printf -v q_model '%q' "$MODEL"
  command="cd $q_home && claude --model $q_model --dangerously-skip-permissions 2>&1; echo DRIVE_PANE_EXITED; exec sleep infinity"
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    tmux new-session -d -s "$SESSION" -n commander "$command" || return 1
  else
    tmux kill-window -t "$SESSION:commander" 2>/dev/null || true
    tmux new-window -d -t "$SESSION" -n commander "$command" || return 1
  fi
  bootstrap="请阅读 $SKILL 并继续长期研究项目。先查看 $STATE，再运行 $SAPPER --store $STORE research status。不要重复已完成的测试。"
  for _ in $(seq 1 75); do
    pane=$(tmux capture-pane -pt "$SESSION:commander" 2>/dev/null || true)
    if printf '%s' "$pane" | grep -q '❯'; then
      tmux send-keys -t "$SESSION:commander" -l -- "$bootstrap"
      tmux send-keys -t "$SESSION:commander" Enter
      log "指挥官已重新启动"
      return 0
    fi
    sleep 1
  done
  log "指挥官已启动，但提示输入框尚未就绪"
}

log "开始监护：账本=$STORE 会话=$SESSION"
while true; do
  status=$($SAPPER --store "$STORE" research status 2>&1)
  if [[ $? -eq 0 ]]; then
    state=$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_state"])' 2>/dev/null || echo degraded)
  else
    $SAPPER --store "$STORE" research policy-refresh >/dev/null 2>&1 || true
    status=$($SAPPER --store "$STORE" research status 2>&1)
    if [[ $? -eq 0 ]]; then
      state=$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_state"])' 2>/dev/null || echo degraded)
    else
      state=degraded
      log "研究状态读取失败：${status:0:200}"
    fi
  fi
  if [[ "$state" != "$last_state" ]]; then
    log "项目状态=$state"
    last_state=$state
  fi
  $SAPPER --store "$STORE" research reconcile >/dev/null 2>&1 || true

  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    launch_commander || true
  elif ! tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -qx commander; then
    launch_commander || true
  else
    pane=$(tmux capture-pane -pt "$SESSION:commander" 2>/dev/null || true)
    if printf '%s' "$pane" | grep -q 'DRIVE_PANE_EXITED'; then
      launch_commander || true
    fi
  fi
  sleep 15
done
