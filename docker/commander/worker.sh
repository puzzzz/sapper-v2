#!/usr/bin/env bash
# 持续渗透研究的指挥官工作者。
set -euo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
STORE="${SAPPER_PENTEST_STORE:?请设置 SAPPER_PENTEST_STORE}"
POLICY="${SAPPER_POLICY_PATH:?请设置 SAPPER_POLICY_PATH}"
SAPPER="${SAPPER_BIN:-sapper}"
MODEL="${SAPPER_MODEL:-sonnet}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
TEMPLATES="${SAPPER_PENTEST_TEMPLATES:-/opt/sapper/templates/pentest}"
MAX_WORKERS="${SAPPER_MAX_WORKERS:-8}"
ENGAGEMENT_ID=$(basename "$(dirname "$STORE")")

die() { printf '[渗透工作者] 错误：%s\n' "$2" >&2; exit "$1"; }
windows() { tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -vx commander || true; }
exists() { tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -qx -- "$1"; }

cmd_reap() {
  local pane pane_text number dir asset role
  while IFS= read -r pane; do
    [[ "$pane" =~ ^pentest-w([0-9]+)$ ]] || continue
    number=${BASH_REMATCH[1]}
    pane_text=$(tmux capture-pane -pt "$SESSION:$pane" 2>/dev/null || true)
    [[ "$pane_text" == *DRIVE_PANE_EXITED* ]] || continue
    dir="$ROOT/$ENGAGEMENT_ID-w$number"
    asset=$(cat "$dir/.asset-id" 2>/dev/null || printf 未知)
    role=$(cat "$dir/.role" 2>/dev/null || printf 未知)
    tmux kill-window -t "$SESSION:$pane" 2>/dev/null || continue
    printf '已退出 %s 资产=%s 角色=%s 任务文件=%s/.mission.txt；重新派工前请查看用例历史\n' \
      "$pane" "$asset" "$role" "$dir"
  done < <(windows)
}

cmd_spawn() {
  local asset=${1:-} role=blackbox role_name mission="" arg state n pane dir role_file
  [[ -n "$asset" ]] || die 1 '用法：worker.sh spawn <资产ID> --role <角色> [--mission "任务说明"]'
  shift
  while (( $# )); do
    arg=$1; shift
    case "$arg" in
      --role) role=${1:-}; shift ;;
      --mission) mission=${1:-}; shift ;;
      *) die 1 "未知派工参数：$arg" ;;
    esac
  done
  [[ "$asset" =~ ^[A-Za-z0-9_.-]+$ ]] || die 1 "资产 ID 格式无效"
  [[ "$role" =~ ^(recon|threat|blackbox|binary|source|verify|report)$ ]] \
    || die 1 "角色无效：$role"
  case "$role" in
    recon) role_name=产品情报员 ;;
    threat) role_name=威胁建模员 ;;
    blackbox) role_name=黑盒研究员 ;;
    binary) role_name=二进制逆向员 ;;
    source) role_name=源码辅助员 ;;
    verify) role_name=独立验证者 ;;
    report) role_name=报告员 ;;
  esac
  role_file="$TEMPLATES/$role.md"
  [[ -f "$role_file" ]] || die 1 "角色提示词不存在：$role_file"
  tmux has-session -t "$SESSION" 2>/dev/null || die 1 "tmux 会话不存在"
  if ! PYTHONPATH="${SAPPER_LIB_DIR:-/opt/sapper/lib}" python3 - "$POLICY" "$asset" <<'PY'
import json, sys
from research import validate_policy
p = validate_policy(json.load(open(sys.argv[1], encoding="utf-8")))
raise SystemExit(0 if sys.argv[2] in {t["id"] for t in p["targets"]} else 1)
PY
  then
    die 1 "资产 $asset 不在项目配置的目标范围内"
  fi
  state=$($SAPPER --store "$STORE" research status | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_state"])')
  cmd_reap
  n=$(windows | grep -c . || true)
  (( n < MAX_WORKERS )) || die 4 "已达到工作者上限：$n/$MAX_WORKERS"
  n=1
  while exists "pentest-w$n"; do n=$((n+1)); done
  pane="pentest-w$n"
  dir="$ROOT/$ENGAGEMENT_ID-w$n"
  mkdir -p "$dir/.claude"
  ln -sfn "../$ENGAGEMENT_ID/.sapper" "$dir/.sapper"
  cp /opt/sapper/AGENTS.md "$dir/AGENTS.md"
  cp /opt/sapper/AGENTS.md "$dir/CLAUDE.md"
  printf '%s\n' '{"permissions":{"defaultMode":"bypassPermissions"},"autoCompactEnabled":true}' \
    > "$dir/.claude/settings.json"
  python3 - "$dir" <<'PYTRUST'
import json, os, sys
path = os.path.expanduser("~/.claude.json")
try: data = json.load(open(path))
except Exception: data = {"hasCompletedOnboarding": True}
data.setdefault("projects", {})[sys.argv[1]] = {
    "hasTrustDialogAccepted": True, "bypassPermissionsModeAccepted": True}
json.dump(data, open(path, "w"))
PYTRUST
  printf '%s\n' "$mission" > "$dir/.mission.txt"
  printf '%s\n' "$role" > "$dir/.role"
  printf '%s\n' "$asset" > "$dir/.asset-id"
  local q_dir q_model command prompt ready=0 pane_text
  printf -v q_dir '%q' "$dir"
  printf -v q_model '%q' "$MODEL"
  command="cd $q_dir && claude --model $q_model --dangerously-skip-permissions 2>&1; echo DRIVE_PANE_EXITED; exec sleep infinity"
  tmux new-window -d -t "$SESSION" -n "$pane" "$command"
  prompt="请阅读 $role_file 和 $dir/.mission.txt。你是获准资产 $asset 的${role_name}。先阅读 $STORE/engagement-ref.json，再运行 $SAPPER --store $STORE research status。只在当前项目配置范围内工作；每次测试及其结果都写入研究账本，并向指挥官提交简明交接。"
  for _ in $(seq 1 75); do
    pane_text=$(tmux capture-pane -pt "$SESSION:$pane" 2>/dev/null || true)
    if printf '%s' "$pane_text" | grep -q '❯'; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready )); then
    tmux send-keys -t "$SESSION:$pane" -l -- "$prompt"
    tmux send-keys -t "$SESSION:$pane" Enter
  fi
  printf '已派工 %s 资产=%s 角色=%s 项目状态=%s\n' "$pane" "$asset" "$role_name" "$state"
}

cmd_board() {
  local fmt=${1:-text}
  [[ "$fmt" == text || "$fmt" == --json ]] || die 1 "用法：worker.sh board [--json]"
  local status
  status=$($SAPPER --store "$STORE" research status)
  if [[ "$fmt" == --json ]]; then
    printf '%s\n' "$status"
    return
  fi
  printf '%s\n' "$status" | PYTHONPATH="${SAPPER_LIB_DIR:-/opt/sapper/lib}" python3 -c '
import json,sys
from research import display_label
s=json.load(sys.stdin)
print("[看板] 项目=%s 策略=%s 用例=%s 候选=%s 已确认漏洞=%s 崩溃组=%s" %
      (s["engagement"],display_label(s["policy_state"]),s["cases"],s["candidates"],s["findings"],s["crash_groups"]))
print("产品画像=%s 主体=%s 数据流=%s 权限边界=%s" %
      (s["profile_claims"],s["principals"],s["data_flows"],s["boundaries"]))
print("用例结果：",{display_label(k):v for k,v in s["case_results"].items()})
for item in s.get("priority_queue", []):
    print("待研究 %s 资产=%s 优先级=%s 最近结果=%s" %
          (item["case_id"][:12],item["asset_id"],item["score"],display_label(item["last_result"])))
for item in s.get("review_queue", []):
    print("待复核 %s 边界=%s 状态=%s" %
          (item["candidate_id"],item["boundary_id"],display_label(item["state"])))'
  printf '工作者：'
  windows | tr '\n' ' '
  printf '\n'
}

cmd_list() { windows; }
cmd_peek() {
  local pane=${1:-} lines=${2:-40}
  [[ -n "$pane" && "$lines" =~ ^[0-9]+$ ]] || die 1 '用法：worker.sh peek <窗口名> [行数]'
  exists "$pane" || die 1 "窗口不存在：$pane"
  tmux capture-pane -pt "$SESSION:$pane" | tail -n "$lines"
}
cmd_msg() {
  local pane=${1:-} message=${2:-}
  [[ -n "$pane" && -n "$message" ]] || die 1 '用法：worker.sh msg <窗口名> "消息"'
  exists "$pane" || die 1 "窗口不存在：$pane"
  tmux send-keys -t "$SESSION:$pane" -l -- "$message"
  tmux send-keys -t "$SESSION:$pane" Enter
}
cmd_kill() {
  local pane=${1:-}
  [[ -n "$pane" ]] || die 1 '用法：worker.sh kill <窗口名>'
  exists "$pane" || die 1 "窗口不存在：$pane"
  tmux kill-window -t "$SESSION:$pane"
  printf '已停止 %s\n' "$pane"
}

case "${1:-}" in
  spawn) shift; cmd_spawn "$@" ;;
  reap) shift; cmd_reap ;;
  board) shift; cmd_board "$@" ;;
  list) shift; cmd_list "$@" ;;
  peek) shift; cmd_peek "$@" ;;
  msg) shift; cmd_msg "$@" ;;
  kill) shift; cmd_kill "$@" ;;
  *) die 1 '用法：worker.sh spawn|reap|board|list|peek|msg|kill ...' ;;
esac
