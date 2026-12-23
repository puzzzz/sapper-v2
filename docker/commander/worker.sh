#!/usr/bin/env bash
# 长期渗透研究的派工、通信与看板；指挥官仍通过 tmux 管理工作者。
set -euo pipefail

ROOT="${SAPPER_ROOT:-/work/runs}"
STORE="${SAPPER_PENTEST_STORE:?请设置 SAPPER_PENTEST_STORE}"
POLICY="${SAPPER_POLICY_PATH:?请设置 SAPPER_POLICY_PATH}"
SAPPER="${SAPPER_BIN:-sapper}"
SESSION="${SAPPER_SESSION:-sapper-cmd}"
TEMPLATES="${SAPPER_PENTEST_TEMPLATES:-/opt/sapper/templates/pentest}"
MAX_WORKERS="${SAPPER_MAX_WORKERS:-8}"
RUNTIME="${SAPPER_PANE_RUNTIME:-/opt/sapper/docker/commander/pane_runtime.py}"
ROUTES="${SAPPER_MODEL_ROUTES:-/opt/sapper/docker/commander/model_routes.py}"
BOARD="${SAPPER_WORKER_BOARD:-/opt/sapper/docker/commander/board.py}"
ENGAGEMENT_ID=$(basename "$(dirname "$STORE")")
PROJECT_DIR="$ROOT/$ENGAGEMENT_ID"
REGISTRY="$PROJECT_DIR/worker-panes"

die() { printf '[渗透工作者] 错误：%s\n' "$2" >&2; exit "$1"; }
windows() { tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -vx commander || true; }
exists() { tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -qx -- "$1"; }
pane_dir() { cat "$REGISTRY/$1" 2>/dev/null || true; }

asset_allowed() {
  PYTHONPATH="${SAPPER_LIB_DIR:-/opt/sapper/lib}" python3 - "$POLICY" "$1" <<'PY'
import json, sys
from research import validate_policy
p = validate_policy(json.load(open(sys.argv[1], encoding="utf-8")))
raise SystemExit(0 if sys.argv[2] in {t["id"] for t in p["targets"]} else 1)
PY
}

cmd_reap() {
  local pane dir mode pane_text result include_failed=0
  if [[ "${1:-}" == --all ]]; then include_failed=1; fi
  (( $# <= 1 )) || die 1 '用法：worker.sh reap [--all]'
  if (( $# == 1 )) && [[ "$1" != --all ]]; then die 1 '用法：worker.sh reap [--all]'; fi
  while IFS= read -r pane; do
    dir=$(pane_dir "$pane")
    [[ -n "$dir" && -d "$dir" ]] || continue
    pane_text=$(tmux capture-pane -pt "$SESSION:$pane" 2>/dev/null || true)
    [[ "$pane_text" == *DRIVE_PANE_EXITED* || -f "$dir/.worker-done" ]] || continue
    mode=$(cat "$dir/.mode" 2>/dev/null || printf tui)
    # TUI 意外退出先交给看门狗续跑；恢复耗尽的窗口保留在看板等待复核。
    if [[ "$mode" == tui && ! -f "$dir/.worker-done" && ! -f "$dir/.recovery-exhausted" ]]; then
      continue
    fi
    if [[ "$mode" == tui && -f "$dir/.recovery-exhausted" && ! -f "$dir/.worker-done" && $include_failed -eq 0 ]]; then
      continue
    fi
    (umask 077; tmux capture-pane -pt "$SESSION:$pane" -S -10000 > "$dir/.pane-last.txt") || true
    result=$(python3 - "$dir/.last-exit.json" <<'PY'
import json, sys
try:
    item = json.load(open(sys.argv[1], encoding="utf-8"))
    print(item.get("status", "未知"))
except (OSError, ValueError):
    print("未知")
PY
)
    : > "$dir/.worker-stopped"
    if ! tmux kill-window -t "$SESSION:$pane" 2>/dev/null; then
      rm -f "$dir/.worker-stopped"
      continue
    fi
    printf '已回收 %s 结果=%s 任务=%s/.mission.txt 输出=%s/.pane-last.txt；重新派工前核对用例历史及目标副作用\n' \
      "$pane" "$result" "$dir" "$dir"
  done < <(windows)
}

cmd_spawn() {
  local asset=${1:-} role=blackbox role_name mission="" tier=soldier tier_name tier_guidance
  local engine="${SAPPER_ENGINE:-claude}" gateway="${SAPPER_GATEWAY:-default}" gateway_set=0 mode=tui minutes=10 minutes_set=0 auto_loop=0
  local model_override="" selected_model="" pane_name="" arg state n pane dir role_file prompt resume_prompt
  [[ -n "$asset" ]] || die 1 '用法：worker.sh spawn <资产ID> [--tier scout|soldier|general] [--role <角色>] [--mission "任务"] [-p --minutes N [--auto]] [--engine claude|codex] [--gw <网关>] [--model <模型>] [--name <窗口名>]'
  shift
  while (( $# )); do
    arg=$1; shift
    case "$arg" in
      --tier) (( $# )) || die 1 '--tier 需要层级'; tier=$1; shift ;;
      --general) tier=general ;;
      --role) (( $# )) || die 1 '--role 需要角色代号'; role=$1; shift ;;
      --mission) (( $# )) || die 1 '--mission 需要任务说明'; mission=$1; shift ;;
      --model) (( $# )) || die 1 '--model 需要模型名称'; model_override=$1; shift ;;
      --engine) (( $# )) || die 1 '--engine 需要 claude 或 codex'; engine=$1; shift ;;
      --gw) (( $# )) || die 1 '--gw 需要网关名'; gateway=$1; gateway_set=1; shift ;;
      -p|--p|--bounded) mode=bounded ;;
      --auto) auto_loop=1 ;;
      --tui) mode=tui ;;
      --minutes) (( $# )) || die 1 '--minutes 需要正整数'; minutes=$1; minutes_set=1; shift ;;
      --name) (( $# )) || die 1 '--name 需要窗口名'; pane_name=$1; shift ;;
      *) die 1 "未知派工参数：$arg" ;;
    esac
  done
  if [[ "$engine" == codex && $gateway_set -eq 0 ]]; then gateway=default; fi
  [[ "$asset" =~ ^[A-Za-z0-9_.-]+$ ]] || die 1 '资产 ID 格式无效'
  [[ "$role" =~ ^[a-z][a-z0-9_-]{0,31}$ ]] || die 1 '角色代号无效'
  [[ "$gateway" =~ ^[A-Za-z][A-Za-z0-9_-]{0,31}$ ]] || die 1 '模型网关名称无效'
  [[ "$engine" == claude || "$engine" == codex ]] || die 1 '引擎必须是 claude 或 codex'
  [[ "$minutes" =~ ^[0-9]+$ ]] && (( 10#$minutes >= 1 && 10#$minutes <= 1440 )) \
    || die 1 '--minutes 必须为 1–1440 的整数'
  if [[ "$mode" == tui && $minutes_set -eq 1 ]]; then
    die 1 '--minutes 仅适用于 -p 限时任务；持续 TUI 不会按时自动结束'
  fi
  if [[ "$mode" != bounded && $auto_loop -eq 1 ]]; then
    die 1 '--auto 仅适用于 -p 限时工作者'
  fi
  [[ -z "$pane_name" || "$pane_name" =~ ^[A-Za-z][A-Za-z0-9_-]{0,39}$ ]] \
    || die 1 '--name 必须是安全的 tmux 窗口名'
  [[ "$pane_name" != commander ]] || die 1 '窗口名 commander 已保留'
  case "$tier" in
    scout)
      tier_name=侦察兵
      tier_guidance='先快速判断产品、可达入口、权限边界和下一步，留下线索与不确定性；不要把预研当作漏洞证明。'
      selected_model="${SAPPER_MODEL_SCOUT:-${SAPPER_MODEL_SOLDIER:-${SAPPER_MODEL:-sonnet}}}" ;;
    soldier)
      tier_name=士兵
      tier_guidance='完成明确的单项研究任务，记录每次尝试，并把卡点和下一步交接给指挥官。'
      selected_model="${SAPPER_MODEL_SOLDIER:-${SAPPER_MODEL:-sonnet}}" ;;
    general)
      tier_name=将军
      tier_guidance="负责复杂或多阶段研究路径；可用 /opt/sapper/docker/commander/worker.sh spawn $asset --tier soldier --role recon -p --minutes 15 --mission '限定的产品画像任务' 派出限时子任务，按实际任务改角色、时限和任务说明。子任务结束后读取输出和账本，再用 /opt/sapper/docker/commander/worker.sh reap 回收；遵守工作者上限，汇总证据和未打通环节。"
      selected_model="${SAPPER_MODEL_GENERAL:-${SAPPER_MODEL:-sonnet}}" ;;
    *) die 1 '任务层级无效' ;;
  esac
  if [[ "$engine" == codex ]]; then
    case "$tier" in
      scout) selected_model="${SAPPER_CODEX_MODEL_SCOUT:-${SAPPER_CODEX_MODEL:-}}" ;;
      soldier) selected_model="${SAPPER_CODEX_MODEL_SOLDIER:-${SAPPER_CODEX_MODEL:-}}" ;;
      general) selected_model="${SAPPER_CODEX_MODEL_GENERAL:-${SAPPER_CODEX_MODEL:-}}" ;;
    esac
    if [[ "$gateway" != default && -z "$model_override" && -z "$selected_model" ]]; then
      die 1 'Codex 使用非默认服务商时需要 --model 或 SAPPER_CODEX_MODEL，并在 Codex 配置中定义同名 model_provider'
    fi
    command -v codex >/dev/null || die 1 '找不到 codex CLI'
  else
    python3 "$ROUTES" check "$gateway" "$tier" "$selected_model" "$model_override" >/dev/null \
      || die 1 "模型网关或模型配置不可用：$gateway"
    command -v claude >/dev/null || die 1 '找不到 claude CLI'
  fi
  case "$role" in
    recon) role_name=产品情报员 ;;
    threat) role_name=威胁建模员 ;;
    blackbox) role_name=黑盒研究员 ;;
    binary) role_name=二进制逆向员 ;;
    source) role_name=源码辅助员 ;;
    verify) role_name=独立验证者 ;;
    report) role_name=报告员 ;;
    *) role_name="临时角色 $role" ;;
  esac
  role_file="$TEMPLATES/$role.md"
  [[ -f "$role_file" || -n "$mission" ]] || die 1 "临时角色 $role 需要 --mission 说明职责"
  asset_allowed "$asset" || die 1 "资产 $asset 不在项目配置的目标范围内"
  tmux has-session -t "$SESSION" 2>/dev/null || die 1 'tmux 会话不存在'
  state=$("$SAPPER" --store "$STORE" research status | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_state"])')

  mkdir -p "$REGISTRY"
  local spawn_fd
  exec {spawn_fd}> "$PROJECT_DIR/.spawn.lock"
  flock -x "$spawn_fd"
  n=$(cat "$PROJECT_DIR/.worker-seq" 2>/dev/null || printf 0)
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  n=$((10#$n + 1))
  printf '%s\n' "$n" > "$PROJECT_DIR/.worker-seq"
  pane="${pane_name:-pentest-w$n}"
  if exists "$pane"; then die 1 "窗口已存在：$pane"; fi
  local count
  count=$(windows | grep -c . || true)
  (( count < MAX_WORKERS )) || die 4 "已达到工作者上限：$count/$MAX_WORKERS；先查看并回收已完成任务"
  dir="$ROOT/$ENGAGEMENT_ID-w$n"
  mkdir -p "$dir/.claude"
  ln -sfn "../$ENGAGEMENT_ID/.sapper" "$dir/.sapper"
  cp /opt/sapper/AGENTS.md "$dir/AGENTS.md"
  cp /opt/sapper/AGENTS.md "$dir/CLAUDE.md"
  printf '%s\n' '{"permissions":{"defaultMode":"bypassPermissions"},"autoCompactEnabled":true}' \
    > "$dir/.claude/settings.json"
  python3 /opt/sapper/lib/project_hooks.py enable "$dir" >/dev/null \
    || die 1 '无法安装工作者项目级上下文钩子'
  python3 - "$dir" <<'PYTRUST'
import json, os, sys
path = os.path.join(os.environ["CLAUDE_CONFIG_DIR"], ".claude.json") if os.environ.get("CLAUDE_CONFIG_DIR") else os.path.expanduser("~/.claude.json")
try: data = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError): data = {"hasCompletedOnboarding": True}
data.setdefault("projects", {})[sys.argv[1]] = {
    "hasTrustDialogAccepted": True, "bypassPermissionsModeAccepted": True}
with open(path, "w", encoding="utf-8") as stream: json.dump(data, stream)
PYTRUST
  printf '%s\n' "$mission" > "$dir/.mission.txt"
  printf '%s\n' "$role" > "$dir/.role"
  printf '%s\n' "$tier" > "$dir/.tier"
  printf '%s\n' "${model_override:-$selected_model}" > "$dir/.model"
  printf '%s\n' "$asset" > "$dir/.asset-id"
  printf '%s\n' "$pane" > "$dir/.pane-name"
  printf '%s\n' "$mode" > "$dir/.mode"
  printf '%s\n' "$auto_loop" > "$dir/.auto-loop"
  printf '%s\n' "$engine" > "$dir/.engine"
  printf '%s\n' "$gateway" > "$dir/.gateway"
  if [[ -f "$role_file" ]]; then
    prompt="请阅读 $role_file、$dir/AGENTS.md 和 $dir/.mission.txt。你是获准资产 $asset 的${tier_name}，本轮专业分工为${role_name}。${tier_guidance}"
  else
    prompt="请阅读 $dir/AGENTS.md 和 $dir/.mission.txt。你是获准资产 $asset 的${tier_name}，本轮专业分工为${role_name}，具体职责由任务文件定义。${tier_guidance}"
  fi
  prompt+="先阅读 $STORE/engagement-ref.json，再用 $SAPPER --store $STORE graph 读取共享事实图中的提示、求助和汇报，运行 $SAPPER --store $STORE research status，并用 recall、kb search 和相关用例历史避免重复。只在当前项目范围内工作；每次测试及其结果都写入账本。卡住时用 /opt/sapper/docker/commander/worker.sh signal HELP 留下事实图求助；阶段成果用 REPORT。TUI 任务完成后先汇报和交接，再创建当前目录的 .worker-done；限时任务结束前写下发现和下一步。"
  resume_prompt="你从异常退出恢复，继续资产 $asset 的${role_name}任务。先阅读 $dir/.mission.txt、$STORE/engagement-ref.json、交接和测试账本，核对可能已产生的目标副作用，再决定下一步；不要重复已完成的测试。"
  python3 - "$dir" "$STORE" "$pane" "$mode" "$engine" "$gateway" "$tier" "$role" \
      "$selected_model" "$model_override" "$minutes" "$prompt" "$resume_prompt" "$auto_loop" "$asset" "$role_file" "$dir/.mission.txt" <<'PYMETA'
import json, os, sys
from pathlib import Path
directory = Path(sys.argv[1])
fields = ("store", "pane", "mode", "engine", "gateway", "tier", "role",
          "model", "model_override", "minutes", "prompt", "resume_prompt",
          "auto_loop", "asset_id", "role_file", "mission_file")
data = dict(zip(fields, sys.argv[2:]))
data["session_name"] = directory.name
fd = os.open(directory / ".pane.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(data, stream, ensure_ascii=False)
    stream.write("\n")
PYMETA
  printf '%s\n' "$dir" > "$REGISTRY/$pane"
  local q_dir q_runtime
  printf -v q_dir '%q' "$dir"
  printf -v q_runtime '%q' "$RUNTIME"
  tmux new-window -d -t "$SESSION" -n "$pane" "python3 $q_runtime $q_dir" \
    || die 1 "无法启动工作者窗口：$pane"
  exec {spawn_fd}>&-
  printf '已派工 %s 资产=%s 层级=%s 角色=%s 模式=%s 自动循环=%s 引擎=%s 模型=%s 网关=%s 项目状态=%s\n' \
    "$pane" "$asset" "$tier_name" "$role_name" "$mode" "$auto_loop" "$engine" "${model_override:-${selected_model:-配置默认}}" "$gateway" "$state"
}

cmd_board() {
  local fmt=${1:-text} status
  [[ "$fmt" == text || "$fmt" == --json ]] || die 1 '用法：worker.sh board [--json]'
  status=$("$SAPPER" --store "$STORE" research status)
  printf '%s\n' "$status" | python3 "$BOARD" "$STORE" "$ROOT" "$SESSION" "$fmt"
}
cmd_list() {
  cmd_board --json | python3 -c '
import json, sys
for item in json.load(sys.stdin)["workers"]:
    print("%s %s idle=%ss asset=%s tier=%s role=%s engine=%s model=%s" % (
        item["pane"], item["state"], item["idle_seconds"], item["asset_id"],
        item["tier"], item["role"], item["engine"], item["model"]))'
}
cmd_peek() {
  local pane=${1:-} lines=${2:-40}
  [[ -n "$pane" && "$lines" =~ ^[0-9]+$ ]] || die 1 '用法：worker.sh peek <窗口名> [行数]'
  exists "$pane" || die 1 "窗口不存在：$pane"
  tmux capture-pane -pt "$SESSION:$pane" | tail -n "$lines"
}
cmd_msg() {
  local pane=${1:-} message=${2:-} dir sender
  [[ -n "$pane" && -n "$message" ]] || die 1 '用法：worker.sh msg <窗口名> "消息"'
  exists "$pane" || die 1 "窗口不存在：$pane"
  dir=$(pane_dir "$pane")
  [[ -z "$dir" || ! -f "$dir/.last-exit.json" ]] || die 1 "工作者已退出：$pane；请先查看输出和测试历史"
  tmux send-keys -t "$SESSION:$pane" -l -- "$message"
  tmux send-keys -t "$SESSION:$pane" Enter
  sender=$(cat .pane-name 2>/dev/null || printf commander)
  python3 - "$STORE/ai-channel.jsonl" "$sender" "$pane" "$message" <<'PYMSG'
import fcntl, json, os, sys
from datetime import datetime, timezone
path, sender, target, message = sys.argv[1:]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
with os.fdopen(fd, "a", encoding="utf-8") as stream:
    fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
    stream.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(),
                             "from": sender, "to": target, "message": message}, ensure_ascii=False) + "\n")
    stream.flush()
    os.fsync(stream.fileno())
PYMSG
}
cmd_hint() {
  local asset=${1:-} message=${2:-} creator
  [[ -n "$asset" && -n "$message" ]] || die 1 '用法：worker.sh hint <资产ID> "情报"'
  asset_allowed "$asset" || die 1 "资产不在项目范围内：$asset"
  creator=$(cat .pane-name 2>/dev/null || printf commander)
  "$SAPPER" --store "$STORE" hint "[HINT][$asset] $message" --creator "$creator"
}
cmd_signal() {
  local kind=${1:-} message=${2:-} asset pane
  [[ -n "$message" ]] || die 1 '用法：worker.sh signal HELP|REPORT|RESOLVED "内容或求助事实 ID"'
  asset=$(cat .asset-id 2>/dev/null || printf 未知)
  pane=$(cat .pane-name 2>/dev/null || printf commander)
  case "$kind" in
    HELP|REPORT)
      "$SAPPER" --store "$STORE" fact "[$kind][$asset][$pane] $message" \
        --kind note --creator "$pane" --data "asset_id=$asset" ;;
    RESOLVED)
      "$SAPPER" --store "$STORE" fact "[HELP-RESOLVED][$asset][$pane] $message" \
        --kind note --creator "$pane" --data "resolves=$message" ;;
    *) die 1 '信号类型必须是 HELP、REPORT 或 RESOLVED' ;;
  esac
}
cmd_kill() {
  local pane=${1:-}
  [[ -n "$pane" ]] || die 1 '用法：worker.sh kill <窗口名>'
  [[ "$pane" != commander ]] || die 1 '不能通过 worker.sh kill 停止指挥官'
  exists "$pane" || die 1 "窗口不存在：$pane"
  local dir
  dir=$(pane_dir "$pane")
  [[ -z "$dir" ]] || : > "$dir/.worker-stopped"
  if ! tmux kill-window -t "$SESSION:$pane"; then
    [[ -z "$dir" ]] || rm -f "$dir/.worker-stopped"
    die 1 "无法停止窗口：$pane"
  fi
  printf '已停止 %s；原工作目录与账本仍保留\n' "$pane"
}
cmd_retry() {
  local pane=${1:-} dir mode
  [[ -n "$pane" ]] || die 1 '用法：worker.sh retry <窗口名>；先核对测试历史与目标副作用'
  dir=$(pane_dir "$pane")
  [[ -n "$dir" && -d "$dir" ]] || die 1 "没有该工作者的持久记录：$pane"
  mode=$(cat "$dir/.mode" 2>/dev/null || printf tui)
  [[ "$mode" == tui ]] || die 1 '限时任务不可自动重试；请核对历史后新建任务'
  [[ ! -f "$dir/.worker-stopped" ]] || die 1 '工作者已主动停止；请新建任务'
  [[ ! -f "$dir/.worker-done" ]] || die 1 '工作者已完成并交接；请新建任务'
  rm -f "$dir/.recovery-exhausted"
  printf '0\n' > "$dir/.restart-count"
  printf '已允许 %s 在下轮看门狗检查时续跑；请检查对应测试历史\n' "$pane"
}

case "${1:-}" in
  spawn) shift; cmd_spawn "$@" ;;
  reap) shift; cmd_reap "$@" ;;
  board) shift; cmd_board "$@" ;;
  list) shift; cmd_list ;;
  peek) shift; cmd_peek "$@" ;;
  msg) shift; cmd_msg "$@" ;;
  hint) shift; cmd_hint "$@" ;;
  signal) shift; cmd_signal "$@" ;;
  retry) shift; cmd_retry "$@" ;;
  kill) shift; cmd_kill "$@" ;;
  *) die 1 '用法：worker.sh spawn|reap|board|list|peek|msg|hint|signal|retry|kill ...' ;;
esac
