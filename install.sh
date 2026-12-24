#!/usr/bin/env bash
# 在本机安装渗透研究 CLI；指挥官镜像使用镜像内的副本。
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$REPO/lib/sapper.py"
DEST_DIR="${HOME}/.local/bin"
DEST="$DEST_DIR/sapper"
CSC_SKILL_LINK="${CLAUDE_CONFIG_DIR:-${HOME}/.costrict}/skills/sapper-setup"
CODEX_SKILL_LINK="${CODEX_HOME:-${HOME}/.codex}/skills/sapper-setup"

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -L "$DEST" && "$(readlink "$DEST")" == "$SOURCE" ]]; then
    rm "$DEST"
    printf '已移除：%s\n' "$DEST"
  fi
  for skill_link in "$CSC_SKILL_LINK" "$CODEX_SKILL_LINK"; do
    if [[ -L "$skill_link" && "$(readlink "$skill_link")" == "$REPO/skill" ]]; then
      rm "$skill_link"
      printf '已移除：%s\n' "$skill_link"
    fi
  done
  old_link="${HOME}/.claude/skills/sapper-setup"
  if [[ -L "$old_link" && "$(readlink "$old_link")" == "$REPO/skill" ]]; then
    rm "$old_link"
    printf '已移除：%s\n' "$old_link"
  fi
  exit 0
fi
if [[ $# -gt 0 ]]; then
  printf '用法：bash install.sh [--uninstall]\n' >&2
  exit 2
fi
mkdir -p "$DEST_DIR"
ln -sfn "$SOURCE" "$DEST"
chmod +x "$SOURCE"
printf '已安装：%s -> %s\n' "$DEST" "$SOURCE"
old_link="${HOME}/.claude/skills/sapper-setup"
if [[ -L "$old_link" && "$(readlink "$old_link")" == "$REPO/skill" ]]; then
  rm "$old_link"
fi
for skill_link in "$CSC_SKILL_LINK" "$CODEX_SKILL_LINK"; do
  mkdir -p "$(dirname "$skill_link")"
  ln -sfn "$REPO/skill" "$skill_link"
  printf '已安装：%s -> %s\n' "$skill_link" "$REPO/skill"
done
