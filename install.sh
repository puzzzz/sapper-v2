#!/usr/bin/env bash
# 在本机安装渗透研究 CLI；指挥官镜像使用镜像内的副本。
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$REPO/lib/sapper.py"
DEST_DIR="${HOME}/.local/bin"
DEST="$DEST_DIR/sapper"
SKILL_DIR="${HOME}/.claude/skills"
SKILL_LINK="$SKILL_DIR/sapper-setup"

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -L "$DEST" && "$(readlink "$DEST")" == "$SOURCE" ]]; then
    rm "$DEST"
    printf '已移除：%s\n' "$DEST"
  fi
  if [[ -L "$SKILL_LINK" && "$(readlink "$SKILL_LINK")" == "$REPO/skill" ]]; then
    rm "$SKILL_LINK"
    printf '已移除：%s\n' "$SKILL_LINK"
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
mkdir -p "$SKILL_DIR"
ln -sfn "$REPO/skill" "$SKILL_LINK"
printf '已安装：%s -> %s\n' "$SKILL_LINK" "$REPO/skill"
