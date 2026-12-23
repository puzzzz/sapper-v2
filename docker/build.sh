#!/usr/bin/env bash
# 构建唯一的渗透研究指挥官镜像。
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-sapper-pentest:latest}"
WITH_GHIDRA="${WITH_GHIDRA:-1}"

docker build --build-arg "WITH_GHIDRA=$WITH_GHIDRA" \
  -f "$REPO/docker/Dockerfile" -t "$IMAGE" "$REPO"
printf '镜像已构建：%s\n' "$IMAGE"
