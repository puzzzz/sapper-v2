#!/usr/bin/env bash
# 在宿主机部署独立 Web 控制层；指挥官仍由原 Docker 入口启动。
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_DIR="${SAPPER_WEB_CONFIG_DIR:-/etc/sapper-web}"
ENV_FILE="$CONFIG_DIR/web.env"
CERT_FILE="$CONFIG_DIR/cert.pem"
KEY_FILE="$CONFIG_DIR/key.pem"
DATA_ROOT="${SAPPER_WEB_DATA_ROOT:-/var/lib/sapper-web}"
WEB_PORT="${SAPPER_WEB_PORT:-18766}"
PUBLIC_IP="${SAPPER_WEB_PUBLIC_IP:-$(hostname -I | awk '{print $1}')}"
SERVICE_FILE=/etc/systemd/system/sapper-web.service

[[ "$EUID" == 0 ]] || { printf '请以 root 运行部署脚本\n' >&2; exit 1; }
[[ "$WEB_PORT" =~ ^[0-9]+$ ]] && (( WEB_PORT >= 1 && WEB_PORT <= 65535 )) \
  || { printf 'Web 端口无效\n' >&2; exit 1; }
[[ -n "$PUBLIC_IP" ]] || { printf '无法确定访问 IP；请设置 SAPPER_WEB_PUBLIC_IP\n' >&2; exit 1; }
command -v docker >/dev/null || { printf '缺少 docker CLI\n' >&2; exit 1; }
command -v openssl >/dev/null || { printf '缺少 openssl\n' >&2; exit 1; }

install -d -m 0700 "$CONFIG_DIR" "$DATA_ROOT" "$DATA_ROOT/projects"
if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
    -keyout "$KEY_FILE" -out "$CERT_FILE" -subj '/CN=Sapper Web' \
    -addext "subjectAltName=IP:$PUBLIC_IP,IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1
  chmod 0600 "$KEY_FILE"
  chmod 0644 "$CERT_FILE"
fi
if [[ -f "$ENV_FILE" ]]; then
  # 只读取本脚本曾写入的 root 私有配置，复部署时保持登录密钥。
  source "$ENV_FILE"
  WEB_PASSWORD="${SAPPER_WEB_PASSWORD:?}"
  CSRF_SECRET="${SAPPER_WEB_CSRF_SECRET:?}"
else
  WEB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  CSRF_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
fi
(umask 077; cat > "$ENV_FILE" <<EOF
SAPPER_WEB_PASSWORD=$WEB_PASSWORD
SAPPER_WEB_CSRF_SECRET=$CSRF_SECRET
SAPPER_WEB_HOST=0.0.0.0
SAPPER_WEB_PORT=$WEB_PORT
SAPPER_WEB_DATA_ROOT=$DATA_ROOT
SAPPER_WEB_CERT=$CERT_FILE
SAPPER_WEB_KEY=$KEY_FILE
SAPPER_WEB_IMAGE=sapper-pentest:latest
EOF
)
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Sapper pentest Web control console
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$REPO
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/python3 $REPO/web/server.py
Restart=on-failure
RestartSec=3
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now sapper-web.service
printf 'Web 控制台：https://%s:%s/\n' "$PUBLIC_IP" "$WEB_PORT"
printf '登录用户：operator；密码保存在 %s（仅 root 可读）\n' "$ENV_FILE"
