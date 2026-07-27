#!/usr/bin/env bash
# ============================================================================
#  MSSP SOC AI Platform - Ubuntu installer (bare-metal, systemd)
#  Tested on Ubuntu 20.04 / 22.04 / 24.04.  Run as root:  sudo bash install-ubuntu.sh
# ============================================================================
set -euo pipefail
APP_DIR=/opt/mssp-soc
NODE_MAJOR=20
SERVICE=mssp-soc

echo ">> [1/7] apt update + base packages"
apt-get update -y
apt-get install -y curl ca-certificates gnupg ufw rsync

echo ">> [2/7] install Node.js ${NODE_MAJOR}.x (NodeSource)"
if ! command -v node >/dev/null || [ "$(node -v | cut -c2-3)" -lt "18" ]; then
  curl -fsSL https://deb.nodesource.com/setup_${NODE_MAJOR}.x | bash -
  apt-get install -y nodejs
fi
node -v

echo ">> [3/7] create service user + directories"
id -u soc >/dev/null 2>&1 || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin soc
mkdir -p "$APP_DIR"

echo ">> [4/7] copy application files"
# Run this script from inside the extracted project directory.
SRC="$(cd "$(dirname "$0")/.." && pwd)"
rsync -a --exclude node_modules --exclude data/store.json --exclude .git "$SRC"/ "$APP_DIR"/
cd "$APP_DIR"

echo ">> [5/7] install production dependencies"
npm install --omit=dev --no-audit --no-fund

echo ">> [6/7] configure environment"
if [ ! -f "$APP_DIR/.env" ]; then
  cp "$APP_DIR/.env.example" "$APP_DIR/.env"
  SECRET=$(openssl rand -hex 32)
  sed -i "s/^APP_SECRET=.*/APP_SECRET=${SECRET}/" "$APP_DIR/.env"
  echo "   -> created .env (EDIT IT: set UTMSTACK_BASE_URL, UTMSTACK_API_KEY, AI + SMTP)"
fi
mkdir -p "$APP_DIR/data"
chown -R soc:soc "$APP_DIR"

echo ">> [7/7] install + start systemd service"
install -m 0644 "$APP_DIR/deploy/${SERVICE}.service" /etc/systemd/system/${SERVICE}.service
systemctl daemon-reload
systemctl enable ${SERVICE}
systemctl restart ${SERVICE}

# firewall (optional)
if command -v ufw >/dev/null; then ufw allow 8899/tcp || true; fi

sleep 2
echo "============================================================"
systemctl --no-pager --full status ${SERVICE} | head -n 8 || true
echo "============================================================"
echo "  MSSP SOC AI installed at ${APP_DIR}"
echo "  Service   : systemctl status ${SERVICE}"
echo "  Logs      : journalctl -u ${SERVICE} -f"
echo "  Web UI    : http://$(hostname -I | awk '{print $1}'):8899"
echo "  Next      : edit ${APP_DIR}/.env then 'systemctl restart ${SERVICE}'"
echo "============================================================"
