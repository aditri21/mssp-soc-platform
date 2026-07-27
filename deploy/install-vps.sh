#!/usr/bin/env bash
# =============================================================================
#  MSSP SOC AI — installer untuk VPS Ubuntu (akses lewat IP, tanpa port :8899)
#
#    sudo bash deploy/install-vps.sh
#    → http://<ip-vps>/
#
#  Yang dilakukan:
#    1. pasang Docker + plugin compose (repo resmi Docker)
#    2. buat .env dengan APP_SECRET acak dan password admin acak
#    3. nyalakan firewall UFW: SSH + HTTP saja
#    4. build & jalankan; nginx di port 80, app tidak terekspos ke internet
#
#  Aman dijalankan ulang: .env yang sudah ada TIDAK ditimpa.
# =============================================================================
set -euo pipefail

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLD=$'\e[1m'; RST=$'\e[0m'
say(){ echo "${BLD}==>${RST} $*"; }
warn(){ echo "${YLW}!! $*${RST}"; }
die(){ echo "${RED}xx $*${RST}" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Jalankan sebagai root:  sudo bash deploy/install-vps.sh"
cd "$(dirname "$0")/.."
APP_DIR="$(pwd)"
say "Direktori aplikasi: $APP_DIR"

# ---------------------------------------------------------------- 1. Docker
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  say "Docker sudah terpasang: $(docker --version)"
else
  say "Memasang Docker Engine + compose plugin..."
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg >/dev/null
  install -m 0755 -d /etc/apt/keyrings
  if [ ! -f /etc/apt/keyrings/docker.asc ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
  fi
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker
  say "Docker terpasang: $(docker --version)"
fi

# ---------------------------------------------------------------- 2. .env
ADMIN_PW=""
if [ -f .env ]; then
  warn ".env sudah ada — tidak ditimpa (kredensial lama dipertahankan)."
else
  say "Membuat .env baru dengan kredensial acak..."
  SECRET="$(openssl rand -hex 32)"
  ADMIN_PW="$(openssl rand -base64 15 | tr -d '/+=' | cut -c1-16)"
  cp .env.example .env
  sed -i "s|^APP_SECRET=.*|APP_SECRET=${SECRET}|" .env
  if grep -q '^BOOTSTRAP_ADMIN_PASSWORD=' .env; then
    sed -i "s|^BOOTSTRAP_ADMIN_PASSWORD=.*|BOOTSTRAP_ADMIN_PASSWORD=${ADMIN_PW}|" .env
  else
    echo "BOOTSTRAP_ADMIN_PASSWORD=${ADMIN_PW}" >> .env
  fi
  grep -q '^PORT=' .env || echo 'PORT=8899' >> .env
  chmod 600 .env
  say "APP_SECRET dan password admin dibuat acak."
fi

# ---------------------------------------------------------------- 3. firewall
if command -v ufw >/dev/null 2>&1; then
  say "Mengatur firewall (SSH + HTTP)..."
  ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 80/tcp  >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
  ufw status | sed 's/^/    /'
else
  warn "ufw tidak ada — pastikan hanya port 22 dan 80 yang terbuka di firewall VPS Anda."
fi

# ---------------------------------------------------------------- 4. jalankan
say "Build & menjalankan container..."
docker compose -f docker-compose.vps.yml up -d --build

sleep 6
IP="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"

echo
echo "============================================================"
echo "  ${GRN}MSSP SOC AI aktif${RST}"
echo "  URL      : ${BLD}http://${IP}/${RST}   (tanpa :8899)"
echo "  Admin    : $(grep -E '^BOOTSTRAP_ADMIN_EMAIL=' .env | cut -d= -f2- || echo admin@mssp.local)"
if [ -n "$ADMIN_PW" ]; then
echo "  Password : ${BLD}${ADMIN_PW}${RST}"
echo "             ${YLW}Catat sekarang — tidak ditampilkan lagi.${RST}"
else
echo "  Password : (pakai yang ada di .env)"
fi
echo "------------------------------------------------------------"
echo "  Status   : docker compose -f docker-compose.vps.yml ps"
echo "  Log      : docker compose -f docker-compose.vps.yml logs -f mssp-soc"
echo "  Stop     : docker compose -f docker-compose.vps.yml down"
echo "             (JANGAN pakai -v, itu menghapus data)"
echo "============================================================"
echo
warn "Ini HTTP polos: password login lewat jaringan tanpa enkripsi."
warn "Untuk selain demo, pasang domain + HTTPS — lihat docs/INSTALL_VPS.md."
