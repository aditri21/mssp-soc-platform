# 🐧 Ubuntu Installation Guide

Deploy the MSSP SOC AI Platform on Ubuntu **20.04 / 22.04 / 24.04**. Two supported paths:
**A) Docker** (simplest) or **B) bare-metal systemd** (one-shot installer).

Minimum: 2 vCPU · 2 GB RAM · 10 GB disk. Outbound HTTPS to your UTMStack, AI provider, SMTP.

---

## A) Docker Compose

```bash
# 1. Docker Engine + compose plugin
sudo apt-get update
sudo apt-get install -y ca-certificates curl
curl -fsSL https://get.docker.com | sudo sh

# 2. Get the project onto the server
sudo mkdir -p /opt && cd /opt
# copy the mssp-soc-platform folder here (scp / git / rsync), then:
cd mssp-soc-platform

# 3. Configure
cp .env.example .env
sed -i "s/^APP_SECRET=.*/APP_SECRET=$(openssl rand -hex 32)/" .env
nano .env     # set UTMSTACK_BASE_URL, UTMSTACK_API_KEY, AI_*, SMTP_*

# 4. Build & run (app on :8899; optional nginx TLS proxy on :80/:443)
sudo docker compose up -d --build
sudo docker compose ps
curl -s http://localhost:8899/api/health
```

TLS via the bundled nginx service:
```bash
# drop fullchain.pem + privkey.pem into deploy/certs/, set server_name in deploy/nginx.conf
sudo docker compose restart proxy
```

Manage:
```bash
sudo docker compose logs -f mssp-soc
sudo docker compose down          # stop
sudo docker compose up -d --build # update after code changes
```

---

## B) Bare-metal (systemd) — one-shot installer

```bash
cd mssp-soc-platform
sudo bash deploy/install-ubuntu.sh
```
The script: installs **Node.js 20**, creates the `soc` service user, copies the app to
`/opt/mssp-soc`, runs `npm install --omit=dev`, generates `.env` with a random `APP_SECRET`,
installs & starts the **`mssp-soc`** systemd service, and opens port 8899 in `ufw`.

Then configure and restart:
```bash
sudo nano /opt/mssp-soc/.env      # UTMSTACK_*, AI_*, SMTP_*
sudo systemctl restart mssp-soc
```

Service control:
```bash
sudo systemctl status mssp-soc
sudo journalctl -u mssp-soc -f    # live logs
sudo systemctl restart mssp-soc
```

### Manual bare-metal (if you prefer no script)
```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo bash -
sudo apt-get install -y nodejs
sudo useradd --system --home /opt/mssp-soc --shell /usr/sbin/nologin soc
sudo rsync -a --exclude node_modules ./ /opt/mssp-soc/
cd /opt/mssp-soc && sudo npm install --omit=dev
sudo cp .env.example .env
sudo install -m0644 deploy/mssp-soc.service /etc/systemd/system/
sudo chown -R soc:soc /opt/mssp-soc
sudo systemctl daemon-reload && sudo systemctl enable --now mssp-soc
```

---

## Reverse proxy (standalone nginx, non-docker)
```bash
sudo apt-get install -y nginx
sudo cp deploy/nginx.conf /etc/nginx/sites-available/mssp-soc
# edit upstream to 127.0.0.1:8899 and server_name/cert paths
sudo ln -s /etc/nginx/sites-available/mssp-soc /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
# Let's Encrypt:
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d soc.yourmssp.com
```
The nginx config already handles the **`/ws` WebSocket upgrade** for the realtime stream.

---

## Reaching an on-prem UTMStack
See **[INTEGRATION_UTMSTACK.md](INTEGRATION_UTMSTACK.md) §2** for IP:PORT forwarding
(SSH tunnel / iptables DNAT / socat / Docker host-gateway).

## Post-install checklist
- [ ] Changed `BOOTSTRAP_ADMIN_PASSWORD` / demo passwords (Settings → Users)
- [ ] Set a strong `APP_SECRET`
- [ ] Per-tenant UTMStack Base URL + API key, **Test Connection** green
- [ ] AI provider + key (or leave `none` for offline heuristic)
- [ ] SMTP/OAuth for report delivery
- [ ] TLS in front (nginx + cert); do not expose `:8899` publicly without it
- [ ] Backups of `/opt/mssp-soc/data` (or the `soc-data` Docker volume)

## Upgrade
```bash
# docker
cd /opt/mssp-soc && git pull && sudo docker compose up -d --build
# systemd
sudo rsync -a --exclude node_modules --exclude data ./ /opt/mssp-soc/
cd /opt/mssp-soc && sudo npm install --omit=dev && sudo systemctl restart mssp-soc
```
