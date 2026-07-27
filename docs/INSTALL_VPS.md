# Deploy di VPS Ubuntu — akses lewat IP, tanpa `:8899`

Singkatnya: **bisa**, dan tidak perlu port forwarding sama sekali. VPS sudah punya
IP publik; yang dibutuhkan hanya reverse proxy nginx di port 80 yang meneruskan
ke aplikasi di port 8899.

```
Browser  ──►  http://<ip-vps>/        (port 80, nginx)
                    │
                    └──►  mssp-soc:8899   (jaringan internal Docker, tidak terbuka ke internet)
```

Aplikasi **tidak** dipublikasikan ke host, jadi `http://<ip-vps>:8899` tidak bisa
diakses dari luar. Hanya nginx yang menghadap internet.

---

## Cara cepat (satu perintah)

Ubuntu 22.04 / 24.04 / 26.04 LTS, VPS baru, sebagai root:

```bash
# 1. salin paket ke VPS lalu ekstrak
unzip MSSP-SOC-AI-Platform-v2.8.3.zip
cd mssp-soc-platform

# 2. jalankan installer
sudo bash deploy/install-vps.sh
```

Installer akan:

1. memasang Docker Engine + plugin compose dari repo resmi Docker
2. membuat `.env` dengan **`APP_SECRET` acak** dan **password admin acak**
3. menyalakan UFW: hanya SSH (22) dan HTTP (80)
4. build dan menjalankan container

Di akhir, password admin ditampilkan **satu kali**. Catat saat itu juga.

Selesai — buka `http://<ip-vps>/`.

---

## Cara manual

```bash
cp .env.example .env
nano .env          # WAJIB: APP_SECRET acak + BOOTSTRAP_ADMIN_PASSWORD sendiri
docker compose -f docker-compose.vps.yml up -d --build
```

Ganti port bila 80 sudah dipakai:

```bash
echo "HTTP_PORT=8080" >> .env
docker compose -f docker-compose.vps.yml up -d
```

---

## Perintah harian

| Keperluan | Perintah |
|---|---|
| Status | `docker compose -f docker-compose.vps.yml ps` |
| Log aplikasi | `docker compose -f docker-compose.vps.yml logs -f mssp-soc` |
| Log nginx | `docker compose -f docker-compose.vps.yml logs -f proxy` |
| Restart | `docker compose -f docker-compose.vps.yml restart` |
| Stop | `docker compose -f docker-compose.vps.yml down` |
| Update kode | `docker compose -f docker-compose.vps.yml up -d --build` |

> **Jangan pernah** `docker compose down -v`. Opsi `-v` menghapus volume
> `soc-data` berisi seluruh customer, insiden, dan jejak audit.

---

## ⚠️ Ini HTTP polos — baca sebelum dipakai selain demo

Akses lewat IP tanpa domain berarti **tidak ada enkripsi**. Password login,
token sesi, dan kredensial SIEM yang Anda ketik di menu Integrate melintasi
internet dalam bentuk terbaca. Siapa pun di jalur jaringan bisa membacanya.

Untuk demo tertutup dengan data simulasi, itu bisa diterima. Untuk apa pun yang
menyangkut data customer sungguhan, jangan berhenti di sini.

**Minimum yang harus dilakukan meski hanya demo:**

- [ ] Password admin acak (installer sudah melakukannya) — jangan `ChangeMe!2026`
- [ ] Buka **Settings → Data & Keamanan** dan pastikan tidak ada akun yang masih memakai password bawaan
- [ ] Firewall hanya membuka 22 dan 80
- [ ] Jangan isi kredensial SIEM produksi selama masih HTTP

---

## HTTPS langsung dari aplikasi (tanpa nginx, akses lewat IP)

Untuk LAN/on-prem yang diakses lewat IP, aplikasi bisa melayani HTTPS sendiri
dan membuat sertifikatnya sendiri:

```bash
# .env
TLS_ENABLED=true
TLS_PORT=443            # agar URL tanpa nomor port
TLS_HOSTS=192.168.232.152,soc.kantor.local
```

Lalu jalankan ulang. Hasilnya:

- `https://192.168.232.152` — tanpa port
- `http://192.168.232.152:8899` — tetap aktif (set `FORCE_HTTPS=true` bila ingin dialihkan)

Sertifikat dibuat di `data/certs/` dan dipakai ulang setiap restart.

**Port 443 butuh hak akses.** Jalankan lewat Docker (container sudah root), atau
di instalasi langsung beri izin sekali:

```bash
sudo setcap cap_net_bind_service=+ep $(which node)
```

Bila tidak boleh, aplikasi otomatis turun ke `TLS_FALLBACK_PORT` (8443) dan
menyebutkan alasannya di log — tidak diam-diam mati.

**Peringatan browser itu wajar.** Sertifikat self-signed mencegah penyadapan,
tetapi browser tidak bisa memverifikasi *siapa* lawan bicaranya, jadi tetap
muncul peringatan sampai sertifikat dipercaya di komputer klien:

```bash
# ambil sertifikatnya untuk dibagikan ke klien
openssl s_client -connect 192.168.232.152:443 -showcerts </dev/null 2>/dev/null | openssl x509 > soc-ca.crt
```

Di Windows: impor `soc-ca.crt` ke **Trusted Root Certification Authorities**.
Untuk menghilangkan peringatan tanpa langkah manual, perlu domain sungguhan +
sertifikat dari CA (lihat bagian berikut).

## Menaikkan ke HTTPS (disarankan)

Setelah punya domain yang diarahkan ke IP VPS:

```bash
# 1. arahkan A record  soc.domainanda.com  ->  <ip-vps>
sudo apt install -y certbot
sudo certbot certonly --standalone -d soc.domainanda.com   # hentikan proxy dulu bila perlu

# 2. salin sertifikat ke folder yang dibaca nginx
sudo mkdir -p deploy/certs
sudo cp /etc/letsencrypt/live/soc.domainanda.com/fullchain.pem deploy/certs/
sudo cp /etc/letsencrypt/live/soc.domainanda.com/privkey.pem  deploy/certs/

# 3. pakai config nginx yang sudah ada untuk domain + TLS
sudo sed -i 's/soc.yourmssp.com/soc.domainanda.com/' deploy/nginx.conf
```

Lalu ubah `docker-compose.vps.yml` bagian `proxy` agar memakai
`./deploy/nginx.conf` dan menambahkan port `443:443` serta mount `./deploy/certs`.
Buka juga firewall: `sudo ufw allow 443/tcp`.

---

## Menghubungkan ke SIEM on-premise

Ini bagian yang sering terlewat. VPS ada di internet, sedangkan Wazuh/UTMStack
Anda ada di LAN (`10.x`) di belakang NAT. **Platform di VPS tidak bisa
menghubungi SIEM di LAN Anda** kecuali ada jalur khusus.

Tanpa membuka port kantor ke internet, pilihannya:

| Cara | Butuh buka port di kantor? | Catatan |
|---|---|---|
| **Tailscale / ZeroTier** | Tidak | Paling mudah; VPS dan server SIEM jadi satu jaringan mesh |
| **WireGuard** | Tidak (cukup 1 port UDP di VPS) | Dikelola sendiri, tanpa layanan pihak ketiga |
| **SSH reverse tunnel** | Tidak | `ssh -R 9200:indexer:9200 vps` dari sisi kantor; sederhana tapi rapuh |
| Port forwarding router | Ya | Mengekspos SIEM ke internet — tidak disarankan |

Selama belum ada jalur itu, VPS tetap bisa dipakai untuk **demo** dengan
Realtime Simulator menyala (Settings → Platform → Realtime Simulator).
Feed ancaman global tetap berfungsi karena hanya butuh koneksi keluar.

---

## Ukuran VPS

| Pemakaian | vCPU | RAM | Disk |
|---|---|---|---|
| Demo / simulator | 1 | 1 GB | 10 GB |
| 1–3 customer live | 2 | 2 GB | 20 GB |
| >3 customer, retensi besar | 2–4 | 4 GB | 40 GB+ |

Data tumbuh sesuai batas retensi di **Settings → Data & Keamanan**. Arsip audit
(`data/audit-archive/`) bertambah terus — masukkan ke rotasi backup Anda.
