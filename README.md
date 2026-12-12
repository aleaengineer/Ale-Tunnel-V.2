# Ale Tunnel V2

Panel web VPN remote berbasis Go untuk manajemen **L2TP/IPsec** dan **SSTP** yang terintegrasi dengan **MikroTik CHR**.

Project ini menangani alur customer (registrasi/login, order VPN, tambah port forwarding, top-up saldo, invoice, status layanan) dan panel admin (verifikasi deposit, pengaturan sistem, trial, notifikasi Telegram, monitoring CHR).

## Fitur

- **VPN Remote**: L2TP/IPsec & SSTP (akun PPP dibuat/sinkron ke CHR via API RouterOS)
- **IP VPN static per akun** (dialokasikan saat akun dibuat)
- **Port Forwarding**: order port publik ke IP VPN customer, tambah port ke akun VPN yang sudah ada
- **Top-up saldo manual**: BRI, Mandiri, DANA, GoPay, LinkAja, QRIS (QRIS bisa diupload admin)
- **Bukti transfer + verifikasi admin** (halaman tunggu auto-redirect saat disetujui)
- **Invoice/riwayat order** (deposit & port)
- **Trial port** (opsional, 1x klaim)
- **Auto-expire / auto-renew port** + suspend PPP otomatis saat tidak ada port aktif
- **Reset password PPP** dari dashboard
- **Halaman status layanan** (`/status`) + health data admin
- **Traffic sampling/history** (`/traffic`)
- **Wizard/setup helper MikroTik** di dashboard
- **Keamanan**: session login, rate limit login, captcha math/Cloudflare Turnstile, alert login admin Telegram, 2FA TOTP admin (opsional)
- **Notifikasi Telegram**: top-up masuk/disetujui/ditolak, order port/trial, port H-3/H-1, expired, auto-renew sukses/gagal, CHR offline

## Stack

- Go (web app/server)
- SQLite (penyimpanan data)
- MikroTik RouterOS API (sinkron PPP secret / NAT / profile)
- Docker / Docker Compose (deploy)

## Struktur Singkat

```text
.
├── app/                  # kode aplikasi (handler, action, worker, template, static)
├── cmd/                  # entrypoint
├── Dockerfile
├── docker-compose.yml
├── deploy.sh
├── .env.example
└── README.md
```

## Konfigurasi

Salin `.env.example` menjadi `.env`, lalu sesuaikan:

```env
SECRET_KEY=change-me
DATA_DIR=/data
PORT=8000

CHR_HOST=127.0.0.1
CHR_PORT=8728
CHR_USER=admin
CHR_PASS=admin

ADMIN_USERNAME=admin
ADMIN_PASSWORD=change-me
```

Catatan:
- Ganti `SECRET_KEY`, kredensial admin, dan kredensial CHR sebelum produksi.
- `CHR_HOST` harus bisa dijangkau dari container/app panel (mis. `host.docker.internal` atau nama container dalam Docker network yang sama).

## Menjalankan (Docker)

Build dan jalankan:

```bash
docker compose up -d --build
```

Cek log:

```bash
docker compose logs -f
```

Secara default contoh compose memetakan port `8090:8000` (lihat `docker-compose.yml`). Sesuaikan dengan kebutuhan server Anda.

## Deploy Script

`deploy.sh` melakukan build binary Go di host lalu menjalankan container:

```bash
./deploy.sh
```

Script ini cocok untuk mesin dengan resource terbatas karena build tidak dilakukan di dalam image runtime.

## Integrasi MikroTik CHR (Ringkas)

Panel membutuhkan akses API RouterOS CHR (default port `8728`).

Yang perlu disiapkan di CHR:
- API service aktif
- User API (full) untuk panel
- L2TP/SSTP server dikonfigurasi
- IP pool/profile PPP sesuai kebutuhan
- NAT masquerade untuk subnet VPN agar client bisa akses internet

Panel akan mengelola sinkronisasi akun PPP/port forwarding sesuai konfigurasi dan alur aplikasi.

## Catatan Keamanan

- Jangan commit `.env`, database, folder `data/`, atau file upload.
- Segera ganti password admin default setelah instalasi.
- Gunakan reverse proxy (mis. Caddy/Nginx) + HTTPS untuk produksi.
- Batasi akses port management CHR (API/Winbox/SSH) seperlunya.

## Lisensi

Belum ditentukan. Tambahkan lisensi sesuai kebutuhan project.
