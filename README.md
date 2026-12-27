# PUN Tools Server v1.0.0

Backend khusus **PUN Tools** (satu APK untuk admin + user), terpisah
dari PUN Toko. User daftar/login username+password; admin menambah
tools (kode HTML satu file atau link URL) yang langsung muncul di
katalog semua user, bisa ban/hapus user, mengatur pengumuman, dan
maintenance Tools. Tool pertama yang terpasang otomatis saat
database pertama dibuat: **Get Coder HTML via Link**.

**Fokus Tools saja.** Tidak ada endpoint/data/branding toko,
e-wallet, pesanan, maupun AI Agent di server ini: `/api/toko/*`,
`/api/ai`, `/api/auth/*`, `/api/me`, dan `/api/admin/*` membalas 404.
Bila server ini kebetulan membaca `db.json` lama dari server
gabungan/toko, bagian Tools-nya diambil dan data toko dibuang dari
file itu; server tidak crash.

Password admin hanya dari environment (`ADMIN_USERNAME` /
`ADMIN_PASSWORD`), tidak ada di kode. Password user di-hash scrypt +
salt per user, tidak pernah disimpan polos.

Node.js zero-dependency (tidak perlu `npm install`), database file
JSON penulisan atomik di folder `DATA_DIR` (isi hanya data Tools:
`settings`, `users`, `tools`, `seeded`). Sengaja **tidak ada
`public/index.html`**: halaman depan tertanam di `server.js` dan
pengelolaan Tools dilakukan dari APK PUN Tools.

## Endpoint

- `GET /health` — status server (`service: "pun-tools"`,
  `tools: true`, `toolsVersion: "1.0.0"`, `maintenance`,
  `adminConfigured`).
- `POST /api/tools/auth/register` — daftar user (username 3–32,
  password minimal 6).
- `POST /api/tools/auth/login` — login user, atau admin bila
  username-nya username admin.
- `GET /api/tools/catalog` — katalog tools aktif (butuh login;
  admin melihat semua termasuk nonaktif).
- `GET /api/tools/item/:id` — isi tool (kode HTML / link).
- Admin (token login admin):
  `GET /api/tools/admin/overview`,
  `POST /api/tools/admin/tools`,
  `PATCH|DELETE /api/tools/admin/tools/:id`,
  `PATCH /api/tools/admin/settings`,
  `PATCH|DELETE /api/tools/admin/users/:id`.

## Deploy — jalur A: service Railway baru (toko tetap hidup)

1. Buat repo GitHub baru, mis. `pun-tools-server`, isi dengan file
   paket ini (`server.js`, `package.json`, `Dockerfile`, dan
   kawan-kawannya), lalu commit.
2. Di Railway buat **service baru** dari repo itu (project yang sama
   boleh). Service baru memakai kuota/kredit Railway yang sama
   dengan service toko, jadi jatah gratis bisa habis lebih cepat —
   tidak ada jaminan gratis selamanya.
3. Tambah **Volume** dengan mount path `/data`.
4. Isi **Variables** langsung di Railway (jangan lewat chat):
   `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOKEN_SECRET`,
   `DATA_DIR=/data`.
5. Buat **domain publik** untuk service baru, buka
   `https://<domain>/health` — harus ada `"service":"pun-tools"`
   dan `"tools":true`.
6. Kirim domain itu ke Muse agar APK PUN Tools dibangun ulang
   menunjuk domain Tools (APK lama masih menunjuk domain toko).

## Deploy — jalur B: menimpa service lama (toko berhenti)

1. Ganti isi repo GitHub `pun-cloud-server` dengan file paket ini,
   lalu commit dan tunggu Railway redeploy.
2. Volume `/data` dan Variables lama boleh tetap; `ADMIN_PASSWORD`
   lama menjadi password admin Tools. Variable AI lama boleh
   dihapus. Jangan kirim password lewat chat.
3. **Peringatan:** PUN Toko di service itu berhenti/hilang —
   APK Toko Admin/Pembeli tidak bisa lagi memakai server tersebut,
   dan data toko di `db.json` dibuang saat server Tools pertama
   jalan. APK PUN Tools v1.0.0 yang sudah menunjuk domain itu
   langsung cocok setelah redeploy.
4. Buka `https://<domain>/health` — harus ada
   `"service":"pun-tools"` dan `"tools":true`, lalu login admin di
   APK PUN Tools.

## Jalan lokal

```sh
ADMIN_PASSWORD=rahasia-kamu TOKEN_SECRET=acak-panjang DATA_DIR=./data node server.js
```
