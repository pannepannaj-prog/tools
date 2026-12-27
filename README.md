# PUN Tools Server v1.1.0

Backend khusus **PUN Tools**, terpisah dari PUN Toko. Dipakai oleh
**APK Admin terpisah** (pengelolaan) dan **APK user PUN Tools
v1.1.0** (katalog). User daftar/login username+password; admin
menambah tools yang langsung muncul di katalog, bisa ban/hapus user,
mengatur pengumuman, dan maintenance Tools. Tool pertama yang
terpasang otomatis saat database pertama dibuat: **Get Coder HTML
via Link**.

**Fokus Tools saja.** Tidak ada endpoint/data/branding toko,
e-wallet, pesanan, maupun AI Agent di server ini: `/api/toko/*`,
`/api/ai`, `/api/auth/*`, `/api/me`, dan `/api/admin/*` membalas 404.
Bila server ini kebetulan membaca `db.json` lama dari server
gabungan/toko, bagian Tools-nya diambil dan data toko dibuang dari
file itu; server tidak crash.

Password admin hanya dari environment (`ADMIN_USERNAME` /
`ADMIN_PASSWORD`), tidak ada di kode. Password user dan PIN tool
di-hash scrypt + salt, tidak pernah disimpan atau dikirim polos.

Node.js zero-dependency (tidak perlu `npm install`), database file
JSON penulisan atomik di folder `DATA_DIR` (isi hanya data Tools:
`settings`, `users`, `tools`, `seeded`). Sengaja **tidak ada
`public/index.html`**: halaman depan tertanam di `server.js` dan
pengelolaan Tools dilakukan dari APK Admin.

## Role user

- `user` — user biasa (bawaan saat daftar).
- `special` — user **Khusus**, diberikan admin dari APK Admin
  (daftar user → ubah role). Perubahan role langsung berlaku walau
  user sedang login, karena server selalu membaca role terkini dari
  database, bukan dari token.
- `admin` — hanya akun admin dari environment server, bukan role
  yang bisa diberikan ke user.

Respons register/login dan `GET /api/tools/me` memuat role terkini
(`user` / `special` / `admin`); respons katalog juga memuat `role`
dan `username` peminta.

## Tipe dan akses tool

Tipe tool (`type`):

- `html` — kode HTML satu file, maks 1.000.000 karakter.
- `link` — link URL `http://` / `https://`.
- `text` — teks biasa, maks 100.000 karakter, wajib non-kosong.

Akses tool (`access`), diatur admin per tool:

- `public` — semua user login bisa membuka.
- `special` — hanya user Khusus (dan admin).
- `pin` — semua user login, tetapi harus memasukkan PIN tool
  (4–8 digit) dulu.
- `special_pin` — hanya user Khusus **dan** harus memasukkan PIN.

Katalog (`GET /api/tools/catalog`) hanya memuat metadata tool
(nama, ikon, tipe, akses, `hasPin`, `locked`, dan sebagainya) —
**tidak pernah memuat isi/URL tool**, jadi URL tool link terkunci
tidak bocor. `locked` menunjukkan tool belum bisa dibuka peminta
tanpa role/PIN. Isi/URL hanya diberikan `GET /api/tools/item/:id`
setelah lolos cek akses:

- Tool Khusus dibuka user biasa → `403` kode `special_required`
  (minta role Khusus ke admin).
- Tool PIN dibuka tanpa token unlock → `403` kode `pin_required`.
  Token unlock didapat dari `POST /api/tools/item/:id/unlock`
  dengan body `{ "pin": "1234" }`, berlaku 10 menit, hanya untuk
  user dan tool itu. PIN salah → `401` kode `pin_wrong` beserta
  `attemptsLeft`; 5 kali salah → jeda 5 menit (`429` kode
  `pin_locked` + `retryAfterSeconds`).
- Admin selalu bisa membuka semua tool, termasuk yang nonaktif
  (untuk edit/pratinjau di APK Admin).

Mengatur PIN dari APK Admin: isi PIN baru (4–8 digit) untuk
menetapkan/mengganti; kosongkan/hapus PIN hanya bisa bila akses
diganti ke `public`/`special` (PIN otomatis dibersihkan). Tool
berakses `pin`/`special_pin` tanpa PIN ditolak server. Mengedit
tool PIN tanpa mengisi kolom PIN mempertahankan PIN lama.

## Endpoint

- `GET /health` — status server (`service: "pun-tools"`,
  `tools: true`, `toolsVersion: "1.1.0"`, `maintenance`,
  `adminConfigured`).
- `POST /api/tools/auth/register` — daftar user (username 3–32,
  password minimal 6).
- `POST /api/tools/auth/login` — login user, atau admin bila
  username-nya username admin.
- `GET /api/tools/me` — username + role terkini peminta.
- `GET /api/tools/catalog` — metadata katalog tools aktif (butuh
  login; admin melihat semua termasuk nonaktif).
- `GET /api/tools/item/:id` — isi tool (HTML/teks/link) setelah
  lolos akses; tool PIN perlu query `?unlock=<token>`.
- `POST /api/tools/item/:id/unlock` — tukar PIN dengan token
  unlock 10 menit.
- Admin (token login admin):
  `GET /api/tools/admin/overview`,
  `POST /api/tools/admin/tools`,
  `PATCH|DELETE /api/tools/admin/tools/:id`,
  `PATCH /api/tools/admin/settings`,
  `PATCH|DELETE /api/tools/admin/users/:id`
  (patch user menerima `banned` dan `role: "user" | "special"`).

## Update dari v1.0.0 (service Tools yang sudah jalan)

1. Ganti isi repo GitHub server Tools dengan file paket v1.1.0 ini
   (`server.js`, `package.json`, `Dockerfile`, dan kawan-kawannya),
   lalu commit dan tunggu Railway redeploy.
2. **Volume `/data` dan Variables yang sudah ada jangan diubah** —
   data user/tool/pengumuman/settings lama dipertahankan dan
   dinormalisasi otomatis (user lama menjadi role `user`, tool lama
   menjadi akses `public` tanpa PIN; tidak ada seed ulang).
3. Pastikan `ADMIN_PASSWORD` **sudah terisi** di Variables (diisi
   langsung di Railway, jangan lewat chat) — tanpa itu login admin
   nonaktif dan `/health` menunjukkan `adminConfigured: false`.
   `ADMIN_USERNAME`, `TOKEN_SECRET`, dan `DATA_DIR=/data` juga harus
   tetap terisi.
4. Buka `https://<domain>/health` — harus ada
   `"service":"pun-tools"`, `"tools":true`, dan
   `"toolsVersion":"1.1.0"`.
5. Gunakan **APK Admin terpisah** untuk pengelolaan (role Khusus,
   akses/PIN tool, tipe teks) dan **APK user PUN Tools v1.1.0**
   untuk user; APK lama tidak mengenal role/PIN/teks.

## Deploy baru (belum punya service Tools)

1. Buat repo GitHub baru, mis. `pun-tools-server`, isi dengan file
   paket ini, lalu commit.
2. Di Railway buat **service baru** dari repo itu. Service baru
   memakai kuota/kredit Railway yang sama dengan service lain, jadi
   jatah gratis bisa habis lebih cepat — tidak ada jaminan gratis
   selamanya.
3. Tambah **Volume** dengan mount path `/data`.
4. Isi **Variables** langsung di Railway (jangan lewat chat):
   `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOKEN_SECRET`,
   `DATA_DIR=/data`.
5. Buat **domain publik**, buka `https://<domain>/health` — harus
   ada `"service":"pun-tools"`, `"tools":true`, dan
   `"adminConfigured":true`.

## Jalan lokal

```sh
ADMIN_PASSWORD=rahasia-kamu TOKEN_SECRET=acak-panjang DATA_DIR=./data node server.js
```
