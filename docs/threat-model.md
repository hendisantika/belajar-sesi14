# Threat Model: Accounting AppSec Service (Sesi 14)

| Item       | Nilai                                                                 |
|------------|-----------------------------------------------------------------------|
| Sistem     | `accounting-appsec-service`: API jurnal, COA, periode, vendor, laporan |
| Versi      | 1.0.0 (Spring Boot 4.2.1, Java 25, PostgreSQL 19)                      |
| Metode     | STRIDE per elemen + OWASP API Security Top 10 (2023) + OWASP Top 10 (2021) |
| Tanggal    | 18-12-2026                                                            |
| Owner      | Tim AppSec lab Sesi 14                                                |
| Deliverable terkait | [`findings-register.md`](findings-register.md), [`evidence/`](evidence) |

## 1. Lingkup & asumsi

- Multi-tenant: beberapa perusahaan (company) memakai satu deployment dan satu database. Isolasi tenant dilakukan
  di aplikasi lewat `company_id` dari token.
- Klien: SPA/back-office di `http://localhost:3000` (lab), tool BI internal (read-only), operator DBA.
- Autentikasi: login username/password, menghasilkan JWT HS256 berumur 15 menit. MFA/passkey untuk approver adalah
  rekomendasi (lihat risiko residual).
- Di luar lingkup: keamanan jaringan cluster, IdP eksternal, endpoint perangkat pengguna (dibahas di Sesi 15).

## 2. Aset & klasifikasi data

| Aset                                     | Kelas            | Lokasi                            | Kontrol minimum yang diterapkan |
|------------------------------------------|------------------|-----------------------------------|---------------------------------|
| Jurnal & baris jurnal, laporan keuangan  | **Rahasia**      | `journal`, `journal_line`, view `v_posted_journal_line` | RBAC, filter `company_id`, audit, immutability POSTED (trigger) |
| NPWP & rekening bank vendor              | **Rahasia (PII)** | `vendor.npwp_enc`, `vendor.bank_account_enc` | AES-256-GCM per kolom, blind index, masking, reveal diaudit |
| Kredensial user (hash password)          | **Sangat rahasia** | `app_user.password_hash`         | BCrypt via DelegatingPasswordEncoder, tidak pernah di response/log |
| Secret JWT, kunci AES, kunci blind index | **Sangat rahasia** | env `APP_JWT_SECRET`, `APP_CRYPTO_KEYS`, `APP_CRYPTO_BLIND_INDEX_KEY` | Vault/KMS/K8s Secret, tidak di repo (gitleaks), rotasi via key id |
| Audit trail                              | Rahasia (integritas) | `audit_event`                   | Append-only (trigger), logger `SECURITY_AUDIT` diteruskan ke SIEM |
| Chart of Accounts, periode               | Internal         | `account`, `accounting_period`    | Login wajib, lock periode hanya ADMIN |
| Security findings register               | Internal         | `security_finding`                | Baca: SECURITY/ADMIN/AUDITOR, ubah: SECURITY |
| Dokumentasi API publik                   | Publik           | Swagger (dev saja)                | Mati di profil `prod` |

## 3. Arsitektur, trust boundary & aliran data

```mermaid
flowchart LR
    subgraph Internet["Zona tidak tepercaya (Internet)"]
        U[User: Accountant / Approver / Auditor / Admin]
        X[Penyerang]
    end
    subgraph Edge["TB1: Edge / Ingress (TLS, rate limit gateway)"]
        G[Ingress + TLS]
    end
    subgraph App["TB2: Pod aplikasi (non-root)"]
        F[LoginRateLimitFilter]
        S[Spring Security<br/>JWT: sig + exp + iss + aud]
        C[Controller<br/>DTO + @Valid + @PreAuthorize]
        SV[Service<br/>company_id dari token, SoD]
        ENC[FieldEncryptor AES-GCM]
        M[Actuator :8085<br/>health/info saja]
    end
    subgraph Data["TB3: Database (jaringan internal)"]
        DB[(PostgreSQL<br/>trigger immutability,<br/>audit append-only)]
        RO[role reporting_ro<br/>SELECT view saja]
    end
    subgraph Ext["TB4: Layanan eksternal"]
        FX[api.frankfurter.dev<br/>kurs USD/IDR]
        WH[Webhook partner]
    end
    V[(Vault / KMS<br/>secret & kunci)]
    SIEM[SIEM]

    U -->|HTTPS + Bearer JWT| G --> F --> S --> C --> SV
    X -.->|BOLA, SQLi, brute force,<br/>token palsu, SSRF| G
    SV -->|JDBC bind parameter| DB
    SV --> ENC
    V -->|env saat start| ENC
    V -->|env saat start| S
    SV -->|allowlist host, https,<br/>no redirect, timeout| FX
    SV -.->|validasi URL: IP publik saja| WH
    BI[Tool BI] -->|read-only| RO --> DB
    SV -->|SECURITY_AUDIT log| SIEM
    K8s[Probe kubelet] --> M
```

| Trust boundary | Yang melintas                               | Kontrol di boundary |
|----------------|---------------------------------------------|---------------------|
| TB1 Internet → Ingress | Request HTTP dari siapa pun          | TLS (HSTS), rate limit gateway, WAF opsional |
| TB2 Ingress → Aplikasi | Header Authorization, body JSON, query | Rate limit login per IP, validasi JWT, DTO + Bean Validation, `fail-on-unknown-properties`, `@PreAuthorize`, batas ukuran request |
| TB3 Aplikasi → DB | Query SQL                                 | Bind parameter, sort whitelist, filter `company_id`, trigger, CHECK SoD, user DB aplikasi ≠ reporting_ro |
| TB4 Aplikasi → eksternal | Request keluar                     | Sumber tetap, allowlist host, https only, blok IP internal, redirect off, timeout 3 s, validasi respons (API10) |
| Vault → Aplikasi | Secret & kunci                              | Hanya lewat env/secret mount; aplikasi fail-fast bila format salah |

## 4. Attack surface (inventaris API, termasuk API9)

| Endpoint | Auth | Role | Risiko utama | Kontrol |
|----------|------|------|--------------|---------|
| `POST /api/v1/auth/login` | publik | - | Brute force, credential stuffing, enumerasi user, log injection | Rate limit IP, lockout 5x/15 menit, pesan seragam, dummy BCrypt, audit, CRLF netral |
| `GET /api/v1/auth/me` | JWT | semua | Token curian | TTL 15 menit, aud/iss |
| `GET /api/v1/journals` | JWT | ACCOUNTANT, APPROVER, AUDITOR | SQLi (sort/q), DoS (size) | Whitelist sort, bind, `size <= 100` |
| `GET /api/v1/journals/{id}` | JWT | idem | **BOLA** | `findByIdAndCompanyId`, 404 seragam, audit `BOLA_ATTEMPT` |
| `POST /api/v1/journals` | JWT | ACCOUNTANT | Mass assignment, akun tenant lain, periode terkunci | DTO tanpa status, cek akun milik company, cek periode OPEN |
| `POST /api/v1/journals/{id}/approve`, `/post` | JWT | APPROVER | SoD dilanggar, tampering setelah POSTED | Domain + CHECK DB, trigger immutability |
| `GET/POST /api/v1/periods[/{y}/{m}/lock]` | JWT | lock: ADMIN | **Function level authz** | `@PreAuthorize("hasRole('ADMIN')")`, audit ACCESS_DENIED |
| `POST/GET /api/v1/vendors`, `/search` | JWT | ACCOUNTANT (tulis) | Kebocoran PII | Enkripsi kolom, masking, blind index |
| `GET /api/v1/vendors/{id}/bank-account` | JWT | APPROVER, ADMIN | Penyalahgunaan akses PII | Alasan wajib, audit `PII_REVEAL`, filter company |
| `GET /api/v1/reports/trial-balance` | JWT | ACCOUNTANT, APPROVER, AUDITOR | DoS laporan berat | Rentang maks 366 hari, read-only, view tanpa PII |
| `POST /api/v1/integrations/fx/import` | JWT | ACCOUNTANT, ADMIN | **SSRF**, data eksternal palsu | Kode sumber tetap, allowlist, validasi kurs |
| `POST /api/v1/integrations/webhook/validate` | JWT | ADMIN | **SSRF** | `SafeUrlValidator` |
| `GET/POST/PATCH /api/v1/findings...` | JWT | SECURITY (tulis) | Menutup temuan tanpa bukti | RETEST_OK wajib evidence, CRITICAL tidak bisa ACCEPTED_RISK |
| `GET /api/v1/audit-events` | JWT | AUDITOR, ADMIN, SECURITY | Kebocoran lintas tenant | Filter company |
| `/actuator/health`, `/info` | publik | - | Info disclosure | `show-details: never`, env/heapdump tidak diekspos, prod: port 8085 |
| `/swagger-ui.html`, `/v3/api-docs` | publik | - | Recon | Mati di profil prod |

## 5. Analisis STRIDE

| STRIDE | Ancaman pada sistem akuntansi | Kontrol di kode | Evidence |
|--------|-------------------------------|-----------------|----------|
| **Spoofing** | Token curian/palsu dipakai untuk posting; token `alg:none`; token service lain | JWT HS256 + validasi exp, iss, aud (`SecurityConfig.jwtDecoder`), TTL 15 menit, secret ≥ 32 byte dari Vault | `SecurityRetestIT.brokenAuthentication_invalidTokensRejected` |
| **Tampering** | Mengubah nominal jurnal POSTED, lewat API maupun query langsung ke DB; mengubah ciphertext | State machine domain; trigger `fn_protect_posted_journal`; GCM tag mendeteksi ciphertext diubah | `DataProtectionIT.postedJournal_immutableAtDatabaseLevel`, `FieldEncryptorTest.tamperedCiphertext_detectedByGcmTag` |
| **Repudiation** | Approver menyangkal menyetujui; log dipalsukan lewat CRLF | `audit_event` append-only (trigger) + actor, waktu, IP; netralisasi CRLF di log | `DataProtectionIT.auditTrail_appendOnly`, `MaskingMessageConverterTest` |
| **Information disclosure** | Melihat jurnal perusahaan lain (BOLA); NPWP/rekening bocor dari DB, log, atau response; actuator env | Filter `company_id` di query, 404 seragam; AES-GCM + masking; actuator dibatasi; error tanpa stack trace | `SecurityRetestIT.bola_*`, `DataProtectionIT.vendor_encryptedAtRest_maskedInResponse`, `actuatorEnv_notExposed` |
| **Denial of service** | Laporan berat/page size besar membanjiri DB; brute force login | `max-page-size 100`, rentang laporan ≤ 366 hari, query timeout 5 s, rate limit login, batas multipart/header | `SecurityRetestIT.resourceLimits_enforced`, `LoginRateLimitFilterTest` |
| **Elevation of privilege** | Auditor mengunci periode; accountant meng-approve; mass assignment `status: POSTED` | `@PreAuthorize` per endpoint (default deny), DTO tanpa field internal, `fail-on-unknown-properties` | `functionLevelAuthz_auditorCannotLockPeriod`, `leastPrivilege_rolesEnforced`, `massAssignment_statusField_rejected` |

## 6. Skenario ancaman utama (min. 3)

### TS-01: BOLA, staf AUTOCHEM membaca jurnal PT Beta Niaga (API1, Information disclosure)
- **Pelaku**: user sah perusahaan A (insider/akun yang diambil alih).
- **Langkah**: login → `GET /api/v1/journals/1` (milik sendiri) → mengganti ID berurutan `/journals/2..N`.
- **Dampak**: laporan keuangan & pendapatan perusahaan lain bocor (data Rahasia, risiko hukum/UU PDP).
- **Kontrol**: `JournalRepository.findByIdAndCompanyId` (kepemilikan dicek di query), `company_id` hanya dari token,
  404 identik untuk "bukan milikmu" dan "tidak ada", audit `BOLA_ATTEMPT`.
- **Status**: F-01, **RETEST_OK** ([evidence/01-bola-retest.txt](evidence/01-bola-retest.txt)).

### TS-02: SQL injection lewat parameter sort/filter (A03, Tampering + Disclosure)
- **Langkah**: `GET /api/v1/journals?sort=journal_date;DROP TABLE journal--` atau `q=' OR 1=1--`.
- **Dampak**: data dicuri/dihapus, filter `company_id` di-bypass.
- **Kontrol**: semua nilai di-bind (`NamedParameterJdbcTemplate`), nama kolom & arah sort dari whitelist Map,
  wildcard LIKE di-escape.
- **Status**: F-05, **RETEST_OK** (`sqlInjection_sortParameter_rejected`, `sqlInjection_filterIsBound`).

### TS-03: Mass assignment / approval palsu (API3 + A04, Elevation of privilege)
- **Langkah**: `POST /api/v1/journals` dengan `{"status":"POSTED", ...}`; atau user yang punya role ACCOUNTANT+APPROVER
  menyetujui jurnalnya sendiri.
- **Dampak**: jurnal fiktif langsung masuk buku besar tanpa review (fraud).
- **Kontrol**: DTO record tanpa field status/companyId, Jackson menolak field tak dikenal; SoD di domain
  (`Journal.approve`) dan CHECK constraint DB `chk_journal_sod`.
- **Status**: F-06, **RETEST_OK** (`massAssignment_statusField_rejected`, `segregationOfDuties_creatorCannotApprove`).

### TS-04: SSRF ke metadata cloud lewat impor kurs/webhook (A10/API7)
- **Langkah**: mengirim URL `http://169.254.169.254/latest/meta-data/iam/security-credentials/` sebagai sumber kurs
  atau URL webhook.
- **Dampak**: kredensial IAM node bocor, lalu pengambilalihan akun cloud.
- **Kontrol**: client hanya memilih kode sumber; `SafeUrlValidator` (https, allowlist, blok IP privat/link-local/
  CGNAT/IPv6 ULA/IPv4-mapped, tanpa userinfo, port 443); HTTP client tanpa redirect. Saat pengujian, Frankfurter
  membalas 301 ke domain baru dan client **menolak mengikuti redirect**, bukti kontrol bekerja. Konfigurasi
  kemudian diperbarui secara eksplisit.
- **Status**: terkontrol (`ssrf_internalTargetsRejected`, `SafeUrlValidatorTest`).

### TS-05: Brute force & credential stuffing ke akun approver (A07, Spoofing)
- **Kontrol**: rate limit per IP, lockout 5x gagal/15 menit, pesan seragam, dummy hash (timing), audit
  `LOGIN FAILURE`/`ACCOUNT_LOCKED`.
- **Status**: terkontrol (`bruteForce_accountLockedAfterFiveFailures`, `login_uniformErrorMessage`).

## 7. Least privilege & IAM review

| Role | Boleh | Tidak boleh (diuji 403) |
|------|-------|-------------------------|
| ACCOUNTANT | Buat jurnal DRAFT, kelola vendor, baca laporan | Approve/post, lock periode, reveal rekening, findings |
| APPROVER | Approve/post jurnal orang lain, reveal rekening (alasan + audit) | Membuat jurnal, lock periode |
| AUDITOR | Baca jurnal, laporan, audit trail, findings | Semua operasi tulis, reveal rekening |
| ADMIN | Lock periode, reveal rekening, validasi webhook | Membuat/approve jurnal (tidak ada role operasional) |
| SECURITY | Kelola findings register | Data finansial |

Database: user aplikasi untuk OLTP; role `reporting_ro` (NOLOGIN) hanya `SELECT` pada `v_posted_journal_line`
(tanpa PII), diverifikasi `DataProtectionIT.reportingRole_leastPrivilege`.

## 8. Risiko residual

| Risiko | Level | Rencana |
|--------|-------|---------|
| Belum ada MFA/passkey untuk APPROVER & ADMIN (kasus deepfake transfer) | Medium | IdP dengan passkey; dual approval untuk nominal besar (Sesi 15) |
| Rate limit login in-memory per instance, bukan terdistribusi | Low | Pindah ke API gateway/Redis saat multi-replica |
| Validasi parameter MVC berjalan sebelum `@PreAuthorize`: user tanpa hak bisa melihat pesan validasi (400) sebelum 403 (evidence 02) | Low | Terima; atau pindahkan validasi ke service setelah cek otorisasi |
| Re-encrypt massal setelah rotasi kunci belum otomatis (`needsReEncryption` sudah tersedia) | Low | Batch job re-encrypt terjadwal |
| SCA lokal belum dijalankan (butuh NVD API key) | Medium | F-02, ditutup setelah laporan CI pertama direview |
| Revokasi JWT sebelum kedaluwarsa belum ada (stateless) | Low | TTL 15 menit; denylist `jti` bila dibutuhkan |
