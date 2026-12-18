# belajar-sesi14

[![DevSecOps](https://github.com/hendisantika/belajar-sesi14/actions/workflows/devsecops.yml/badge.svg)](https://github.com/hendisantika/belajar-sesi14/actions/workflows/devsecops.yml)

**Sesi 14: Application Security, Pen Testing & Financial Data Protection**
(Enterprise Java & Spring Boot Engineering, Modul 04)

Implementasi Spring Boot dari materi sesi 14: sistem accounting lab multi-tenant yang dipakai untuk
*controlled security review*. Isinya threat model, pengujian OWASP API (BOLA, mass assignment, injection, SSRF),
SAST/SCA/secret scan, perlindungan data finansial (enkripsi kolom, masking, least privilege), dan
**security findings register**.

| Stack | Versi |
|-------|-------|
| Java | 25 |
| Spring Boot | 4.2.1 (Spring Security 7, Hibernate 7, Jackson 3) |
| Database | PostgreSQL 19 + Flyway (`Vx_DDMMYYYY_HHMM__deskripsi.sql`) |
| Test | JUnit 5, MockMvc, Testcontainers |
| DevSecOps | SpotBugs + FindSecBugs, Semgrep, OWASP Dependency-Check, gitleaks, Trivy |

## Deliverable

| Deliverable | Lokasi |
|-------------|--------|
| Threat model (aset, trust boundary, attack surface, STRIDE, ≥ 3 skenario) | [`docs/threat-model.md`](docs/threat-model.md) |
| AppSec findings register (severity, owner, remediasi, status) | [`docs/findings-register.md`](docs/findings-register.md) + API `/api/v1/findings` |
| Evidence retest & scan | [`docs/evidence/`](docs/evidence) |

## Peta materi → kode

| Materi slide | Implementasi |
|--------------|--------------|
| Kasus 1 BOLA (A01/API1) | `JournalRepository.findByIdAndCompanyId`, `JournalService.load` (404 + audit `BOLA_ATTEMPT`) |
| Kasus 2 Mass assignment (API3) | `CreateJournalRequest` (DTO record), `spring.jackson.deserialization.fail-on-unknown-properties` |
| Kasus 3 SQL injection (A03) | `JournalSearchRepository`: bind parameter + whitelist sort |
| Kasus 4 Kriptografi (A02) | `FieldEncryptor` AES-256-GCM + key id (rotasi), `EncryptedStringConverter`, BCrypt `DelegatingPasswordEncoder` |
| Kasus 5 Misconfiguration (A05) | Actuator `health,info` saja, `application-prod.yml` (port 8085, Swagger off), error tanpa stack trace, security headers |
| Kasus 6 Komponen rentan (A06) | Profil Maven `security` (Dependency-Check), Dependabot, Trivy |
| Kasus 7 Brute force (A07) | `LoginService` (lockout, pesan seragam, dummy hash), `LoginRateLimitFilter` |
| Kasus 8 Deserialisasi (A08) | DTO bertipe jelas, tanpa default typing / `ObjectInputStream` |
| Kasus 9 Logging (A09) | `AuditService` (append-only), `MaskingMessageConverter` (masking + anti CRLF), `toString()` aman |
| Kasus 10 SSRF (A10/API7) | `SafeUrlValidator`, `ExchangeRateService` (sumber tetap, no redirect, timeout, validasi API10) |
| Kasus 11 Resource consumption (API4) | `max-page-size`, rentang laporan ≤ 366 hari, query timeout, batas multipart |
| API5 Function level authz | `@PreAuthorize` per endpoint, contoh `PeriodController.lock` (ADMIN) |
| STRIDE Tampering | Trigger `fn_protect_posted_journal` (jurnal POSTED immutable di DB) |
| SoD (A04) | `Journal.approve` + CHECK `chk_journal_sod` |
| Least privilege reporting | View `v_posted_journal_line` + role DB `reporting_ro`, `ReportService` read-only |
| Klasifikasi data | Publik / Internal / Rahasia / Sangat rahasia, lihat threat model §2 |

## Menjalankan

```bash
# 1. PostgreSQL lokal (port 5432 terpakai? pakai DB_HOST_PORT=25432 + DB_URL)
docker compose up -d

# 2. Secret dari environment (contoh lab; produksi: Vault/KMS/Kubernetes Secret)
export APP_JWT_SECRET="$(openssl rand -base64 48)"
export APP_CRYPTO_KEYS="k1:$(openssl rand -base64 32)"
export APP_CRYPTO_BLIND_INDEX_KEY="$(openssl rand -base64 32)"

# 3. Aplikasi :8084, Swagger UI di http://localhost:8084/swagger-ui.html
./mvnw spring-boot:run
```

Kalau secret tidak diisi, aplikasi tetap bisa start dengan kunci acak sementara (ada peringatan di log), tetapi
data terenkripsi tidak bisa dibaca lagi setelah restart. Mode ini hanya untuk lokal.

### User lab (password `Password123!`)

| Username | Company | Role |
|----------|---------|------|
| `andi.accountant` | AUTOCHEM (1) | ACCOUNTANT |
| `sari.approver` | AUTOCHEM (1) | APPROVER |
| `budi.auditor` | AUTOCHEM (1) | AUDITOR |
| `admin.autochem` | AUTOCHEM (1) | ADMIN |
| `sec.officer` | AUTOCHEM (1) | SECURITY |
| `citra.accountant` | BETA (2) | ACCOUNTANT |
| `dewi.approver` | BETA (2) | APPROVER |

### Contoh uji terkontrol BOLA

```bash
TOKEN=$(curl -s -X POST localhost:8084/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"andi.accountant","password":"Password123!"}' | jq -r .accessToken)

curl -i localhost:8084/api/v1/journals/1 -H "Authorization: Bearer $TOKEN"   # 200, milik AUTOCHEM
curl -i localhost:8084/api/v1/journals/4 -H "Authorization: Bearer $TOKEN"   # 404, milik PT Beta (BOLA dicegah)
```

## Test & scan

```bash
./mvnw test                                                          # 72 test (unit + *IT retest, butuh Docker)
./mvnw -Psecurity -DskipTests -Ddependency-check.skip=true verify    # SAST: SpotBugs + FindSecBugs
NVD_API_KEY=... ./mvnw -Psecurity -DskipTests -Dspotbugs.skip=true verify   # SCA: Dependency-Check
gitleaks git --config .gitleaks.toml .                               # secret scan riwayat Git
docker build -t accounting-appsec-service:dev .                      # image non-root, profil prod
```

Pipeline lengkap ada di [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml): build & test, SAST
(FindSecBugs + Semgrep), SCA, gitleaks, serta Trivy image & config. Hasil SARIF diunggah ke GitHub Code Scanning.

- **Jadwal**: pipeline berjalan setiap hari **05:00 Asia/Jakarta** (cron `0 22 * * *` UTC), dan Dependabot
  (Maven, GitHub Actions, Docker, docker-compose) mengecek update setiap hari 05:00 Asia/Jakarta dengan cooldown 7 hari.
- **SCA**: jika secret repository `NVD_API_KEY` diisi, job memakai OWASP Dependency-Check; tanpa key, job memakai
  Trivy (GitHub Advisory DB) atas semua jar dependency.
- **Supply chain**: semua action di-pin ke commit SHA, image tool (Semgrep, gitleaks) di-pin versi.
- **Pengecualian scanner** selalu sempit dan tercatat di findings register: `config/spotbugs-security-exclude.xml`,
  `.gitleaks.toml`, `.trivyignore` (dengan tanggal kedaluwarsa).

## Checklist secure coding Spring Boot

- [x] Semua endpoint punya aturan akses (default deny, `@PreAuthorize`)
- [x] Query data selalu difilter `company_id` dari token
- [x] Request & response memakai DTO + `@Valid`
- [x] Tidak ada SQL dari string concat (kecuali nama kolom dari whitelist)
- [x] Password BCrypt; NPWP & rekening terenkripsi AES-GCM
- [x] Actuator & error response aman di prod
- [x] Dependency & image di-scan di CI
- [x] Rate limit login & batas ukuran request
- [x] Tidak ada secret/PII di log; audit event ada
- [x] Panggilan keluar memakai allowlist & timeout

## Struktur

```
src/main/java/id/autochem/hacktiv8/appsec
├── account/     Chart of Accounts
├── audit/       audit trail append-only
├── auth/        login, lockout, rate limit
├── config/      SecurityConfig, ApiExceptionHandler, AppProperties
├── crypto/      FieldEncryptor (AES-GCM), masking
├── finding/     security findings register
├── fx/          impor kurs & validasi URL (anti-SSRF)
├── journal/     jurnal (anti-BOLA, SoD, search aman)
├── logging/     masking log (PII, token, CRLF)
├── period/      periode akuntansi (lock ADMIN)
├── reporting/   trial balance read-only
├── security/    JWT, CurrentUser, 401/403 handler
├── user/        AppUser, Role
└── vendor/      vendor dengan kolom terenkripsi
```

Sesi berikutnya (15): Cloud Security, SecOps, Incident Response & ISO 27001.
