# AppSec Findings Register: Sesi 14

Register ini juga tersimpan di database (`security_finding`, seed Flyway V8, V9 & V10) dan dapat dikelola lewat API
`/api/v1/findings` (role SECURITY). Dokumen ini adalah snapshot per **18-12-2026**.

## Metode prioritas

`prioritas = skor severity × skor likelihood`

| Severity | Skor | | Likelihood | Skor | Kriteria likelihood |
|----------|-----:|-|------------|-----:|---------------------|
| CRITICAL | 4 | | HIGH   | 3 | Endpoint terjangkau user biasa, tanpa syarat khusus, exploit mudah |
| HIGH     | 3 | | MEDIUM | 2 | Butuh akun/role tertentu atau kondisi khusus |
| MEDIUM   | 2 | | LOW    | 1 | Butuh akses internal / kombinasi celah lain |
| LOW      | 1 | |        |   |                     |

Aturan rilis (`GET /api/v1/findings/release-gate`): temuan **HIGH/CRITICAL** yang belum `RETEST_OK` atau
`ACCEPTED_RISK` **memblokir rilis**. `RETEST_OK` wajib menyertakan evidence retest. CRITICAL tidak boleh
`ACCEPTED_RISK`.

## Register

| ID | Temuan | Kategori | Severity | Likelihood | Prioritas | Evidence | Owner | Remediasi | Status |
|----|--------|----------|----------|------------|----------:|----------|-------|-----------|--------|
| F-01 | BOLA di `GET /api/v1/journals/{id}` | API1 / A01 | HIGH | HIGH | **9** | Request user AUTOCHEM ke jurnal id=4 (PT Beta) mengembalikan data perusahaan B | Tim Journal | Filter `company_id` dari token di query (`findByIdAndCompanyId`), 404 seragam, audit `BOLA_ATTEMPT`, integration test | **RETEST_OK**: [01-bola-retest.txt](evidence/01-bola-retest.txt), `SecurityRetestIT.bola_*` |
| F-05 | SQL injection lewat parameter `sort` | A03 | HIGH | HIGH | **9** | `?sort=journal_date;DROP TABLE journal--` diteruskan ke `ORDER BY` | Tim Journal | Whitelist kolom & arah sort, bind parameter untuk filter, escape LIKE | **RETEST_OK**: `sqlInjection_sortParameter_rejected` → 400 |
| F-03 | Actuator env terbuka | A05 / API8 | MEDIUM | HIGH | 6 | `GET /actuator/env` mengembalikan property termasuk kredensial DB | Tim Platform | Exposure `health,info` saja, `show-details: never`, port management 8085 di prod | **RETEST_OK**: `actuatorEnv_notExposed` → 401/404 |
| F-04 | Secret di riwayat Git | A02 | HIGH | MEDIUM | 6 | Laporan gitleaks menemukan JWT secret di commit lama (skenario lab) | Tim Auth | Rotasi secret, hapus dari riwayat (`git filter-repo`), secret hanya dari env/Vault, gitleaks di CI | **IN_PROGRESS**: scan repo ini bersih ([04-secret-scan.txt](evidence/04-secret-scan.txt)); rotasi di lingkungan lama belum dikonfirmasi, jadi **masih memblokir rilis** |
| F-06 | Mass assignment field `status` jurnal | API3 / A01 | HIGH | MEDIUM | 6 | `POST /api/v1/journals` dengan `{"status":"POSTED"}` tersimpan POSTED tanpa approval | Tim Journal | DTO record tanpa field internal, `fail-on-unknown-properties`, status diatur domain | **RETEST_OK**: `massAssignment_statusField_rejected` → 400 |
| F-02 | Library dengan CVE (SCA) | A06 | MEDIUM | MEDIUM | 4 | Laporan OWASP Dependency-Check | Tim Platform | Upgrade dependency, Dependabot harian, CI gagal jika CVSS ≥ 7 | **OPEN**: menunggu laporan job `sca` pertama |
| F-07 | Log injection (CRLF) dari input user | A09 | MEDIUM | MEDIUM | 4 | FindSecBugs `CRLF_INJECTION_LOGS` (6 instance, ±30 call site) | Tim Platform | Netralisasi CR/LF terpusat di `MaskingMessageConverter` | **RETEST_OK**: `crlfNeutralized_logForgingPrevented`, [03-sast-triage.md](evidence/03-sast-triage.md) |
| F-12 | CVE paket OS di base image Alpine | A06 | HIGH | LOW | 3 | Trivy image: 15 CVE HIGH (busybox, openssl); setelah `apk upgrade` sisa 2 CVE busybox yang fix-nya belum terbit di Alpine 3.24 | Tim Platform | `apk upgrade` di runtime stage; sisa 2 CVE di `.trivyignore` per-CVE dengan `exp:2027-01-17` + analisis keterjangkauan | **ACCEPTED_RISK** sampai 17-01-2027 (issue #11) |
| F-10 | Supply chain CI: action tanpa pin SHA & Dependabot tanpa cooldown | A08 | MEDIUM | MEDIUM | 4 | Semgrep: 18× `github-actions-mutable-action-tag`, 4× `dependabot-missing-cooldown` | Tim Platform | Action di-pin commit SHA, image tool di-pin versi, cooldown Dependabot 7 hari | **RETEST_OK**: Semgrep 0 findings, job SAST hijau |
| F-09 | Respons 401/403 dirakit dengan concat string | A03 (XSS) | LOW | LOW | 1 | FindSecBugs `XSS_SERVLET` di `SecurityProblemHandler` | Tim Auth | Serialisasi `ProblemDetail` via Jackson | **RETEST_OK**: SAST 0 bug, test 403 tetap lulus |
| F-11 | Hash BCrypt password lab di seed Flyway V8 | A07 | LOW | LOW | 1 | Semgrep: 7× `detected-bcrypt-hash` | Tim Auth | Hash password lab yang dipublikasikan; migrasi yang sudah diterapkan tidak diubah; produksi via IdP | **ACCEPTED_RISK** (rule dikecualikan dengan justifikasi di workflow) |
| F-08 | CSRF protection dimatikan (laporan SAST) | A01 | LOW | LOW | 1 | FindSecBugs `SPRING_CSRF_PROTECTION_DISABLED` (High menurut tool) | Tim Auth | False positive: API stateless Bearer token tanpa cookie; tinjau ulang bila pakai cookie/BFF | **ACCEPTED_RISK** dengan justifikasi |

**Status gate rilis saat ini: DIBLOKIR oleh F-04** (HIGH, IN_PROGRESS).

## Kriteria keberhasilan hands-on

- [x] Minimal satu temuan ditangani: F-01, F-03, F-05, F-06, F-07, F-09
- [x] Retest dengan evidence yang dapat direview: [`docs/evidence/`](evidence) + 72 test otomatis
  ([05-security-tests.txt](evidence/05-security-tests.txt))
- [x] Register berisi severity, owner, remediation, status
- [x] Artefak di-commit ke repository

## Prosedur retest

1. Jalankan `./mvnw test`. Setiap temuan RETEST_OK memiliki test bernama di kolom evidence.
2. Untuk evidence manual, jalankan aplikasi (README) dan ulangi request di `docs/evidence/01-bola-retest.txt`.
3. Ubah status lewat API dan sertakan evidence:
   ```bash
   curl -X PATCH http://localhost:8084/api/v1/findings/F-04/status \
     -H "Authorization: Bearer $TOKEN_SECURITY" -H 'Content-Type: application/json' \
     -d '{"status":"RETEST_OK","retestEvidence":"gitleaks git: no leaks found; secret lama dirotasi 2026-12-19"}'
   ```
