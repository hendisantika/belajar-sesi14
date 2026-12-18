# Evidence SAST: SpotBugs + FindSecBugs, triase & remediasi

Tanggal: 18-12-2026 · Tool: `spotbugs-maven-plugin 4.10.5.0` + `findsecbugs-plugin 1.14.0` · Effort `Max`, threshold `Low`,
hanya kategori `SECURITY` (`config/spotbugs-security-include.xml`).

```bash
./mvnw -Psecurity -DskipTests -Ddependency-check.skip=true verify
```

## 1. Scan awal (commit `d87f739`, sebelum remediasi, tanpa exclude filter)

| Pattern FindSecBugs               | Jumlah | Prioritas tool | Klasifikasi                                       | Tindak lanjut            |
|-----------------------------------|-------:|----------------|---------------------------------------------------|--------------------------|
| `SPRING_ENDPOINT`                 |     23 | Low            | **Informational**: inventaris endpoint            | Exclude (inventaris ada di threat model) |
| `CRLF_INJECTION_LOGS`             |      6* | Medium/Low     | **True positive**: log forging (A09)              | **F-07**, diperbaiki terpusat, RETEST_OK |
| `IMPROPER_UNICODE`                |      2 | Low            | **True positive (low)**: `toUpperCase`/`toLowerCase` sebelum dibandingkan | Diperbaiki: exact match whitelist |
| `SPRING_CSRF_PROTECTION_DISABLED` |      1 | **High**       | **False positive**: API stateless pakai Bearer token, tanpa cookie | **F-08**, ACCEPTED_RISK dengan justifikasi |
| `XSS_SERVLET`                     |      1 | Medium         | **True positive (low)**: JSON 401/403 dirakit dengan concat string | **F-09**, diperbaiki, RETEST_OK |
| **Total**                         | **33** |                |                                                   |                          |

\* satu BugInstance `CRLF_INJECTION_LOGS` mewakili banyak call site. Instance pertama saja mencakup ±30 lokasi
(`LoginService`, `AuditService`, `JournalService`, `VendorService`, ...).

## 2. Satu kelemahan yang diklasifikasikan detail: F-07 Log injection (CRLF)

- **Kategori**: OWASP A09 Security Logging & Monitoring Failures (CWE-117 Improper Output Neutralization for Logs)
- **Skenario**: penyerang login dengan username
  `attacker\n2026-12-18 INFO SECURITY_AUDIT action=LOGIN outcome=SUCCESS actor=admin`.
  Event `LOGIN FAILURE` ditulis ke log, dan baris kedua tampil seperti login sukses milik `admin`.
  Audit trail di SIEM jadi menyesatkan (Repudiation).
- **Severity**: MEDIUM (integritas log rusak, tidak langsung membocorkan data) · **Likelihood**: MEDIUM
  (endpoint login publik, tidak perlu autentikasi) → **prioritas 4**
- **Owner**: Tim Platform
- **Remediasi**: CR/LF/U+2028/U+2029 dinetralkan **terpusat** di `MaskingMessageConverter` (`%maskedMsg` di
  `logback-spring.xml`). Kontrol ini berlaku untuk semua logger, termasuk library, sehingga tidak perlu menambal
  30-an call site satu per satu.
- **Retest**: `MaskingMessageConverterTest.crlfNeutralized_logForgingPrevented` membuktikan baris palsu digabung
  menjadi satu baris: `login gagal username=attacker_2026-12-18 INFO SECURITY_AUDIT ...`
- Karena FindSecBugs tidak melihat encoder logback, pattern ini di-exclude di
  `config/spotbugs-security-exclude.xml` dengan komentar yang merujuk F-07.

## 3. Scan akhir (setelah remediasi, dengan exclude filter beralasan)

```
[INFO] BugInstance size is 0
[INFO] BUILD SUCCESS
```

Setiap exclude di `config/spotbugs-security-exclude.xml` memiliki alasan dan nomor temuan:
`SPRING_ENDPOINT` (informational), `CRLF_INJECTION_LOGS` (F-07, dimitigasi terpusat),
`SPRING_CSRF_PROTECTION_DISABLED` di `SecurityConfig` saja (F-08), dan `SQL_INJECTION_SPRING_JDBC` di
`JournalSearchRepository` saja (whitelist sort, F-05).

## 4. SCA (OWASP Dependency-Check), status F-02

Dependency-Check butuh database NVD (unduhan besar, perlu `NVD_API_KEY`). Scan ini dijalankan di job `sca`
pada pipeline `.github/workflows/devsecops.yml` (build gagal jika CVSS >= 7), dan laporannya diunggah sebagai
artifact + SARIF. Belum ada laporan lokal yang di-commit, jadi **F-02 tetap OPEN** sampai laporan CI pertama
direview.

## 5. Run pertama GitHub Actions (issue #11)

| Job | Hasil awal | Penyebab | Tindak lanjut |
|-----|------------|----------|---------------|
| SAST/Semgrep | 29 temuan | 18 action tanpa pin SHA, 4 Dependabot tanpa cooldown, 7 hash BCrypt seed lab | F-10 diperbaiki (pin SHA, cooldown 7 hari); F-11 ACCEPTED_RISK, rule dikecualikan dengan justifikasi |
| SCA | gagal | Unduhan NVD tanpa `NVD_API_KEY` kena rate limit | Fallback Trivy (GitHub Advisory DB) bila secret tidak ada: 0 CVE HIGH/CRITICAL di jar dependency |
| Trivy image | 15 CVE HIGH | Paket OS Alpine base image tertinggal | `apk upgrade` menutup 9; 2 CVE busybox (fix belum terbit di Alpine 3.24) masuk `.trivyignore` dengan exp 2027-01-17 (F-12) |
