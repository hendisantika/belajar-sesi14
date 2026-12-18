-- =====================================================================
-- Temuan dari run pertama pipeline DevSecOps di GitHub Actions (issue #11).
-- =====================================================================
INSERT INTO security_finding (code, title, category, severity, likelihood, evidence, owner, remediation, status,
                              retest_evidence)
VALUES ('F-10', 'Supply chain CI: action tanpa pin SHA & Dependabot tanpa cooldown',
        'A08 Software & Data Integrity Failures', 'MEDIUM', 'MEDIUM',
        'Semgrep: 18x github-actions-mutable-action-tag, 4x dependabot-missing-cooldown',
        'Tim Platform',
        'Semua action di-pin ke commit SHA (komentar versi, diperbarui Dependabot), image tool di-pin versi, cooldown Dependabot 7 hari',
        'RETEST_OK', 'Semgrep 1.190.0 p/java p/owasp-top-ten p/secrets -> 0 findings; job SAST hijau'),
       ('F-11', 'Hash BCrypt password lab di seed Flyway V8', 'A07 Identification & Authentication Failures',
        'LOW', 'LOW',
        'Semgrep: 7x detected-bcrypt-hash di V8_18122026_1345__insert_lab_seed_data.sql',
        'Tim Auth',
        'Hash dari password lab yang memang dipublikasikan di README, hanya untuk lab. Migrasi yang sudah diterapkan tidak diubah (checksum Flyway). Produksi: user dibuat lewat IdP, bukan seed',
        'ACCEPTED_RISK', 'Rule dikecualikan dengan justifikasi di .github/workflows/devsecops.yml; gitleaks tetap bersih'),
       ('F-12', 'CVE paket OS di base image eclipse-temurin:25-jre-alpine', 'A06 Vulnerable & Outdated Components',
        'HIGH', 'LOW',
        'Trivy image: 15 CVE HIGH (busybox, openssl, ssl_client). Setelah apk upgrade tersisa CVE-2026-124747 & CVE-2026-38754 (busybox r32), fix r33/r35 belum terbit di Alpine 3.24',
        'Tim Platform',
        'apk upgrade di runtime stage (9 CVE tertutup). Sisa 2 CVE: .trivyignore per-CVE dengan exp:2027-01-17; tidak terjangkau (tanpa wget FTP / shell dengan input user), container non-root',
        'ACCEPTED_RISK', 'Trivy image --ignore-unfixed --severity HIGH,CRITICAL -> exit 0 dengan .trivyignore; tinjau ulang sebelum 2027-01-17');
