-- =====================================================================
-- Data lab untuk controlled security review. JANGAN dipakai di produksi.
-- Semua user lab memakai password: Password123!  (BCrypt cost 10, prefix {bcrypt})
--
--   Company AUTOCHEM (id 1)            Company BETA (id 2)
--   andi.accountant  ACCOUNTANT        citra.accountant  ACCOUNTANT
--   sari.approver    APPROVER          dewi.approver     APPROVER
--   budi.auditor     AUDITOR
--   admin.autochem   ADMIN
--   sec.officer      SECURITY
-- =====================================================================
INSERT INTO company (id, code, name)
VALUES (1, 'AUTOCHEM', 'PT Autochem Indonesia'),
       (2, 'BETA', 'PT Beta Niaga');
SELECT setval('company_id_seq', 2);

INSERT INTO app_user (id, username, password_hash, full_name, company_id)
VALUES (1, 'andi.accountant', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Andi Pratama', 1),
       (2, 'sari.approver', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Sari Wulandari', 1),
       (3, 'budi.auditor', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Budi Santoso', 1),
       (4, 'admin.autochem', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Admin Autochem', 1),
       (5, 'sec.officer', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Security Officer', 1),
       (6, 'citra.accountant', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Citra Lestari', 2),
       (7, 'dewi.approver', '{bcrypt}$2y$10$Dk5K9.BnmjtYG3HKQ8dONe6qAXD.lN9nWDsLs683YojO1m24/9wuS', 'Dewi Anggraini', 2);
SELECT setval('app_user_id_seq', 7);

INSERT INTO user_role (user_id, role)
VALUES (1, 'ACCOUNTANT'),
       (2, 'APPROVER'),
       (3, 'AUDITOR'),
       (4, 'ADMIN'),
       (5, 'SECURITY'),
       (6, 'ACCOUNTANT'),
       (7, 'APPROVER');

INSERT INTO account (id, company_id, code, name, type)
VALUES (1, 1, '1101', 'Kas', 'ASSET'),
       (2, 1, '1102', 'Bank BCA', 'ASSET'),
       (3, 1, '2101', 'Hutang Usaha', 'LIABILITY'),
       (4, 1, '4101', 'Pendapatan Penjualan', 'REVENUE'),
       (5, 1, '5101', 'Beban Bahan Kimia', 'EXPENSE'),
       (6, 2, '1101', 'Kas', 'ASSET'),
       (7, 2, '2101', 'Hutang Usaha', 'LIABILITY'),
       (8, 2, '4101', 'Pendapatan Jasa', 'REVENUE'),
       (9, 2, '5101', 'Beban Operasional', 'EXPENSE');
SELECT setval('account_id_seq', 9);

INSERT INTO accounting_period (company_id, year, month, status, locked_by, locked_at)
VALUES (1, 2026, 10, 'LOCKED', 'admin.autochem', '2026-11-05T10:00:00+07'),
       (1, 2026, 11, 'OPEN', NULL, NULL),
       (1, 2026, 12, 'OPEN', NULL, NULL),
       (2, 2026, 11, 'OPEN', NULL, NULL),
       (2, 2026, 12, 'OPEN', NULL, NULL);

-- Jurnal dibuat DRAFT dulu, baris ditambahkan, lalu di-POSTED (trigger menolak perubahan setelah POSTED)
INSERT INTO journal (id, company_id, journal_no, journal_date, description, status, total_amount, created_by)
VALUES (1, 1, 'JV-AC-2026-0001', '2026-11-03', 'Penjualan tunai bahan kimia', 'DRAFT', 15000000, 'andi.accountant'),
       (2, 1, 'JV-AC-2026-0002', '2026-11-10', 'Pembelian bahan baku kredit', 'DRAFT', 8500000, 'andi.accountant'),
       (3, 1, 'JV-AC-2026-0003', '2026-12-02', 'Draft pembayaran hutang vendor', 'DRAFT', 4000000, 'andi.accountant'),
       (4, 2, 'JV-BT-2026-0001', '2026-11-04', 'Pendapatan jasa konsultasi (data RAHASIA Beta)', 'DRAFT', 22000000, 'citra.accountant'),
       (5, 2, 'JV-BT-2026-0002', '2026-12-01', 'Draft beban operasional Beta', 'DRAFT', 3000000, 'citra.accountant');
SELECT setval('journal_id_seq', 5);

INSERT INTO journal_line (journal_id, account_id, debit, credit, memo)
VALUES (1, 1, 15000000, 0, 'Kas masuk'),
       (1, 4, 0, 15000000, 'Pendapatan'),
       (2, 5, 8500000, 0, 'Bahan baku'),
       (2, 3, 0, 8500000, 'Hutang vendor'),
       (3, 3, 4000000, 0, 'Pelunasan sebagian'),
       (3, 2, 0, 4000000, 'Transfer bank'),
       (4, 6, 22000000, 0, 'Kas masuk'),
       (4, 8, 0, 22000000, 'Pendapatan jasa'),
       (5, 9, 3000000, 0, 'Beban'),
       (5, 6, 0, 3000000, 'Kas keluar');

UPDATE journal
SET status      = 'POSTED',
    approved_by = CASE company_id WHEN 1 THEN 'sari.approver' ELSE 'dewi.approver' END,
    approved_at = journal_date + TIME '15:00',
    posted_at   = journal_date + TIME '16:00'
WHERE id IN (1, 2, 4);

-- Register awal hasil controlled security review (lihat docs/findings-register.md)
INSERT INTO security_finding (code, title, category, severity, likelihood, evidence, owner, remediation, status,
                              retest_evidence)
VALUES ('F-01', 'BOLA di GET /api/v1/journals/{id}', 'API1 Broken Object Level Authorization', 'HIGH', 'HIGH',
        'User AUTOCHEM membaca jurnal id=4 milik PT Beta Niaga dengan mengganti ID di URL (respons 200 berisi data perusahaan B)',
        'Tim Journal', 'Query difilter company_id dari token (findByIdAndCompanyId), respons 404 untuk data perusahaan lain, integration test',
        'RETEST_OK', 'SecurityRetestIT.bola_journalOtherCompany_returns404 -> 404, docs/evidence/01-bola-retest.txt'),
       ('F-02', 'Library dengan CVE (SCA)', 'A06 Vulnerable & Outdated Components', 'MEDIUM', 'MEDIUM',
        'Laporan OWASP Dependency-Check (target/dependency-check-report.html)', 'Tim Platform',
        'Upgrade versi dependency, Dependabot harian, CI gagal jika CVSS >= 7', 'OPEN', NULL),
       ('F-03', 'Actuator env terbuka', 'A05 Security Misconfiguration', 'MEDIUM', 'HIGH',
        'GET /actuator/env mengembalikan property termasuk kredensial DB', 'Tim Platform',
        'Exposure hanya health,info; port management terpisah di profil prod', 'RETEST_OK',
        'SecurityRetestIT.actuatorEnv_notExposed -> 401 tanpa token, 404 dengan token ADMIN'),
       ('F-04', 'Secret di riwayat Git', 'A02 Cryptographic Failures', 'HIGH', 'MEDIUM',
        'Laporan gitleaks menemukan JWT secret di commit lama', 'Tim Auth',
        'Rotasi secret, hapus dari riwayat (git filter-repo), secret hanya dari env/Vault, gitleaks di pre-commit & CI',
        'IN_PROGRESS', NULL),
       ('F-05', 'SQL injection lewat parameter sort', 'A03 Injection', 'HIGH', 'HIGH',
        'GET /api/v1/journals?sort=journal_date;DROP TABLE journal-- diteruskan ke ORDER BY', 'Tim Journal',
        'Whitelist kolom & arah sort, parameter binding untuk filter', 'RETEST_OK',
        'SecurityRetestIT.sqlInjection_sortParameter_rejected -> 400'),
       ('F-06', 'Mass assignment field status jurnal', 'API3 Broken Object Property Level Authorization', 'HIGH', 'MEDIUM',
        'POST /api/v1/journals dengan {"status":"POSTED"} langsung tersimpan POSTED tanpa approval', 'Tim Journal',
        'Request DTO record tanpa field status, fail-on-unknown-properties, status diatur domain', 'RETEST_OK',
        'SecurityRetestIT.massAssignment_statusField_rejected -> 400');
