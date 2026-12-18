-- =====================================================================
-- Hasil triase SAST (SpotBugs + FindSecBugs, 33 temuan awal) dicatat di register.
-- Detail: docs/evidence/03-sast-triage.md
-- =====================================================================
INSERT INTO security_finding (code, title, category, severity, likelihood, evidence, owner, remediation, status,
                              retest_evidence)
VALUES ('F-07', 'Log injection (CRLF) dari input user ke log', 'A09 Security Logging & Monitoring Failures', 'MEDIUM',
        'MEDIUM',
        'FindSecBugs CRLF_INJECTION_LOGS di 30+ call site (LoginService, AuditService, JournalService, ...): username berisi newline bisa memalsukan baris SECURITY_AUDIT',
        'Tim Platform',
        'Netralisasi CR/LF terpusat di MaskingMessageConverter (%maskedMsg logback) untuk semua logger',
        'RETEST_OK', 'MaskingMessageConverterTest.crlfNeutralized_logForgingPrevented -> baris palsu menjadi satu baris'),
       ('F-08', 'CSRF protection dimatikan (laporan SAST)', 'A01 Broken Access Control', 'LOW', 'LOW',
        'FindSecBugs SPRING_CSRF_PROTECTION_DISABLED (High menurut tool) di SecurityConfig',
        'Tim Auth',
        'False positive: API stateless dengan Bearer token di header, tanpa cookie sesi. Ditinjau ulang bila memakai cookie/BFF',
        'ACCEPTED_RISK', 'Justifikasi di config/spotbugs-security-exclude.xml; SecurityRetestIT.brokenAuthentication_invalidTokensRejected'),
       ('F-09', 'Respons error 401/403 dirakit dengan concat string', 'A03 Injection (XSS)', 'LOW', 'LOW',
        'FindSecBugs XSS_SERVLET di SecurityProblemHandler (PrintWriter.write dengan string gabungan)',
        'Tim Auth', 'Serialisasi ProblemDetail lewat Jackson JsonMapper (escaping JSON benar)', 'RETEST_OK',
        'mvn -Psecurity verify -> 0 bug; SecurityRetestIT.functionLevelAuthz_auditorCannotLockPeriod tetap 403');
