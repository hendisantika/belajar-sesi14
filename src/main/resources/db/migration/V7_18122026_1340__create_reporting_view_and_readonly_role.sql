-- =====================================================================
-- Least privilege di alur reporting.
-- View hanya berisi data jurnal POSTED tanpa kolom PII (tanpa NPWP/rekening/nama pembuat).
-- Role reporting_ro (NOLOGIN) hanya boleh SELECT view ini -> dipakai tool BI / read replica.
-- =====================================================================
CREATE VIEW v_posted_journal_line AS
SELECT j.company_id,
       j.journal_date,
       a.id   AS account_id,
       a.code AS account_code,
       a.name AS account_name,
       a.type AS account_type,
       l.debit,
       l.credit
FROM journal j
         JOIN journal_line l ON l.journal_id = j.id
         JOIN account a ON a.id = l.account_id
WHERE j.status = 'POSTED';

DO
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reporting_ro') THEN
        CREATE ROLE reporting_ro NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON v_posted_journal_line FROM PUBLIC;
GRANT SELECT ON v_posted_journal_line TO reporting_ro;
