-- =====================================================================
-- Jurnal (kelas data: RAHASIA).
-- STRIDE Tampering   : jurnal POSTED immutable, ditegakkan juga di DB (trigger), bukan hanya di aplikasi.
-- OWASP A04 / SoD    : penyetuju tidak boleh sama dengan pembuat (CHECK constraint sebagai defense in depth).
-- =====================================================================
CREATE TABLE journal
(
    id           BIGSERIAL PRIMARY KEY,
    company_id   BIGINT        NOT NULL REFERENCES company (id),
    journal_no   VARCHAR(30)   NOT NULL,
    journal_date DATE          NOT NULL,
    description  VARCHAR(255)  NOT NULL,
    status       VARCHAR(10)   NOT NULL DEFAULT 'DRAFT',
    total_amount NUMERIC(19, 2) NOT NULL DEFAULT 0,
    created_by   VARCHAR(60)   NOT NULL,
    created_at   TIMESTAMPTZ   NOT NULL DEFAULT now(),
    approved_by  VARCHAR(60),
    approved_at  TIMESTAMPTZ,
    posted_at    TIMESTAMPTZ,
    version      BIGINT        NOT NULL DEFAULT 0,
    CONSTRAINT uq_journal_company_no UNIQUE (company_id, journal_no),
    CONSTRAINT chk_journal_status CHECK (status IN ('DRAFT', 'APPROVED', 'POSTED')),
    CONSTRAINT chk_journal_sod CHECK (approved_by IS NULL OR approved_by <> created_by)
);

CREATE TABLE journal_line
(
    id         BIGSERIAL PRIMARY KEY,
    journal_id BIGINT         NOT NULL REFERENCES journal (id) ON DELETE CASCADE,
    account_id BIGINT         NOT NULL REFERENCES account (id),
    debit      NUMERIC(19, 2) NOT NULL DEFAULT 0,
    credit     NUMERIC(19, 2) NOT NULL DEFAULT 0,
    memo       VARCHAR(255),
    CONSTRAINT chk_line_non_negative CHECK (debit >= 0 AND credit >= 0),
    CONSTRAINT chk_line_one_side CHECK ((debit = 0) <> (credit = 0))
);

CREATE INDEX idx_journal_company_date ON journal (company_id, journal_date);
CREATE INDEX idx_journal_line_journal ON journal_line (journal_id);

-- Jurnal POSTED tidak boleh diubah/dihapus, siapa pun pelakunya (termasuk query manual ke DB).
CREATE FUNCTION fn_protect_posted_journal() RETURNS TRIGGER AS
$$
BEGIN
    IF OLD.status = 'POSTED' THEN
        RAISE EXCEPTION 'Jurnal % sudah POSTED dan tidak boleh diubah (buat jurnal koreksi)', OLD.journal_no
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_protect_posted_journal
    BEFORE UPDATE OR DELETE
    ON journal
    FOR EACH ROW
EXECUTE FUNCTION fn_protect_posted_journal();

CREATE FUNCTION fn_protect_posted_journal_line() RETURNS TRIGGER AS
$$
DECLARE
    parent_status VARCHAR(10);
BEGIN
    SELECT status INTO parent_status FROM journal WHERE id = COALESCE(NEW.journal_id, OLD.journal_id);
    IF parent_status = 'POSTED' THEN
        RAISE EXCEPTION 'Baris jurnal POSTED tidak boleh diubah'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_protect_posted_journal_line
    BEFORE INSERT OR UPDATE OR DELETE
    ON journal_line
    FOR EACH ROW
EXECUTE FUNCTION fn_protect_posted_journal_line();
