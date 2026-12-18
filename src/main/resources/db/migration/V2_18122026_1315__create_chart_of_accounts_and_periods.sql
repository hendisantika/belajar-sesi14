-- =====================================================================
-- Chart of Accounts (kelas data: INTERNAL) & periode akuntansi.
-- Lock periode hanya boleh oleh ADMIN (OWASP API5: Broken Function Level Authorization).
-- =====================================================================
CREATE TABLE account
(
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT       NOT NULL REFERENCES company (id),
    code       VARCHAR(20)  NOT NULL,
    name       VARCHAR(120) NOT NULL,
    type       VARCHAR(20)  NOT NULL,
    active     BOOLEAN      NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_account_company_code UNIQUE (company_id, code),
    CONSTRAINT chk_account_type CHECK (type IN ('ASSET', 'LIABILITY', 'EQUITY', 'REVENUE', 'EXPENSE'))
);

CREATE TABLE accounting_period
(
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT      NOT NULL REFERENCES company (id),
    year       INT         NOT NULL,
    month      INT         NOT NULL,
    status     VARCHAR(10) NOT NULL DEFAULT 'OPEN',
    locked_by  VARCHAR(60),
    locked_at  TIMESTAMPTZ,
    CONSTRAINT uq_period UNIQUE (company_id, year, month),
    CONSTRAINT chk_period_month CHECK (month BETWEEN 1 AND 12),
    CONSTRAINT chk_period_status CHECK (status IN ('OPEN', 'LOCKED'))
);
