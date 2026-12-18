-- =====================================================================
-- Security Findings Register (deliverable Sesi 14).
-- Prioritas = skor severity x skor likelihood (dihitung di aplikasi); temuan HIGH ditangani sebelum rilis.
-- =====================================================================
CREATE TABLE security_finding
(
    id              BIGSERIAL PRIMARY KEY,
    code            VARCHAR(10)  NOT NULL UNIQUE,
    title           VARCHAR(200) NOT NULL,
    category        VARCHAR(80)  NOT NULL,
    severity        VARCHAR(10)  NOT NULL,
    likelihood      VARCHAR(10)  NOT NULL,
    evidence        VARCHAR(1000) NOT NULL,
    owner           VARCHAR(60)  NOT NULL,
    remediation     VARCHAR(1000) NOT NULL,
    status          VARCHAR(20)  NOT NULL DEFAULT 'OPEN',
    retest_evidence VARCHAR(1000),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT chk_finding_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_finding_likelihood CHECK (likelihood IN ('HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_finding_status CHECK (status IN ('OPEN', 'IN_PROGRESS', 'RETEST_OK', 'ACCEPTED_RISK')),
    -- Status RETEST_OK wajib menyertakan evidence retest yang bisa direview
    CONSTRAINT chk_finding_retest CHECK (status <> 'RETEST_OK' OR retest_evidence IS NOT NULL)
);
