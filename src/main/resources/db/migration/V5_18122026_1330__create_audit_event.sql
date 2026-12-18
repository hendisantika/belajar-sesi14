-- =====================================================================
-- Audit trail (STRIDE Repudiation, OWASP A09).
-- Append-only: UPDATE/DELETE ditolak trigger. Aplikasi hanya INSERT; produksi juga dikirim ke SIEM.
-- =====================================================================
CREATE TABLE audit_event
(
    id          BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    actor       VARCHAR(60)  NOT NULL,
    company_id  BIGINT,
    action      VARCHAR(50)  NOT NULL,
    target_type VARCHAR(50),
    target_id   VARCHAR(60),
    outcome     VARCHAR(10)  NOT NULL,
    ip_address  VARCHAR(64),
    detail      VARCHAR(500),
    CONSTRAINT chk_audit_outcome CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED'))
);

CREATE INDEX idx_audit_actor_time ON audit_event (actor, occurred_at);
CREATE INDEX idx_audit_action_time ON audit_event (action, occurred_at);

CREATE FUNCTION fn_audit_append_only() RETURNS TRIGGER AS
$$
BEGIN
    RAISE EXCEPTION 'audit_event bersifat append-only'
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_append_only
    BEFORE UPDATE OR DELETE
    ON audit_event
    FOR EACH ROW
EXECUTE FUNCTION fn_audit_append_only();
