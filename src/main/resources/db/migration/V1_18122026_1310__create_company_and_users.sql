-- =====================================================================
-- Tenant (perusahaan) & pengguna.
-- Setiap data finansial memiliki company_id -> dasar pencegahan BOLA (OWASP API1).
-- =====================================================================
CREATE TABLE company
(
    id         BIGSERIAL PRIMARY KEY,
    code       VARCHAR(20)  NOT NULL UNIQUE,
    name       VARCHAR(150) NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE app_user
(
    id              BIGSERIAL PRIMARY KEY,
    username        VARCHAR(60)  NOT NULL UNIQUE,
    -- A02: hash adaptif dengan prefix DelegatingPasswordEncoder, mis. {bcrypt}$2y$10$...
    password_hash   VARCHAR(255) NOT NULL,
    full_name       VARCHAR(120) NOT NULL,
    company_id      BIGINT       NOT NULL REFERENCES company (id),
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    -- A07: lockout sementara setelah gagal login berturut-turut
    failed_attempts INT          NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- IAM: role eksplisit per user (least privilege, tidak ada role "super" untuk operasional harian)
CREATE TABLE user_role
(
    user_id BIGINT      NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    role    VARCHAR(30) NOT NULL,
    PRIMARY KEY (user_id, role),
    CONSTRAINT chk_user_role CHECK (role IN ('ACCOUNTANT', 'APPROVER', 'AUDITOR', 'ADMIN', 'SECURITY'))
);

CREATE INDEX idx_app_user_company ON app_user (company_id);
