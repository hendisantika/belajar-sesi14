-- =====================================================================
-- Vendor (kelas data: RAHASIA - NPWP & rekening bank).
-- A02: NPWP & nomor rekening disimpan TERENKRIPSI (AES-256-GCM di aplikasi, kunci dari KMS/Vault).
-- Kolom terenkripsi tidak bisa di-query LIKE, jadi pencarian dirancang sejak awal:
--   npwp_hash          = blind index HMAC-SHA256 -> pencarian exact match NPWP
--   bank_account_last4 = 4 digit terakhir untuk tampilan masked & konfirmasi
-- =====================================================================
CREATE TABLE vendor
(
    id                 BIGSERIAL PRIMARY KEY,
    company_id         BIGINT       NOT NULL REFERENCES company (id),
    name               VARCHAR(150) NOT NULL,
    npwp_enc           TEXT         NOT NULL,
    npwp_hash          VARCHAR(64)  NOT NULL,
    bank_name          VARCHAR(60)  NOT NULL,
    bank_account_enc   TEXT         NOT NULL,
    bank_account_last4 VARCHAR(4)   NOT NULL,
    created_by         VARCHAR(60)  NOT NULL,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_vendor_company_npwp UNIQUE (company_id, npwp_hash)
);

CREATE INDEX idx_vendor_company ON vendor (company_id);
