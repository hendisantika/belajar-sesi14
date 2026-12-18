package id.autochem.hacktiv8.appsec;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;

import java.math.BigDecimal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.36
 */
/** Evidence perlindungan data finansial: enkripsi, masking, immutability, audit, least privilege reporting, SSRF. */
class DataProtectionIT extends AbstractIntegrationTest {

    private static final String VENDOR = """
            {"name":"PT Kimia Sejahtera","npwp":"09.876.543.2-109.000","bankName":"Bank Mandiri",
             "bankAccount":"1370012345678"}
            """;

    // ------------------------------------------------------------------ A02 enkripsi kolom

    @Test
    @DisplayName("A02: NPWP & rekening tersimpan terenkripsi AES-GCM, response masked, pencarian via blind index")
    void vendor_encryptedAtRest_maskedInResponse() throws Exception {
        String accountant = login("andi.accountant");
        mvc.perform(post("/api/v1/vendors").header("Authorization", bearer(accountant))
                        .contentType(MediaType.APPLICATION_JSON).content(VENDOR))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.npwpMasked").value("**.***.***.*-***.000"))
                .andExpect(jsonPath("$.bankAccountMasked").value("*********5678"))
                .andExpect(content().string(not(containsString("1370012345678"))));

        var row = jdbc.queryForMap("SELECT npwp_enc, bank_account_enc, npwp_hash FROM vendor WHERE name='PT Kimia Sejahtera'");
        assertThat((String) row.get("npwp_enc")).startsWith("v1:k1:").doesNotContain("09.876.543.2-109.000");
        assertThat((String) row.get("bank_account_enc")).startsWith("v1:k1:").doesNotContain("1370012345678");
        assertThat((String) row.get("npwp_hash")).hasSize(64);

        // NPWP tanpa format menghasilkan blind index yang sama -> exact match tetap bisa
        mvc.perform(get("/api/v1/vendors/search").param("npwp", "098765432109000")
                        .header("Authorization", bearer(login("budi.auditor"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("PT Kimia Sejahtera"));

        // duplikat NPWP di perusahaan yang sama ditolak walau kolomnya terenkripsi
        mvc.perform(post("/api/v1/vendors").header("Authorization", bearer(accountant))
                        .contentType(MediaType.APPLICATION_JSON).content(VENDOR))
                .andExpect(status().isUnprocessableContent());
    }

    @Test
    @DisplayName("Reveal rekening: AUDITOR 403, APPROVER 200 dengan alasan wajib & PII_REVEAL diaudit")
    void revealBankAccount_restrictedAndAudited() throws Exception {
        mvc.perform(post("/api/v1/vendors").header("Authorization", bearer(login("andi.accountant")))
                .contentType(MediaType.APPLICATION_JSON)
                .content(VENDOR.replace("09.876.543.2-109.000", "01.111.222.3-444.000")
                        .replace("PT Kimia Sejahtera", "PT Reveal Test")));
        Long id = jdbc.queryForObject("SELECT id FROM vendor WHERE name='PT Reveal Test'", Long.class);

        mvc.perform(get("/api/v1/vendors/" + id + "/bank-account").param("reason", "verifikasi pembayaran")
                        .header("Authorization", bearer(login("budi.auditor"))))
                .andExpect(status().isForbidden());
        String sari = login("sari.approver");
        mvc.perform(get("/api/v1/vendors/" + id + "/bank-account").header("Authorization", bearer(sari)))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/vendors/" + id + "/bank-account").param("reason", "verifikasi pembayaran INV-77")
                        .header("Authorization", bearer(sari)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bankAccount").value("1370012345678"));
        assertThat(jdbc.queryForObject("SELECT detail FROM audit_event WHERE action='PII_REVEAL' AND target_id=? "
                + "ORDER BY id DESC LIMIT 1", String.class, id.toString())).contains("INV-77");

        // BOLA: approver perusahaan lain tidak bisa reveal
        mvc.perform(get("/api/v1/vendors/" + id + "/bank-account").param("reason", "coba-coba")
                        .header("Authorization", bearer(login("dewi.approver"))))
                .andExpect(status().isNotFound());
    }

    // ------------------------------------------------------------------ STRIDE Tampering / Repudiation (DB layer)

    @Test
    @DisplayName("Tampering: UPDATE/DELETE langsung ke jurnal POSTED ditolak trigger database")
    void postedJournal_immutableAtDatabaseLevel() {
        assertThatThrownBy(() -> jdbc.update("UPDATE journal SET total_amount = 1 WHERE id = 1"))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("sudah POSTED");
        assertThatThrownBy(() -> jdbc.update("UPDATE journal_line SET debit = 1 WHERE journal_id = 1 AND debit > 0"))
                .isInstanceOf(DataAccessException.class);
        assertThatThrownBy(() -> jdbc.update("DELETE FROM journal WHERE id = 2"))
                .isInstanceOf(DataAccessException.class);
        assertThat(jdbc.queryForObject("SELECT total_amount FROM journal WHERE id = 1", BigDecimal.class))
                .isEqualByComparingTo("15000000");
    }

    @Test
    @DisplayName("SoD di database: approved_by = created_by ditolak CHECK constraint")
    void segregationOfDuties_enforcedByDatabase() {
        assertThatThrownBy(() -> jdbc.update("UPDATE journal SET approved_by = created_by WHERE id = 3"))
                .isInstanceOf(DataAccessException.class);
    }

    @Test
    @DisplayName("Repudiation: audit_event append-only, UPDATE/DELETE ditolak")
    void auditTrail_appendOnly() throws Exception {
        login("sari.approver"); // memastikan ada event
        assertThatThrownBy(() -> jdbc.update("UPDATE audit_event SET actor = 'orang-lain'"))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("DELETE FROM audit_event"))
                .isInstanceOf(DataAccessException.class);
    }

    // ------------------------------------------------------------------ least privilege reporting

    @Test
    @DisplayName("Reporting: role DB reporting_ro hanya bisa SELECT view tanpa PII, bukan tabel vendor/journal")
    void reportingRole_leastPrivilege() {
        assertThat(jdbc.queryForObject(
                "SELECT has_table_privilege('reporting_ro', 'v_posted_journal_line', 'SELECT')", Boolean.class)).isTrue();
        assertThat(jdbc.queryForObject("SELECT has_table_privilege('reporting_ro', 'vendor', 'SELECT')",
                Boolean.class)).isFalse();
        assertThat(jdbc.queryForObject("SELECT has_table_privilege('reporting_ro', 'journal', 'SELECT')",
                Boolean.class)).isFalse();
        assertThat(jdbc.queryForObject("SELECT has_table_privilege('reporting_ro', 'v_posted_journal_line', 'UPDATE')",
                Boolean.class)).isFalse();
    }

    @Test
    @DisplayName("Reporting: trial balance seimbang dan discoping ke perusahaan pengguna")
    void trialBalance_balancedAndScoped() throws Exception {
        mvc.perform(get("/api/v1/reports/trial-balance").param("from", "2026-01-01").param("to", "2026-12-31")
                        .header("Authorization", bearer(login("budi.auditor"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lines[*].accountName", hasItem("Pendapatan Penjualan")))
                .andExpect(jsonPath("$.lines[*].accountName", not(hasItem("Pendapatan Jasa"))));
        String body = mvc.perform(get("/api/v1/reports/trial-balance").param("from", "2026-01-01")
                        .param("to", "2026-12-31").header("Authorization", bearer(login("citra.accountant"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lines[*].accountName", hasItem("Pendapatan Jasa")))
                .andReturn().getResponse().getContentAsString();
        Number debit = com.jayway.jsonpath.JsonPath.read(body, "$.totalDebit");
        Number credit = com.jayway.jsonpath.JsonPath.read(body, "$.totalCredit");
        assertThat(new BigDecimal(debit.toString())).isEqualByComparingTo(new BigDecimal(credit.toString()));
    }

    // ------------------------------------------------------------------ A10 SSRF

    @Test
    @DisplayName("A10 SSRF: URL webhook ke metadata cloud / localhost / http ditolak; sumber kurs bebas ditolak")
    void ssrf_internalTargetsRejected() throws Exception {
        String admin = login("admin.autochem");
        for (String url : new String[]{"https://169.254.169.254/latest/meta-data/iam/security-credentials/",
                "http://example.com/hook", "https://127.0.0.1/hook", "https://[::1]/hook", "https://10.1.2.3/hook",
                "https://admin:pw@example.com/hook", "file:///etc/passwd"}) {
            mvc.perform(post("/api/v1/integrations/webhook/validate").header("Authorization", bearer(admin))
                            .contentType(MediaType.APPLICATION_JSON).content("{\"url\":\"" + url + "\"}"))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(post("/api/v1/integrations/fx/import")
                        .param("source", "http://169.254.169.254/latest/meta-data")
                        .header("Authorization", bearer(admin)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail", startsWith("Sumber kurs tidak dikenal")));
    }

    // ------------------------------------------------------------------ findings register

    @Test
    @DisplayName("Findings register: terurut prioritas, RETEST_OK wajib evidence, hanya SECURITY yang mengubah")
    void findingsRegister_rules() throws Exception {
        String auditor = login("budi.auditor");
        mvc.perform(get("/api/v1/findings").header("Authorization", bearer(auditor)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].status", not("RETEST_OK")))
                .andExpect(jsonPath("$[?(@.code=='F-01')].priorityScore").value(hasItem(9)));
        mvc.perform(patch("/api/v1/findings/F-02/status").header("Authorization", bearer(auditor))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"RETEST_OK\",\"retestEvidence\":\"x\"}"))
                .andExpect(status().isForbidden());

        String security = login("sec.officer");
        mvc.perform(patch("/api/v1/findings/F-02/status").header("Authorization", bearer(security))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"RETEST_OK\"}"))
                .andExpect(status().isUnprocessableContent());
        mvc.perform(post("/api/v1/findings").header("Authorization", bearer(security))
                        .contentType(MediaType.APPLICATION_JSON).content("""
                                {"code":"F-90","title":"Login tanpa MFA untuk approver","category":"A07",
                                 "severity":"HIGH","likelihood":"MEDIUM","evidence":"Review konfigurasi IAM",
                                 "owner":"Tim Auth","remediation":"Passkey untuk role APPROVER"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.priorityScore").value(6))
                .andExpect(jsonPath("$.releaseBlocker").value(true));
        mvc.perform(get("/api/v1/findings/release-gate").header("Authorization", bearer(security)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.releaseAllowed").value(false))
                .andExpect(jsonPath("$.blockers", hasItem(startsWith("F-90"))));
    }
}
