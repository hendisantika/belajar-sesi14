package id.autochem.hacktiv8.appsec;

import id.autochem.hacktiv8.appsec.security.JwtKeyProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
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
 * Time: 15.33
 */
/**
 * Evidence retest controlled security review Sesi 14. Setiap test = satu skenario serangan dari
 * threat model / findings register, dijalankan terhadap aplikasi + PostgreSQL asli.
 */
class SecurityRetestIT extends AbstractIntegrationTest {

    private static final String VALID_JOURNAL = """
            {"journalDate":"2026-12-05","description":"Penjualan tunai","lines":[
              {"accountId":1,"debit":250000,"credit":0,"memo":"kas"},
              {"accountId":4,"debit":0,"credit":250000,"memo":"pendapatan"}]}
            """;

    @Autowired
    private JwtKeyProvider jwtKeyProvider;

    // ------------------------------------------------------------------ API1 / A01 BOLA (F-01)

    @Test
    @DisplayName("F-01 BOLA: user AUTOCHEM membaca jurnal PT Beta -> 404 + BOLA_ATTEMPT diaudit")
    void bola_journalOtherCompany_returns404() throws Exception {
        String token = login("andi.accountant");

        mvc.perform(get("/api/v1/journals/4").header("Authorization", bearer(token)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.detail").value("Jurnal tidak ditemukan"))
                .andExpect(content().string(not(containsString("Beta"))));

        // jurnal milik sendiri tetap bisa dibaca
        mvc.perform(get("/api/v1/journals/1").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.journalNo").value("JV-AC-2026-0001"));

        Integer attempts = jdbc.queryForObject(
                "SELECT COUNT(*) FROM audit_event WHERE actor='andi.accountant' AND action='BOLA_ATTEMPT' AND target_id='4'",
                Integer.class);
        assertThat(attempts).isPositive();
    }

    @Test
    @DisplayName("BOLA: ID yang tidak ada dan ID milik tenant lain menghasilkan respons identik")
    void bola_responseIndistinguishableFromMissing() throws Exception {
        String token = login("citra.accountant");
        String otherTenant = mvc.perform(get("/api/v1/journals/1").header("Authorization", bearer(token)))
                .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
        String missing = mvc.perform(get("/api/v1/journals/999999").header("Authorization", bearer(token)))
                .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
        assertThat(otherTenant).isEqualTo(missing);
    }

    @Test
    @DisplayName("BOLA: pencarian hanya mengembalikan jurnal perusahaan sendiri")
    void bola_searchScopedToCompany() throws Exception {
        mvc.perform(get("/api/v1/journals").param("size", "100")
                        .header("Authorization", bearer(login("andi.accountant"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].journalNo", everyItem(not(startsWith("JV-BT")))));
    }

    @Test
    @DisplayName("BOLA via referensi: accountId milik perusahaan lain ditolak saat membuat jurnal")
    void bola_accountOfOtherCompany_rejected() throws Exception {
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(login("andi.accountant")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("\"accountId\":1", "\"accountId\":6")))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.detail").value("Akun tidak valid untuk perusahaan ini"));
    }

    // ------------------------------------------------------------------ API3 mass assignment (F-06)

    @Test
    @DisplayName("F-06 Mass assignment: field status/companyId di body ditolak 400")
    void massAssignment_statusField_rejected() throws Exception {
        String token = login("andi.accountant");
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("{\"journalDate\"", "{\"status\":\"POSTED\",\"journalDate\"")))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(not(containsString("UnrecognizedProperty"))));
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("{\"journalDate\"", "{\"companyId\":2,\"journalDate\"")))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("Jurnal baru selalu DRAFT; response DTO tidak membocorkan field internal")
    void createJournal_alwaysDraft_noInternalFields() throws Exception {
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(login("andi.accountant")))
                        .contentType(MediaType.APPLICATION_JSON).content(VALID_JOURNAL))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("DRAFT"))
                .andExpect(jsonPath("$.createdBy").value("andi.accountant"))
                .andExpect(jsonPath("$.version").doesNotExist())
                .andExpect(jsonPath("$.companyId").doesNotExist());
    }

    @Test
    @DisplayName("Input validation: jurnal tidak seimbang, karakter kontrol, dan >100 baris ditolak")
    void inputValidation_rejected() throws Exception {
        String token = login("andi.accountant");
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("\"credit\":250000", "\"credit\":1")))
                .andExpect(status().isUnprocessableContent());
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("Penjualan tunai", "<script>alert(1)</script>")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.description").exists());
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("250000", "-250000")))
                .andExpect(status().isBadRequest());
    }

    // ------------------------------------------------------------------ A03 SQL injection (F-05)

    @Test
    @DisplayName("F-05 SQL injection: sort/direction di luar whitelist -> 400")
    void sqlInjection_sortParameter_rejected() throws Exception {
        String token = login("andi.accountant");
        mvc.perform(get("/api/v1/journals").param("sort", "journal_date;DROP TABLE journal--")
                        .header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail", startsWith("Parameter sort tidak diizinkan")));
        mvc.perform(get("/api/v1/journals").param("direction", "desc, (SELECT pg_sleep(5))")
                        .header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest());
        // tabel masih ada
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM journal", Integer.class)).isPositive();
    }

    @Test
    @DisplayName("SQL injection: payload di filter q diperlakukan sebagai data (bind parameter)")
    void sqlInjection_filterIsBound() throws Exception {
        String token = login("andi.accountant");
        mvc.perform(get("/api/v1/journals").param("q", "' OR 1=1--").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));
        mvc.perform(get("/api/v1/journals").param("q", "%").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));
    }

    // ------------------------------------------------------------------ API4 resource consumption

    @Test
    @DisplayName("API4: page size di atas 100 dan rentang laporan > 366 hari ditolak")
    void resourceLimits_enforced() throws Exception {
        String token = login("budi.auditor");
        mvc.perform(get("/api/v1/journals").param("size", "100000").header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/reports/trial-balance").param("from", "2015-01-01").param("to", "2026-12-31")
                        .header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest());
    }

    // ------------------------------------------------------------------ API5 function level authz

    @Test
    @DisplayName("API5: AUDITOR memanggil lock periode -> 403 dan ACCESS_DENIED diaudit")
    void functionLevelAuthz_auditorCannotLockPeriod() throws Exception {
        mvc.perform(post("/api/v1/periods/2026/12/lock").header("Authorization", bearer(login("budi.auditor"))))
                .andExpect(status().isForbidden());
        Integer denied = jdbc.queryForObject("SELECT COUNT(*) FROM audit_event WHERE actor='budi.auditor' "
                + "AND action='ACCESS_DENIED' AND detail LIKE '%/periods/2026/12/lock'", Integer.class);
        assertThat(denied).isPositive();
        assertThat(jdbc.queryForObject("SELECT status FROM accounting_period WHERE company_id=1 AND year=2026 "
                + "AND month=12", String.class)).isEqualTo("OPEN");
    }

    @Test
    @DisplayName("API5: ADMIN boleh lock periode; jurnal di periode terkunci ditolak")
    void admin_canLockPeriod_thenJournalRejected() throws Exception {
        jdbc.update("INSERT INTO accounting_period (company_id, year, month) VALUES (1, 2025, 1) ON CONFLICT DO NOTHING");
        mvc.perform(post("/api/v1/periods/2025/1/lock").header("Authorization", bearer(login("admin.autochem"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("LOCKED"))
                .andExpect(jsonPath("$.lockedBy").value("admin.autochem"));
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(login("andi.accountant")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JOURNAL.replace("2026-12-05", "2025-01-15")))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.detail", containsString("terkunci")));
    }

    @Test
    @DisplayName("Least privilege: ACCOUNTANT tidak bisa approve, AUDITOR tidak bisa membuat jurnal")
    void leastPrivilege_rolesEnforced() throws Exception {
        mvc.perform(post("/api/v1/journals/3/approve").header("Authorization", bearer(login("andi.accountant"))))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(login("budi.auditor")))
                        .contentType(MediaType.APPLICATION_JSON).content(VALID_JOURNAL))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/findings").header("Authorization", bearer(login("andi.accountant"))))
                .andExpect(status().isForbidden());
    }

    // ------------------------------------------------------------------ A04 segregation of duties

    @Test
    @DisplayName("A04 SoD: user dengan role ACCOUNTANT+APPROVER tidak bisa menyetujui jurnal buatannya")
    void segregationOfDuties_creatorCannotApprove() throws Exception {
        jdbc.update("INSERT INTO app_user (username, password_hash, full_name, company_id) "
                + "SELECT 'dual.role', password_hash, 'Dual Role', 1 FROM app_user WHERE username='andi.accountant' "
                + "ON CONFLICT DO NOTHING");
        jdbc.update("INSERT INTO user_role (user_id, role) SELECT id, r FROM app_user, "
                + "(VALUES ('ACCOUNTANT'), ('APPROVER')) v(r) WHERE username='dual.role' ON CONFLICT DO NOTHING");
        String dual = login("dual.role");

        String body = mvc.perform(post("/api/v1/journals").header("Authorization", bearer(dual))
                        .contentType(MediaType.APPLICATION_JSON).content(VALID_JOURNAL))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        Integer id = com.jayway.jsonpath.JsonPath.read(body, "$.id");

        mvc.perform(post("/api/v1/journals/" + id + "/approve").header("Authorization", bearer(dual)))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.detail", containsString("Segregation of duties")));

        // approver lain boleh, lalu posting
        String sari = login("sari.approver");
        mvc.perform(post("/api/v1/journals/" + id + "/approve").header("Authorization", bearer(sari)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
        mvc.perform(post("/api/v1/journals/" + id + "/post").header("Authorization", bearer(sari)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("POSTED"));
    }

    // ------------------------------------------------------------------ A07 brute force

    @Test
    @DisplayName("A07: pesan error login seragam untuk user tidak ada & password salah")
    void login_uniformErrorMessage() throws Exception {
        String unknown = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"tidak.ada\",\"password\":\"x\"}"))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        String wrong = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"dewi.approver\",\"password\":\"salah\"}"))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        assertThat(unknown).isEqualTo(wrong).contains("Username atau password salah");
    }

    @Test
    @DisplayName("A07: 5x gagal login -> akun terkunci, password benar pun ditolak, ACCOUNT_LOCKED diaudit")
    void bruteForce_accountLockedAfterFiveFailures() throws Exception {
        jdbc.update("INSERT INTO app_user (username, password_hash, full_name, company_id) "
                + "SELECT 'lockout.victim', password_hash, 'Victim', 1 FROM app_user WHERE username='andi.accountant' "
                + "ON CONFLICT DO NOTHING");
        jdbc.update("INSERT INTO user_role (user_id, role) SELECT id, 'ACCOUNTANT' FROM app_user "
                + "WHERE username='lockout.victim' ON CONFLICT DO NOTHING");
        for (int i = 0; i < 5; i++) {
            mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"lockout.victim\",\"password\":\"tebakan" + i + "\"}"))
                    .andExpect(status().isUnauthorized());
        }
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"lockout.victim\",\"password\":\"" + PASSWORD + "\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Username atau password salah"));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_event WHERE actor='lockout.victim' "
                + "AND action='ACCOUNT_LOCKED'", Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT locked_until > now() FROM app_user WHERE username='lockout.victim'",
                Boolean.class)).isTrue();
    }

    // ------------------------------------------------------------------ API2 broken authentication

    @Test
    @DisplayName("API2: tanpa token / token kedaluwarsa / audience salah / issuer salah / signature lain / alg none -> 401")
    void brokenAuthentication_invalidTokensRejected() throws Exception {
        mvc.perform(get("/api/v1/journals")).andExpect(status().isUnauthorized());

        Instant now = Instant.now();
        SecretKey appKey = jwtKeyProvider.key();
        SecretKey otherKey = new SecretKeySpec("kunci-penyerang-yang-berbeda-32-byte!!".getBytes(StandardCharsets.UTF_8),
                "HmacSHA256");
        List<String> invalid = List.of(
                sign(appKey, "accounting-appsec-service", "accounting-api", now.minusSeconds(3600), now.minusSeconds(600)),
                sign(appKey, "accounting-appsec-service", "service-lain", now, now.plusSeconds(600)),
                sign(appKey, "issuer-palsu", "accounting-api", now, now.plusSeconds(600)),
                sign(otherKey, "accounting-appsec-service", "accounting-api", now, now.plusSeconds(600)),
                unsignedAlgNone());
        for (String token : invalid) {
            mvc.perform(get("/api/v1/journals").header("Authorization", bearer(token)))
                    .andExpect(status().isUnauthorized());
        }
        // kontrol positif: token valid dengan kunci aplikasi diterima
        mvc.perform(get("/api/v1/journals").header("Authorization",
                        bearer(sign(appKey, "accounting-appsec-service", "accounting-api", now, now.plusSeconds(600)))))
                .andExpect(status().isOk());
    }

    private static String sign(SecretKey key, String issuer, String audience, Instant issuedAt, Instant expiresAt) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer).audience(List.of(audience)).subject("andi.accountant")
                .issuedAt(issuedAt).expiresAt(expiresAt)
                .claim("company_id", 1).claim("roles", List.of("ACCOUNTANT"))
                .build();
        return NimbusJwtEncoder.withSecretKey(key).algorithm(MacAlgorithm.HS256).build()
                .encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
    }

    private static String unsignedAlgNone() {
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        long exp = Instant.now().plusSeconds(600).getEpochSecond();
        String header = enc.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = enc.encodeToString(("{\"sub\":\"admin.autochem\",\"iss\":\"accounting-appsec-service\","
                + "\"aud\":\"accounting-api\",\"exp\":" + exp + ",\"company_id\":1,\"roles\":[\"ADMIN\"]}")
                .getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".";
    }

    // ------------------------------------------------------------------ A05 / API8 misconfiguration (F-03)

    @Test
    @DisplayName("F-03 Actuator: env/heapdump/configprops tidak diekspos (401 tanpa token, 404 dengan token ADMIN)")
    void actuatorEnv_notExposed() throws Exception {
        mvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
        String admin = login("admin.autochem");
        for (String path : List.of("/actuator/env", "/actuator/heapdump", "/actuator/configprops", "/actuator/beans")) {
            mvc.perform(get(path).header("Authorization", bearer(admin))).andExpect(status().isNotFound());
        }
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").doesNotExist());
    }

    @Test
    @DisplayName("A05: security headers CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy terpasang")
    void securityHeaders_present() throws Exception {
        mvc.perform(get("/actuator/health").secure(true))
                .andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
                .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"));
    }

    @Test
    @DisplayName("A05: error tidak membocorkan stack trace / detail exception")
    void errors_doNotLeakInternals() throws Exception {
        mvc.perform(post("/api/v1/journals").header("Authorization", bearer(login("andi.accountant")))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"journalDate\":\"bukan-tanggal\""))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(not(containsString("Exception"))))
                .andExpect(content().string(not(containsString("tools.jackson"))))
                .andExpect(jsonPath("$.trace").doesNotExist());
    }

    @Test
    @DisplayName("A05 CORS: origin tidak terdaftar ditolak, origin terdaftar diizinkan")
    void cors_onlyAllowedOrigins() throws Exception {
        mvc.perform(options("/api/v1/journals").header("Origin", "https://evil.example")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isForbidden());
        mvc.perform(options("/api/v1/journals").header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
    }

    @Test
    @DisplayName("API9 Improper inventory: endpoint versi lama /api/v0 tidak ada")
    void legacyApiVersion_notAvailable() throws Exception {
        mvc.perform(get("/api/v0/journals/4").header("Authorization", bearer(login("andi.accountant"))))
                .andExpect(status().isNotFound());
    }
}
