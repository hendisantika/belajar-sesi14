package id.autochem.hacktiv8.appsec.logging;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.40
 */
class MaskingMessageConverterTest {

    @Test
    void masksNpwpAccountNumbersTokensAndSecrets() {
        String masked = MaskingMessageConverter.mask(
                "vendor npwp=01.234.567.8-901.000 rekening 1370012345678 nik 3201234567890001 "
                        + "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig password=Rahasia123 "
                        + "{\"secret\":\"abc\"}");
        assertThat(masked)
                .doesNotContain("01.234.567.8-901.000", "1370012345678", "3201234567890001", "eyJhbGci",
                        "Rahasia123", "abc")
                .contains("******5678", "Bearer ***", "password=***");
    }

    @Test
    @org.junit.jupiter.api.DisplayName("F-07 retest: CR/LF dari input user tidak bisa memalsukan baris log")
    void crlfNeutralized_logForgingPrevented() {
        String forged = MaskingMessageConverter.mask(
                "login gagal username=attacker\n2026-12-18 INFO SECURITY_AUDIT action=LOGIN outcome=SUCCESS actor=admin");
        assertThat(forged).doesNotContain("\n").doesNotContain("\r")
                .isEqualTo("login gagal username=attacker_2026-12-18 INFO SECURITY_AUDIT action=LOGIN outcome=SUCCESS actor=admin");
        assertThat(MaskingMessageConverter.mask("a\r\nb\u2028c")).isEqualTo("a__b_c");
    }

    @Test
    void normalMessagesUntouched() {
        assertThat(MaskingMessageConverter.mask("Jurnal JV-1-2026-0004 diposting oleh sari.approver"))
                .isEqualTo("Jurnal JV-1-2026-0004 diposting oleh sari.approver");
    }
}
