package id.autochem.hacktiv8.appsec.crypto;

import id.autochem.hacktiv8.appsec.config.AppProperties;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.38
 */
class FieldEncryptorTest {

    private static final String K0 = random();
    private static final String K1 = random();
    private static final String INDEX = random();

    @Test
    void roundTrip_andRandomIv() {
        FieldEncryptor enc = encryptor("k1:" + K1, "k1");
        String a = enc.encrypt("1370012345678");
        String b = enc.encrypt("1370012345678");
        assertThat(a).startsWith("v1:k1:").isNotEqualTo(b); // IV acak: plaintext sama -> ciphertext beda
        assertThat(enc.decrypt(a)).isEqualTo("1370012345678");
        assertThat(enc.encrypt(null)).isNull();
    }

    @Test
    void tamperedCiphertext_detectedByGcmTag() {
        FieldEncryptor enc = encryptor("k1:" + K1, "k1");
        String c = enc.encrypt("09.876.543.2-109.000");
        byte[] raw = Base64.getDecoder().decode(c.substring("v1:k1:".length()));
        raw[raw.length - 1] ^= 0x01;
        String tampered = "v1:k1:" + Base64.getEncoder().encodeToString(raw);
        assertThatThrownBy(() -> enc.decrypt(tampered)).hasMessageContaining("dimodifikasi");
    }

    @Test
    void keyIdIsAuthenticated_cannotSwapKeyLabel() {
        FieldEncryptor enc = encryptor("k0:" + K1 + ",k1:" + K1, "k1");
        String c = enc.encrypt("rahasia");
        assertThatThrownBy(() -> enc.decrypt(c.replace("v1:k1:", "v1:k0:"))).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void keyRotation_oldDataStillReadable_newDataUsesActiveKey() {
        FieldEncryptor before = encryptor("k0:" + K0, "k0");
        String legacy = before.encrypt("1234567890");

        FieldEncryptor after = encryptor("k0:" + K0 + ",k1:" + K1, "k1");
        assertThat(after.decrypt(legacy)).isEqualTo("1234567890");
        assertThat(after.needsReEncryption(legacy)).isTrue();
        String rotated = after.encrypt(after.decrypt(legacy));
        assertThat(rotated).startsWith("v1:k1:");
        assertThat(after.needsReEncryption(rotated)).isFalse();

        FieldEncryptor retired = encryptor("k1:" + K1, "k1");
        assertThatThrownBy(() -> retired.decrypt(legacy)).hasMessageContaining("tidak tersedia");
    }

    @Test
    void blindIndex_deterministicAndFormatInsensitive() {
        FieldEncryptor enc = encryptor("k1:" + K1, "k1");
        assertThat(enc.blindIndex("09.876.543.2-109.000")).isEqualTo(enc.blindIndex("098765432109000")).hasSize(64);
        assertThat(enc.blindIndex("098765432109000")).isNotEqualTo(enc.blindIndex("098765432109001"));
    }

    @Test
    void invalidConfiguration_failsFast() {
        assertThatThrownBy(() -> encryptor("k1:" + Base64.getEncoder().encodeToString(new byte[16]), "k1"))
                .hasMessageContaining("256-bit");
        assertThatThrownBy(() -> encryptor("k1:" + K1, "k9")).hasMessageContaining("activeKeyId");
    }

    private static FieldEncryptor encryptor(String keys, String active) {
        return new FieldEncryptor(new AppProperties(
                new AppProperties.Security("", "i", "a", Duration.ofMinutes(15), 5, Duration.ofMinutes(15), 10, List.of()),
                new AppProperties.Crypto(keys, active, INDEX),
                new AppProperties.Fx(Map.of(), List.of(), Duration.ofSeconds(3))));
    }

    private static String random() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }
}
