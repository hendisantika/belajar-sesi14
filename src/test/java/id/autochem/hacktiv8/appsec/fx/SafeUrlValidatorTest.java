package id.autochem.hacktiv8.appsec.fx;

import id.autochem.hacktiv8.appsec.common.InvalidParameterException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;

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
 * Time: 15.41
 */
class SafeUrlValidatorTest {

    private final SafeUrlValidator validator = new SafeUrlValidator();

    @ParameterizedTest
    @ValueSource(strings = {
            "http://api.frankfurter.dev/v1/latest",          // bukan https
            "https://169.254.169.254/latest/meta-data/",     // metadata cloud
            "https://127.0.0.1/",                            // loopback
            "https://localhost/",
            "https://10.0.0.1/", "https://172.16.5.4/", "https://192.168.1.1/",
            "https://100.64.0.1/",                           // CGNAT
            "https://0.0.0.0/",
            "https://[::1]/", "https://[fd00::1]/", "https://[::ffff:169.254.169.254]/",
            "https://user:pass@8.8.8.8/",                    // kredensial di URL
            "https://8.8.8.8:8080/",                         // port non-443
            "ftp://8.8.8.8/", "gopher://8.8.8.8/"
    })
    void rejectsDangerousUrls(String url) {
        assertThatThrownBy(() -> validator.validate(url, List.of())).isInstanceOf(InvalidParameterException.class);
    }

    @Test
    void allowlistEnforced() {
        assertThatThrownBy(() -> validator.validate("https://8.8.8.8/", List.of("api.frankfurter.dev")))
                .hasMessageContaining("allowlist");
    }

    @Test
    void publicIpAllowedWithoutAllowlist() {
        assertThat(validator.validate("https://8.8.8.8/hook", List.of()).getHost()).isEqualTo("8.8.8.8");
    }

    @Test
    void internalAddressClassification() throws Exception {
        assertThat(SafeUrlValidator.isInternal(InetAddress.getByName("169.254.169.254"))).isTrue();
        assertThat(SafeUrlValidator.isInternal(InetAddress.getByName("100.100.1.1"))).isTrue();
        assertThat(SafeUrlValidator.isInternal(InetAddress.getByName("1.1.1.1"))).isFalse();
    }
}
