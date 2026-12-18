package id.autochem.hacktiv8.appsec.crypto;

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
 * Time: 15.39
 */
class DataMaskingTest {

    @Test
    void maskAccount_showsLastFourOnly() {
        assertThat(DataMasking.maskAccount("1234567890")).isEqualTo("******7890");
        assertThat(DataMasking.maskAccount("123")).isEqualTo("****");
        assertThat(DataMasking.maskAccount(null)).isNull();
    }

    @Test
    void maskNpwp_keepsFormat() {
        assertThat(DataMasking.maskNpwp("01.234.567.8-901.000")).isEqualTo("**.***.***.*-***.000");
        assertThat(DataMasking.maskNpwp("012345678901000")).isEqualTo("************000");
    }
}
