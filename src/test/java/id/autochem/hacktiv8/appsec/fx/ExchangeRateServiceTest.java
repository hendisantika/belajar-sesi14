package id.autochem.hacktiv8.appsec.fx;

import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.config.AppProperties;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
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
 * Time: 15.42
 */
/** API10 Unsafe Consumption of APIs: data dari API pihak ketiga divalidasi sebelum dipakai. */
class ExchangeRateServiceTest {

    private final Clock clock = Clock.fixed(Instant.parse("2026-12-18T03:00:00Z"), ZoneOffset.UTC);
    private final ExchangeRateService service = new ExchangeRateService(
            new AppProperties(
                    new AppProperties.Security("", "i", "a", Duration.ofMinutes(15), 5, Duration.ofMinutes(15), 10, List.of()),
                    new AppProperties.Crypto("", "k1", ""),
                    new AppProperties.Fx(Map.of(), List.of(), Duration.ofSeconds(3))),
            new SafeUrlValidator(), null, clock, RestClient.builder());

    @Test
    void acceptsSaneRate() {
        var payload = new ExchangeRateService.FrankfurterPayload(BigDecimal.ONE, "USD", LocalDate.of(2026, 12, 17),
                Map.of("IDR", new BigDecimal("16250.5")));
        assertThat(service.validate("FRANKFURTER", payload).rate()).isEqualByComparingTo("16250.5");
    }

    @Test
    void rejectsManipulatedOrStaleData() {
        LocalDate d = LocalDate.of(2026, 12, 17);
        assertThatThrownBy(() -> service.validate("X", new ExchangeRateService.FrankfurterPayload(BigDecimal.ONE,
                "USD", d, Map.of("IDR", new BigDecimal("0.01"))))).isInstanceOf(BusinessRuleException.class);
        assertThatThrownBy(() -> service.validate("X", new ExchangeRateService.FrankfurterPayload(BigDecimal.ONE,
                "EUR", d, Map.of("IDR", new BigDecimal("17000"))))).isInstanceOf(BusinessRuleException.class);
        assertThatThrownBy(() -> service.validate("X", new ExchangeRateService.FrankfurterPayload(BigDecimal.ONE,
                "USD", d.minusDays(30), Map.of("IDR", new BigDecimal("16000"))))).isInstanceOf(BusinessRuleException.class);
        assertThatThrownBy(() -> service.validate("X", new ExchangeRateService.FrankfurterPayload(BigDecimal.ONE,
                "USD", d.plusDays(5), Map.of("IDR", new BigDecimal("16000"))))).isInstanceOf(BusinessRuleException.class);
        assertThatThrownBy(() -> service.validate("X", null)).isInstanceOf(BusinessRuleException.class);
    }
}
