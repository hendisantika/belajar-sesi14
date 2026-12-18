package id.autochem.hacktiv8.appsec.auth;

import id.autochem.hacktiv8.appsec.config.AppProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.44
 */
class LoginRateLimitFilterTest {

    private final LoginRateLimitFilter filter = new LoginRateLimitFilter(new AppProperties(
            new AppProperties.Security("", "i", "a", Duration.ofMinutes(15), 5, Duration.ofMinutes(15), 3, List.of()),
            new AppProperties.Crypto("", "k1", ""),
            new AppProperties.Fx(Map.of(), List.of(), Duration.ofSeconds(3))),
            Clock.fixed(Instant.parse("2026-12-18T03:00:00Z"), ZoneOffset.UTC));

    @Test
    void blocksAfterLimitPerIp() throws Exception {
        for (int i = 0; i < 3; i++) {
            assertThat(call("10.0.0.7").getStatus()).isEqualTo(200);
        }
        MockHttpServletResponse blocked = call("10.0.0.7");
        assertThat(blocked.getStatus()).isEqualTo(429);
        assertThat(blocked.getHeader("Retry-After")).isEqualTo("60");
        assertThat(call("10.0.0.8").getStatus()).isEqualTo(200); // IP lain tidak terdampak
    }

    @Test
    void otherEndpointsNotLimited() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/journals");
        req.setRemoteAddr("10.0.0.9");
        for (int i = 0; i < 10; i++) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, new MockFilterChain());
            assertThat(res.getStatus()).isEqualTo(200);
        }
    }

    private MockHttpServletResponse call(String ip) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        req.setRemoteAddr(ip);
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        return res;
    }
}
