package id.autochem.hacktiv8.appsec.fx;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.common.InvalidParameterException;
import id.autochem.hacktiv8.appsec.config.AppProperties;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Map;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.07
 */
/**
 * Impor kurs USD/IDR. Versi RENTAN: {@code restClient.get().uri(request.url())} -> penyerang mengisi
 * http://169.254.169.254/latest/meta-data/iam/... dan server membocorkan kredensial cloud.
 * Versi AMAN (di sini): client hanya memilih KODE sumber dari daftar tetap, URL divalidasi ulang (allowlist + IP publik),
 * redirect dimatikan, timeout pendek, dan data dari API luar divalidasi sebelum dipakai (API10).
 */
@Slf4j
@Service
public class ExchangeRateService {

    private static final BigDecimal MIN_SANE_RATE = new BigDecimal("1000");
    private static final BigDecimal MAX_SANE_RATE = new BigDecimal("100000");

    private final AppProperties.Fx props;
    private final SafeUrlValidator urlValidator;
    private final AuditService auditService;
    private final Clock clock;
    private final RestClient restClient;

    public ExchangeRateService(AppProperties properties, SafeUrlValidator urlValidator, AuditService auditService,
                               Clock clock, RestClient.Builder builder) {
        this.props = properties.fx();
        this.urlValidator = urlValidator;
        this.auditService = auditService;
        this.clock = clock;
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(props.timeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(props.timeout());
        this.restClient = builder.requestFactory(factory).build();
    }

    public ExchangeRateResponse importUsdIdr(CurrentUser user, String sourceCode) {
        String url = props.sources().get(sourceCode);
        if (url == null) {
            throw new InvalidParameterException("Sumber kurs tidak dikenal. Pilihan: " + props.sources().keySet());
        }
        URI uri = urlValidator.validate(url, props.allowedHosts());
        FrankfurterPayload payload;
        try {
            payload = restClient.get().uri(uri).retrieve().body(FrankfurterPayload.class);
        } catch (RestClientException e) {
            log.warn("impor kurs dari {} gagal: {}", sourceCode, e.getClass().getSimpleName());
            throw new BusinessRuleException("Sumber kurs tidak tersedia, coba lagi nanti");
        }
        ExchangeRateResponse rate = validate(sourceCode, payload);
        auditService.record(user.username(), user.companyId(), "FX_IMPORT", "FX_SOURCE", sourceCode,
                AuditOutcome.SUCCESS, "USD/IDR " + rate.rate());
        return rate;
    }

    /** API10 Unsafe Consumption of APIs: data pihak ketiga tidak dipercaya begitu saja. */
    ExchangeRateResponse validate(String sourceCode, FrankfurterPayload payload) {
        if (payload == null || !"USD".equals(payload.base()) || payload.rates() == null) {
            throw new BusinessRuleException("Respons sumber kurs tidak valid");
        }
        BigDecimal rate = payload.rates().get("IDR");
        if (rate == null || rate.compareTo(MIN_SANE_RATE) < 0 || rate.compareTo(MAX_SANE_RATE) > 0) {
            throw new BusinessRuleException("Nilai kurs di luar rentang wajar, perlu review manual");
        }
        LocalDate today = LocalDate.now(clock.withZone(ZoneId.of("Asia/Jakarta")));
        if (payload.date() == null || payload.date().isAfter(today) || payload.date().isBefore(today.minusDays(7))) {
            throw new BusinessRuleException("Tanggal kurs tidak wajar");
        }
        return new ExchangeRateResponse(sourceCode, "USD", "IDR", rate, payload.date());
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record FrankfurterPayload(BigDecimal amount, String base, LocalDate date, Map<String, BigDecimal> rates) {
    }
}
