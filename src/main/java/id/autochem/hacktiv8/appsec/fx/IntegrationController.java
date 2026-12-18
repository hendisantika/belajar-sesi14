package id.autochem.hacktiv8.appsec.fx;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.09
 */
@Tag(name = "Integration (anti-SSRF)")
@RestController
@RequestMapping("/api/v1/integrations")
@RequiredArgsConstructor
public class IntegrationController {

    private final ExchangeRateService exchangeRateService;
    private final SafeUrlValidator urlValidator;

    @Operation(summary = "Impor kurs USD/IDR dari sumber tetap (client memilih kode, bukan URL)")
    @PostMapping("/fx/import")
    @PreAuthorize("hasAnyRole('ACCOUNTANT','ADMIN')")
    public ExchangeRateResponse importRate(@RequestParam String source) {
        return exchangeRateService.importUsdIdr(CurrentUser.get(), source);
    }

    @Operation(summary = "Validasi URL webhook partner: https, tanpa kredensial, bukan IP internal/metadata cloud")
    @PostMapping("/webhook/validate")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> validateWebhook(@Valid @RequestBody WebhookUrlRequest request) {
        URI uri = urlValidator.validate(request.url(), List.of());
        return Map.of("url", uri.toString(), "allowed", true);
    }
}
