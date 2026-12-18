package id.autochem.hacktiv8.appsec.finding;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.18
 */
public record CreateFindingRequest(
        @NotBlank @Pattern(regexp = "F-\\d{2,3}", message = "format kode F-01") String code,
        @NotBlank @Size(max = 200) String title,
        @NotBlank @Size(max = 80) String category,
        @NotNull Severity severity,
        @NotNull Likelihood likelihood,
        @NotBlank @Size(max = 1000) String evidence,
        @NotBlank @Size(max = 60) String owner,
        @NotBlank @Size(max = 1000) String remediation) {
}
