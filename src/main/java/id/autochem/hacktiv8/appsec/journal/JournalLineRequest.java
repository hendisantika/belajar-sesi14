package id.autochem.hacktiv8.appsec.journal;

import jakarta.validation.constraints.*;

import java.math.BigDecimal;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.31
 */
public record JournalLineRequest(
        @NotNull @Positive Long accountId,
        @NotNull @DecimalMin("0.00") @Digits(integer = 17, fraction = 2) BigDecimal debit,
        @NotNull @DecimalMin("0.00") @Digits(integer = 17, fraction = 2) BigDecimal credit,
        @Size(max = 255) String memo) {
}
