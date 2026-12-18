package id.autochem.hacktiv8.appsec.fx;

import java.math.BigDecimal;
import java.time.LocalDate;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.06
 */
public record ExchangeRateResponse(String source, String base, String quote, BigDecimal rate, LocalDate rateDate) {
}
