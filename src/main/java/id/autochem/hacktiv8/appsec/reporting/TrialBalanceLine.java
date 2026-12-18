package id.autochem.hacktiv8.appsec.reporting;

import java.math.BigDecimal;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.57
 */
public record TrialBalanceLine(String accountCode, String accountName, String accountType, BigDecimal debit,
                               BigDecimal credit, BigDecimal balance) {
}
