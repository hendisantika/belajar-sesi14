package id.autochem.hacktiv8.appsec.reporting;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.58
 */
public record TrialBalanceReport(LocalDate from, LocalDate to, List<TrialBalanceLine> lines, BigDecimal totalDebit,
                                 BigDecimal totalCredit) {
}
