package id.autochem.hacktiv8.appsec.journal;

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
 * Time: 14.35
 */
public record JournalSummary(Long id, String journalNo, LocalDate journalDate, String description,
                             JournalStatus status, BigDecimal totalAmount, String createdBy) {
}
