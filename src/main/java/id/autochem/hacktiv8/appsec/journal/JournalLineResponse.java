package id.autochem.hacktiv8.appsec.journal;

import java.math.BigDecimal;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.33
 */
public record JournalLineResponse(Long accountId, BigDecimal debit, BigDecimal credit, String memo) {

    static JournalLineResponse from(JournalLine l) {
        return new JournalLineResponse(l.getAccountId(), l.getDebit(), l.getCredit(), l.getMemo());
    }
}
