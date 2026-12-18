package id.autochem.hacktiv8.appsec.period;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.23
 */
public record PeriodResponse(int year, int month, PeriodStatus status, String lockedBy, Instant lockedAt) {

    static PeriodResponse from(AccountingPeriod p) {
        return new PeriodResponse(p.getYear(), p.getMonth(), p.getStatus(), p.getLockedBy(), p.getLockedAt());
    }
}
