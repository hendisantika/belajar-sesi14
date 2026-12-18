package id.autochem.hacktiv8.appsec.journal;

import java.time.LocalDate;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.37
 */
public record JournalSearchCriteria(String q, JournalStatus status, LocalDate from, LocalDate to,
                                    String sort, String direction, int page, int size) {
}
