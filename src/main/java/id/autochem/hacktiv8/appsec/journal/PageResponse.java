package id.autochem.hacktiv8.appsec.journal;

import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.36
 */
public record PageResponse<T>(List<T> content, int page, int size, long totalElements) {
}
