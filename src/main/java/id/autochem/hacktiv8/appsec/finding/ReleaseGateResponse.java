package id.autochem.hacktiv8.appsec.finding;

import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.20
 */
public record ReleaseGateResponse(boolean releaseAllowed, List<String> blockers) {
}
