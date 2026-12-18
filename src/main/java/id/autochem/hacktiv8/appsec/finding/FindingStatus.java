package id.autochem.hacktiv8.appsec.finding;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.14
 */
public enum FindingStatus {
    OPEN, IN_PROGRESS, RETEST_OK, ACCEPTED_RISK;

    public boolean isClosed() {
        return this == RETEST_OK || this == ACCEPTED_RISK;
    }
}
