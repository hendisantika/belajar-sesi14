package id.autochem.hacktiv8.appsec.finding;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.12
 */
public enum Severity {
    CRITICAL(4), HIGH(3), MEDIUM(2), LOW(1);

    private final int score;

    Severity(int score) {
        this.score = score;
    }

    public int score() {
        return score;
    }
}
