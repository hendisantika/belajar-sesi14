package id.autochem.hacktiv8.appsec.finding;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.13
 */
/** Kemungkinan dieksploitasi (mudah dijangkau, butuh autentikasi atau tidak, ada exploit publik, ...). */
public enum Likelihood {
    HIGH(3), MEDIUM(2), LOW(1);

    private final int score;

    Likelihood(int score) {
        this.score = score;
    }

    public int score() {
        return score;
    }
}
