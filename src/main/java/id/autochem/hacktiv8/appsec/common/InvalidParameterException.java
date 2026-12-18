package id.autochem.hacktiv8.appsec.common;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.42
 */
/**
 * Parameter request ditolak (mis. sort di luar whitelist) -> 400.
 * Sengaja bukan IllegalArgumentException: di dalam @Repository, IAE diterjemahkan Spring menjadi
 * InvalidDataAccessApiUsageException (500).
 */
public class InvalidParameterException extends RuntimeException {

    public InvalidParameterException(String message) {
        super(message);
    }
}
