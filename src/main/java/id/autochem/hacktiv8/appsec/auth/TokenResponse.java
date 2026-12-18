package id.autochem.hacktiv8.appsec.auth;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.07
 */
public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
}
