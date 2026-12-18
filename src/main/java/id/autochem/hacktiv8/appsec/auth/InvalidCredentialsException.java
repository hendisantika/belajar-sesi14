package id.autochem.hacktiv8.appsec.auth;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.08
 */
/**
 * Satu pesan untuk semua kegagalan login (user tidak ada, password salah, akun terkunci/nonaktif)
 * agar penyerang tidak bisa mengenumerasi username yang valid.
 */
public class InvalidCredentialsException extends RuntimeException {

    public static final String MESSAGE = "Username atau password salah";

    public InvalidCredentialsException() {
        super(MESSAGE);
    }
}
