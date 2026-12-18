package id.autochem.hacktiv8.appsec.logging;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

import java.util.regex.Pattern;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.48
 */
/**
 * Kasus 9 (A09) - jaring pengaman terakhir: masking pola data sensitif di SEMUA pesan log
 * (dipasang di logback-spring.xml sebagai %maskedMsg). Kontrol utama tetap: jangan log data sensitif
 * dan toString() entity/DTO yang aman.
 * <p>
 * Remediasi temuan SAST F-07 (FindSecBugs CRLF_INJECTION_LOGS): netralisasi CR/LF dilakukan terpusat di sini,
 * berlaku untuk semua pemanggilan logger, bukan ditambal satu per satu.
 */
public class MaskingMessageConverter extends MessageConverter {

    private static final Pattern NPWP = Pattern.compile("\\b\\d{2}\\.\\d{3}\\.\\d{3}\\.\\d-\\d{3}\\.\\d{3}\\b");
    /** Rekening / NIK / NPWP tanpa format: 10-20 digit berturut-turut. */
    private static final Pattern LONG_NUMBER = Pattern.compile("\\b\\d{6,16}(\\d{4})\\b");
    private static final Pattern BEARER = Pattern.compile("(?i)(bearer\\s+)[A-Za-z0-9._~+/=-]+");
    /** CR/LF dari input user (username, alasan, URL, ...) dinetralkan agar tidak bisa memalsukan baris log baru. */
    private static final Pattern CRLF = Pattern.compile("[\\r\\n\\u2028\\u2029]");
    private static final Pattern SECRET_KV = Pattern.compile(
            "(?i)(\"?(?:password|passwd|secret|token|apikey|api_key)\"?\\s*[:=]\\s*\"?)[^\"\\s,}]+");

    @Override
    public String convert(ILoggingEvent event) {
        return mask(super.convert(event));
    }

    public static String mask(String message) {
        if (message == null || message.isEmpty()) {
            return message;
        }
        String m = CRLF.matcher(message).replaceAll("_");
        m = NPWP.matcher(m).replaceAll("**.***.***.*-***.***");
        m = LONG_NUMBER.matcher(m).replaceAll("******$1");
        m = BEARER.matcher(m).replaceAll("$1***");
        m = SECRET_KV.matcher(m).replaceAll("$1***");
        return m;
    }
}
