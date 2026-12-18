package id.autochem.hacktiv8.appsec.crypto;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.47
 */
/** Masking data sensitif untuk tampilan, laporan, log, dan data non-produksi. */
public final class DataMasking {

    private DataMasking() {
    }

    /** "1234567890" -> "******7890" (hanya 4 digit terakhir terlihat). */
    public static String maskAccount(String value) {
        if (value == null) {
            return null;
        }
        String digits = value.replaceAll("\\D", "");
        if (digits.length() <= 4) {
            return "****";
        }
        return "*".repeat(digits.length() - 4) + digits.substring(digits.length() - 4);
    }

    /** NPWP "01.234.567.8-901.000" -> "**.***.***.*-***.000": format tetap, digit selain 3 terakhir disamarkan. */
    public static String maskNpwp(String value) {
        if (value == null) {
            return null;
        }
        int digitsTotal = value.replaceAll("\\D", "").length();
        StringBuilder sb = new StringBuilder(value.length());
        int seen = 0;
        for (char ch : value.toCharArray()) {
            if (Character.isDigit(ch)) {
                seen++;
                sb.append(seen > digitsTotal - 3 ? ch : '*');
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    public static String last4(String value) {
        String digits = value.replaceAll("\\D", "");
        return digits.length() <= 4 ? digits : digits.substring(digits.length() - 4);
    }
}
