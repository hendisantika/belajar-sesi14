package id.autochem.hacktiv8.appsec.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 13.05
 */
/**
 * Semua konfigurasi keamanan di satu tempat. Nilai rahasia (secret JWT, kunci enkripsi) HANYA datang dari
 * environment variable / Vault / Kubernetes Secret, tidak pernah ditulis di kode atau application.yml.
 */
@ConfigurationProperties(prefix = "app")
public record AppProperties(
        @DefaultValue Security security,
        @DefaultValue Crypto crypto,
        @DefaultValue Fx fx) {

    /**
     * @param jwtSecret          secret HMAC (min 32 byte). Kosong -> dibuat acak saat start (dev saja, token hilang saat restart)
     * @param issuer             klaim iss yang wajib cocok
     * @param audience           klaim aud yang wajib cocok (Spoofing: token service lain ditolak)
     * @param tokenTtl           umur access token, sengaja pendek
     * @param maxFailedAttempts  gagal login berturut-turut sebelum akun dikunci sementara
     * @param lockoutDuration    lama akun terkunci
     * @param loginRatePerMinute batas request login per IP per menit (gateway tetap lapisan utama)
     * @param corsAllowedOrigins origin frontend yang dipercaya, bukan "*"
     */
    public record Security(
            @DefaultValue("") String jwtSecret,
            @DefaultValue("accounting-appsec-service") String issuer,
            @DefaultValue("accounting-api") String audience,
            @DefaultValue("15m") Duration tokenTtl,
            @DefaultValue("5") int maxFailedAttempts,
            @DefaultValue("15m") Duration lockoutDuration,
            @DefaultValue("10") int loginRatePerMinute,
            @DefaultValue("http://localhost:3000") List<String> corsAllowedOrigins) {
    }

    /**
     * @param keys        "keyId:base64Key[,keyId:base64Key]" (AES-256). Lebih dari satu kunci = mendukung rotasi:
     *                    kunci lama tetap bisa decrypt, data baru memakai activeKeyId. Kosong -> kunci acak (dev saja)
     * @param activeKeyId   kunci yang dipakai untuk enkripsi baru
     * @param blindIndexKey kunci HMAC (base64) untuk blind index pencarian exact match kolom terenkripsi;
     *                      terpisah dari kunci enkripsi agar rotasi kunci AES tidak mengubah index
     */
    public record Crypto(
            @DefaultValue("") String keys,
            @DefaultValue("k1") String activeKeyId,
            @DefaultValue("") String blindIndexKey) {
    }

    /**
     * @param sources      kode sumber kurs -> URL tetap. Client hanya memilih kode, tidak pernah mengirim URL.
     * @param allowedHosts host yang boleh dipanggil server (allowlist egress)
     * @param timeout      connect &amp; read timeout panggilan keluar
     */
    public record Fx(
            @DefaultValue Map<String, String> sources,
            @DefaultValue List<String> allowedHosts,
            @DefaultValue("3s") Duration timeout) {
    }
}
