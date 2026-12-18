package id.autochem.hacktiv8.appsec.security;

import id.autochem.hacktiv8.appsec.config.AppProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.01
 */
/**
 * Secret HMAC untuk JWT dari APP_JWT_SECRET (Vault / Kubernetes Secret). Tidak ada default di kode.
 * Kosong -> kunci acak per proses (dev/test saja). Terlalu pendek -> aplikasi gagal start (fail fast).
 */
@Slf4j
@Component
public class JwtKeyProvider {

    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey key;

    public JwtKeyProvider(AppProperties properties) {
        String secret = properties.security().jwtSecret();
        byte[] bytes;
        if (secret == null || secret.isBlank()) {
            bytes = new byte[48];
            new SecureRandom().nextBytes(bytes);
            log.warn("APP_JWT_SECRET kosong: memakai secret acak sementara (token tidak valid setelah restart). "
                    + "WAJIB diisi dari Vault/Secret di lingkungan selain lokal.");
        } else {
            bytes = secret.getBytes(StandardCharsets.UTF_8);
            if (bytes.length < MIN_SECRET_BYTES) {
                throw new IllegalStateException("APP_JWT_SECRET minimal " + MIN_SECRET_BYTES + " byte untuk HS256");
            }
        }
        this.key = new SecretKeySpec(bytes, "HmacSHA256");
    }

    public SecretKey key() {
        return key;
    }
}
