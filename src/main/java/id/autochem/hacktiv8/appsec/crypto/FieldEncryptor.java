package id.autochem.hacktiv8.appsec.crypto;

import id.autochem.hacktiv8.appsec.config.AppProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.45
 */
/**
 * Kasus 4 (A02) - enkripsi kolom data RAHASIA dengan AES-256-GCM (authenticated encryption).
 * <ul>
 *   <li>Format ciphertext: {@code v1:<keyId>:<base64(iv || ciphertext+tag)>}; IV 96-bit acak per nilai.</li>
 *   <li>keyId ikut di ciphertext dan dipakai sebagai AAD -> rotasi kunci: data lama tetap terbaca dengan kunci lama,
 *       data baru memakai activeKeyId; re-encrypt bertahap.</li>
 *   <li>Kunci dari APP_CRYPTO_KEYS (diisi Vault Agent / KMS / Kubernetes Secret), tidak pernah di kode.</li>
 *   <li>Blind index HMAC-SHA256 untuk pencarian exact match (kolom terenkripsi tidak bisa di-LIKE).</li>
 * </ul>
 * Jangan membuat algoritma sendiri, jangan AES/ECB, jangan IV statis.
 */
@Slf4j
@Component
public class FieldEncryptor {

    private static final String PREFIX = "v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final Map<String, SecretKey> keys = new LinkedHashMap<>();
    private final String activeKeyId;
    private final SecretKey blindIndexKey;
    private final SecureRandom random = new SecureRandom();

    public FieldEncryptor(AppProperties properties) {
        AppProperties.Crypto crypto = properties.crypto();
        this.activeKeyId = crypto.activeKeyId();
        if (crypto.keys() == null || crypto.keys().isBlank()) {
            log.warn("APP_CRYPTO_KEYS kosong: memakai kunci AES acak sementara. Data terenkripsi TIDAK terbaca "
                    + "setelah restart. Wajib diisi dari Vault/KMS selain di lingkungan lokal.");
            keys.put(activeKeyId, new SecretKeySpec(randomBytes(32), "AES"));
        } else {
            for (String entry : crypto.keys().split(",")) {
                String[] parts = entry.trim().split(":", 2);
                if (parts.length != 2) {
                    throw new IllegalStateException("Format APP_CRYPTO_KEYS harus keyId:base64Key[,keyId:base64Key]");
                }
                byte[] raw = Base64.getDecoder().decode(parts[1].trim());
                if (raw.length != 32) {
                    throw new IllegalStateException("Kunci '" + parts[0] + "' harus 256-bit (32 byte)");
                }
                keys.put(parts[0].trim(), new SecretKeySpec(raw, "AES"));
            }
        }
        if (!keys.containsKey(activeKeyId)) {
            throw new IllegalStateException("activeKeyId '" + activeKeyId + "' tidak ada di APP_CRYPTO_KEYS");
        }
        byte[] indexKey = crypto.blindIndexKey() == null || crypto.blindIndexKey().isBlank()
                ? randomBytes(32) : Base64.getDecoder().decode(crypto.blindIndexKey().trim());
        this.blindIndexKey = new SecretKeySpec(indexKey, "HmacSHA256");
    }

    public String encrypt(String plaintext) {
        if (plaintext == null) {
            return null;
        }
        try {
            byte[] iv = randomBytes(IV_BYTES);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, keys.get(activeKeyId), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(activeKeyId.getBytes(StandardCharsets.UTF_8));
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] out = ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
            return PREFIX + ":" + activeKeyId + ":" + Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Enkripsi gagal", e);
        }
    }

    public String decrypt(String stored) {
        if (stored == null) {
            return null;
        }
        String[] parts = stored.split(":", 3);
        if (parts.length != 3 || !PREFIX.equals(parts[0])) {
            throw new IllegalStateException("Format ciphertext tidak dikenal");
        }
        SecretKey key = keys.get(parts[1]);
        if (key == null) {
            throw new IllegalStateException("Kunci '" + parts[1] + "' tidak tersedia (sudah dihapus dari rotasi?)");
        }
        try {
            byte[] in = Base64.getDecoder().decode(parts[2]);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, in, 0, IV_BYTES));
            cipher.updateAAD(parts[1].getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(in, IV_BYTES, in.length - IV_BYTES), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            // tag GCM tidak cocok = ciphertext diubah (Tampering) atau kunci salah
            throw new IllegalStateException("Dekripsi gagal: data rusak atau dimodifikasi", e);
        }
    }

    /** True jika nilai dienkripsi dengan kunci lama -> kandidat re-encrypt saat rotasi. */
    public boolean needsReEncryption(String stored) {
        return stored != null && !stored.startsWith(PREFIX + ":" + activeKeyId + ":");
    }

    /** HMAC-SHA256 dari nilai yang sudah dinormalisasi (hanya digit), deterministik untuk pencarian exact match. */
    public String blindIndex(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(blindIndexKey);
            String normalized = value.replaceAll("\\D", "");
            return HexFormat.of().formatHex(mac.doFinal(normalized.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Blind index gagal", e);
        }
    }

    private byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }
}
