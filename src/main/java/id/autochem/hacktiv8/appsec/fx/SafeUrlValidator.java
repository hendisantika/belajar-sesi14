package id.autochem.hacktiv8.appsec.fx;

import id.autochem.hacktiv8.appsec.common.InvalidParameterException;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Collection;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.05
 */
/**
 * Kasus 10 (A10 / API7 SSRF): validasi URL sebelum server melakukan request keluar.
 * <ul>
 *   <li>Hanya https, tanpa userinfo (user:pass@host), port default 443.</li>
 *   <li>Opsional allowlist host (impor kurs); tanpa allowlist (webhook partner) tetap wajib IP publik.</li>
 *   <li>SEMUA alamat hasil resolusi DNS dicek: loopback, private (10/8, 172.16/12, 192.168/16), link-local
 *       (169.254.169.254 = metadata cloud / kredensial IAM), CGNAT 100.64/10, IPv6 ULA/link-local, multicast.</li>
 *   <li>Redirect dimatikan di HTTP client agar tidak bisa dibelokkan ke alamat internal setelah validasi.</li>
 * </ul>
 * Kontrol jaringan tetap diperlukan: blok egress ke IP internal lewat NetworkPolicy / firewall.
 */
@Component
public class SafeUrlValidator {

    public URI validate(String rawUrl, Collection<String> allowedHosts) {
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new InvalidParameterException("URL tidak valid");
        }
        if (!"https".equals(uri.getScheme())) { // exact match: "HTTPS"/variasi Unicode ditolak
            throw new InvalidParameterException("Hanya URL https yang diizinkan");
        }
        if (uri.getRawUserInfo() != null) {
            throw new InvalidParameterException("URL tidak boleh berisi kredensial");
        }
        if (uri.getPort() != -1 && uri.getPort() != 443) {
            throw new InvalidParameterException("Port tidak diizinkan");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new InvalidParameterException("Host URL tidak valid");
        }
        // exact match dengan allowlist (ditulis lowercase di konfigurasi); host lain/variasi kapital ditolak
        if (allowedHosts != null && !allowedHosts.isEmpty() && !allowedHosts.contains(host)) {
            throw new InvalidParameterException("Host tidak ada di allowlist");
        }
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new InvalidParameterException("Host tidak dapat di-resolve");
        }
        for (InetAddress address : addresses) {
            if (isInternal(address)) {
                throw new InvalidParameterException("URL mengarah ke alamat internal yang diblokir");
            }
        }
        return uri;
    }

    static boolean isInternal(InetAddress a) {
        if (a.isLoopbackAddress() || a.isAnyLocalAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress()
                || a.isMulticastAddress()) {
            return true;
        }
        byte[] b = a.getAddress();
        if (b.length == 4) {
            int first = b[0] & 0xff;
            int second = b[1] & 0xff;
            return first == 0                                   // 0.0.0.0/8
                    || (first == 100 && second >= 64 && second <= 127) // CGNAT 100.64.0.0/10
                    || (first == 192 && second == 0 && (b[2] & 0xff) == 0) // 192.0.0.0/24
                    || first >= 240;                            // reserved / broadcast
        }
        if (a instanceof Inet6Address) {
            int first = b[0] & 0xff;
            boolean uniqueLocal = (first & 0xfe) == 0xfc;       // fc00::/7
            boolean ipv4Mapped = isIpv4Mapped(b);
            if (ipv4Mapped) {
                try {
                    return isInternal(InetAddress.getByAddress(new byte[]{b[12], b[13], b[14], b[15]}));
                } catch (UnknownHostException e) {
                    return true;
                }
            }
            return uniqueLocal;
        }
        return false;
    }

    private static boolean isIpv4Mapped(byte[] b) {
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff;
    }
}
