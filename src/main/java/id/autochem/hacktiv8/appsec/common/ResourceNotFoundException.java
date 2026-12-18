package id.autochem.hacktiv8.appsec.common;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 13.57
 */
/**
 * Dipakai juga untuk data milik perusahaan lain: respons 404 (bukan 403) agar penyerang tidak bisa
 * membedakan "ID ada tapi bukan milikmu" dengan "ID tidak ada" (mencegah enumerasi ID).
 */
public class ResourceNotFoundException extends RuntimeException {

    public ResourceNotFoundException(String resource) {
        super(resource + " tidak ditemukan");
    }
}
