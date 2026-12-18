package id.autochem.hacktiv8.appsec.vendor;

import id.autochem.hacktiv8.appsec.crypto.DataMasking;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.53
 */
/** Response default SELALU masked; nilai penuh hanya lewat endpoint reveal yang diaudit. */
public record VendorResponse(Long id, String name, String npwpMasked, String bankName, String bankAccountMasked,
                             String createdBy, Instant createdAt) {

    static VendorResponse from(Vendor v) {
        return new VendorResponse(v.getId(), v.getName(), DataMasking.maskNpwp(v.getNpwp()), v.getBankName(),
                DataMasking.maskAccount(v.getBankAccount()), v.getCreatedBy(), v.getCreatedAt());
    }
}
