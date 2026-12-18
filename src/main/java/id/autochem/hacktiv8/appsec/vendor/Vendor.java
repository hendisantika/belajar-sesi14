package id.autochem.hacktiv8.appsec.vendor;

import id.autochem.hacktiv8.appsec.crypto.EncryptedStringConverter;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.50
 */
/** Vendor dengan NPWP &amp; rekening terenkripsi di database (kelas data RAHASIA). */
@Entity
@Table(name = "vendor")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Vendor {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long companyId;

    private String name;

    @Convert(converter = EncryptedStringConverter.class)
    @Column(name = "npwp_enc")
    private String npwp;

    private String npwpHash;

    private String bankName;

    @Convert(converter = EncryptedStringConverter.class)
    @Column(name = "bank_account_enc")
    private String bankAccount;

    private String bankAccountLast4;

    private String createdBy;

    private Instant createdAt;

    public Vendor(Long companyId, String name, String npwp, String npwpHash, String bankName, String bankAccount,
                  String bankAccountLast4, String createdBy, Instant createdAt) {
        this.companyId = companyId;
        this.name = name;
        this.npwp = npwp;
        this.npwpHash = npwpHash;
        this.bankName = bankName;
        this.bankAccount = bankAccount;
        this.bankAccountLast4 = bankAccountLast4;
        this.createdBy = createdBy;
        this.createdAt = createdAt;
    }

    /** A09: toString aman, tidak pernah mencetak NPWP/rekening walau entity ikut ter-log. */
    @Override
    public String toString() {
        return "Vendor{id=" + id + ", companyId=" + companyId + ", name='" + name + "', bankAccount=****"
                + bankAccountLast4 + "}";
    }
}
