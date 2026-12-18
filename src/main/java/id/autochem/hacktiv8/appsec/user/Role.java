package id.autochem.hacktiv8.appsec.user;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 13.50
 */
/**
 * Role IAM dengan prinsip least privilege.
 * <ul>
 *   <li>ACCOUNTANT : membuat &amp; mengubah jurnal DRAFT, kelola vendor</li>
 *   <li>APPROVER   : menyetujui &amp; mem-posting jurnal (bukan jurnal buatannya sendiri)</li>
 *   <li>AUDITOR    : hanya baca jurnal &amp; laporan, data sensitif selalu masked</li>
 *   <li>ADMIN      : lock periode, reveal rekening vendor (tercatat di audit)</li>
 *   <li>SECURITY   : kelola security findings register</li>
 * </ul>
 */
public enum Role {
    ACCOUNTANT, APPROVER, AUDITOR, ADMIN, SECURITY
}
