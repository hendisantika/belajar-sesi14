package id.autochem.hacktiv8.appsec.vendor;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.51
 */
public interface VendorRepository extends JpaRepository<Vendor, Long> {

    Optional<Vendor> findByIdAndCompanyId(Long id, Long companyId);

    List<Vendor> findByCompanyIdOrderByName(Long companyId);

    /** Pencarian exact match NPWP lewat blind index (kolom npwp_enc tidak bisa di-query). */
    Optional<Vendor> findByCompanyIdAndNpwpHash(Long companyId, String npwpHash);

    boolean existsByCompanyIdAndNpwpHash(Long companyId, String npwpHash);
}
