package id.autochem.hacktiv8.appsec.account;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.17
 */
/** Tidak ada method "findAll" tanpa companyId yang dipakai controller: setiap query discoping ke tenant. */
public interface AccountRepository extends JpaRepository<Account, Long> {

    List<Account> findByCompanyIdOrderByCode(Long companyId);

    List<Account> findByCompanyIdAndIdIn(Long companyId, Collection<Long> ids);
}
