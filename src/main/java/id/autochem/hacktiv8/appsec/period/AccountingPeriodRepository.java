package id.autochem.hacktiv8.appsec.period;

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
 * Time: 14.22
 */
public interface AccountingPeriodRepository extends JpaRepository<AccountingPeriod, Long> {

    Optional<AccountingPeriod> findByCompanyIdAndYearAndMonth(Long companyId, int year, int month);

    List<AccountingPeriod> findByCompanyIdOrderByYearDescMonthDesc(Long companyId);
}
