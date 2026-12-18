package id.autochem.hacktiv8.appsec.finding;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.16
 */
public interface SecurityFindingRepository extends JpaRepository<SecurityFinding, Long> {

    Optional<SecurityFinding> findByCode(String code);

    boolean existsByCode(String code);
}
