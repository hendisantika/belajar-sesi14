package id.autochem.hacktiv8.appsec.journal;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.30
 */
public interface JournalRepository extends JpaRepository<Journal, Long> {

    /**
     * Kasus 1 (BOLA) - versi AMAN: kepemilikan dicek DI QUERY. Versi rentan: findById(id) lalu langsung dikembalikan.
     */
    Optional<Journal> findByIdAndCompanyId(Long id, Long companyId);

    @Query("select count(j) from Journal j where j.companyId = :companyId and year(j.journalDate) = :year")
    long countByCompanyAndYear(Long companyId, int year);
}
