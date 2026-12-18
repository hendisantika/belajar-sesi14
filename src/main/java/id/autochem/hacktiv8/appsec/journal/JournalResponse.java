package id.autochem.hacktiv8.appsec.journal;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.34
 */
/** Response eksplisit: hanya field yang memang perlu dilihat client (tanpa version, companyId internal, dsb). */
public record JournalResponse(Long id, String journalNo, LocalDate journalDate, String description,
                              JournalStatus status, BigDecimal totalAmount, String createdBy, String approvedBy,
                              Instant approvedAt, Instant postedAt, List<JournalLineResponse> lines) {

    static JournalResponse from(Journal j) {
        return new JournalResponse(j.getId(), j.getJournalNo(), j.getJournalDate(), j.getDescription(),
                j.getStatus(), j.getTotalAmount(), j.getCreatedBy(), j.getApprovedBy(), j.getApprovedAt(),
                j.getPostedAt(), j.getLines().stream().map(JournalLineResponse::from).toList());
    }
}
