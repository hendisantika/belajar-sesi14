package id.autochem.hacktiv8.appsec.journal;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.math.BigDecimal;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.28
 */
@Entity
@Table(name = "journal_line")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class JournalLine {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "journal_id")
    private Journal journal;

    private Long accountId;

    private BigDecimal debit;

    private BigDecimal credit;

    private String memo;

    JournalLine(Journal journal, Long accountId, BigDecimal debit, BigDecimal credit, String memo) {
        this.journal = journal;
        this.accountId = accountId;
        this.debit = debit;
        this.credit = credit;
        this.memo = memo;
    }
}
