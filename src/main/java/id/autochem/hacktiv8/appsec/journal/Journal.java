package id.autochem.hacktiv8.appsec.journal;

import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.29
 */
/**
 * Aggregate jurnal. Status HANYA berubah lewat method domain (approve/post), tidak pernah dari input client
 * (Kasus 2 - mass assignment). Entity ini tidak pernah dipakai langsung sebagai request/response.
 */
@Entity
@Table(name = "journal")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Journal {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long companyId;

    private String journalNo;

    private LocalDate journalDate;

    private String description;

    @Enumerated(EnumType.STRING)
    private JournalStatus status;

    private BigDecimal totalAmount;

    private String createdBy;

    private Instant createdAt;

    private String approvedBy;

    private Instant approvedAt;

    private Instant postedAt;

    @Version
    private long version;

    @OneToMany(mappedBy = "journal", cascade = CascadeType.ALL, orphanRemoval = true)
    @OrderBy("id")
    private List<JournalLine> lines = new ArrayList<>();

    public Journal(Long companyId, String journalNo, LocalDate journalDate, String description, String createdBy,
                   Instant now) {
        this.companyId = companyId;
        this.journalNo = journalNo;
        this.journalDate = journalDate;
        this.description = description;
        this.createdBy = createdBy;
        this.createdAt = now;
        this.status = JournalStatus.DRAFT;
        this.totalAmount = BigDecimal.ZERO;
    }

    public void addLine(Long accountId, BigDecimal debit, BigDecimal credit, String memo) {
        lines.add(new JournalLine(this, accountId, debit, credit, memo));
    }

    /** Debit = kredit, minimal 2 baris; total disimpan untuk laporan. */
    public void validateBalanced() {
        BigDecimal debit = lines.stream().map(JournalLine::getDebit).reduce(BigDecimal.ZERO, BigDecimal::add);
        BigDecimal credit = lines.stream().map(JournalLine::getCredit).reduce(BigDecimal.ZERO, BigDecimal::add);
        if (lines.size() < 2 || debit.signum() <= 0 || debit.compareTo(credit) != 0) {
            throw new BusinessRuleException("Jurnal tidak seimbang: total debit harus sama dengan total kredit");
        }
        this.totalAmount = debit;
    }

    /** A04 / Sesi 10: segregation of duties, pembuat tidak boleh menyetujui jurnalnya sendiri. */
    public void approve(String approver, Instant now) {
        if (status != JournalStatus.DRAFT) {
            throw new BusinessRuleException("Hanya jurnal DRAFT yang bisa disetujui");
        }
        if (approver.equals(createdBy)) {
            throw new BusinessRuleException("Segregation of duties: penyetuju tidak boleh sama dengan pembuat jurnal");
        }
        status = JournalStatus.APPROVED;
        approvedBy = approver;
        approvedAt = now;
    }

    public void post(Instant now) {
        if (status != JournalStatus.APPROVED) {
            throw new BusinessRuleException("Hanya jurnal APPROVED yang bisa di-posting");
        }
        status = JournalStatus.POSTED;
        postedAt = now;
    }
}
