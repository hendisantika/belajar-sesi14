package id.autochem.hacktiv8.appsec.journal;

import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.43
 */
class JournalTest {

    private final Instant now = Instant.parse("2026-12-18T03:00:00Z");

    private Journal balancedDraft() {
        Journal j = new Journal(1L, "JV-1", LocalDate.of(2026, 12, 5), "uji", "andi", now);
        j.addLine(1L, new BigDecimal("100"), BigDecimal.ZERO, null);
        j.addLine(4L, BigDecimal.ZERO, new BigDecimal("100"), null);
        j.validateBalanced();
        return j;
    }

    @Test
    void creatorCannotApproveOwnJournal() {
        Journal j = balancedDraft();
        assertThatThrownBy(() -> j.approve("andi", now)).hasMessageContaining("Segregation of duties");
        assertThat(j.getStatus()).isEqualTo(JournalStatus.DRAFT);
    }

    @Test
    void workflowDraftApprovedPosted() {
        Journal j = balancedDraft();
        assertThatThrownBy(() -> j.post(now)).isInstanceOf(BusinessRuleException.class);
        j.approve("sari", now);
        j.post(now);
        assertThat(j.getStatus()).isEqualTo(JournalStatus.POSTED);
        assertThat(j.getTotalAmount()).isEqualByComparingTo("100");
        assertThatThrownBy(() -> j.approve("dewi", now)).isInstanceOf(BusinessRuleException.class);
    }

    @Test
    void unbalancedRejected() {
        Journal j = new Journal(1L, "JV-2", LocalDate.of(2026, 12, 5), "uji", "andi", now);
        j.addLine(1L, new BigDecimal("100"), BigDecimal.ZERO, null);
        j.addLine(4L, BigDecimal.ZERO, new BigDecimal("99"), null);
        assertThatThrownBy(j::validateBalanced).hasMessageContaining("tidak seimbang");
    }

    @Test
    void likeWildcardsEscaped() {
        assertThat(JournalSearchRepository.escapeLike("50%_off\\")).isEqualTo("50\\%\\_off\\\\");
    }
}
