package id.autochem.hacktiv8.appsec.finding;

import org.junit.jupiter.api.Test;

import java.time.Instant;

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
 * Time: 15.45
 */
class SecurityFindingTest {

    private final Instant now = Instant.parse("2026-12-18T03:00:00Z");

    private SecurityFinding finding(Severity s, Likelihood l) {
        return new SecurityFinding("F-99", "t", "c", s, l, "e", "o", "r", now);
    }

    @Test
    void priorityIsSeverityTimesLikelihood() {
        assertThat(finding(Severity.CRITICAL, Likelihood.HIGH).priorityScore()).isEqualTo(12);
        assertThat(finding(Severity.HIGH, Likelihood.MEDIUM).priorityScore()).isEqualTo(6);
        assertThat(finding(Severity.LOW, Likelihood.LOW).priorityScore()).isEqualTo(1);
    }

    @Test
    void highOpenFindingBlocksReleaseUntilRetestWithEvidence() {
        SecurityFinding f = finding(Severity.HIGH, Likelihood.HIGH);
        assertThat(f.isReleaseBlocker()).isTrue();
        assertThatThrownBy(() -> f.changeStatus(FindingStatus.RETEST_OK, " ", now)).hasMessageContaining("evidence");
        f.changeStatus(FindingStatus.RETEST_OK, "SecurityRetestIT -> 404", now);
        assertThat(f.isReleaseBlocker()).isFalse();
    }

    @Test
    void criticalCannotBeAcceptedAsRisk() {
        SecurityFinding f = finding(Severity.CRITICAL, Likelihood.LOW);
        assertThatThrownBy(() -> f.changeStatus(FindingStatus.ACCEPTED_RISK, "biaya", now))
                .hasMessageContaining("CRITICAL");
    }
}
