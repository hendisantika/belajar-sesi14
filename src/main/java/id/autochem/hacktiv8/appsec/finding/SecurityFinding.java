package id.autochem.hacktiv8.appsec.finding;

import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.15
 */
@Entity
@Table(name = "security_finding")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SecurityFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String code;

    private String title;

    private String category;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    private Likelihood likelihood;

    private String evidence;

    private String owner;

    private String remediation;

    @Enumerated(EnumType.STRING)
    private FindingStatus status;

    private String retestEvidence;

    private Instant createdAt;

    private Instant updatedAt;

    public SecurityFinding(String code, String title, String category, Severity severity, Likelihood likelihood,
                           String evidence, String owner, String remediation, Instant now) {
        this.code = code;
        this.title = title;
        this.category = category;
        this.severity = severity;
        this.likelihood = likelihood;
        this.evidence = evidence;
        this.owner = owner;
        this.remediation = remediation;
        this.status = FindingStatus.OPEN;
        this.createdAt = now;
        this.updatedAt = now;
    }

    /** Prioritas = severity x kemungkinan dieksploitasi (1..12). */
    public int priorityScore() {
        return severity.score() * likelihood.score();
    }

    /** Temuan HIGH/CRITICAL yang belum ditutup memblokir rilis. */
    public boolean isReleaseBlocker() {
        return (severity == Severity.HIGH || severity == Severity.CRITICAL) && !status.isClosed();
    }

    public void changeStatus(FindingStatus newStatus, String evidenceOrJustification, Instant now) {
        boolean noNote = evidenceOrJustification == null || evidenceOrJustification.isBlank();
        if (newStatus == FindingStatus.RETEST_OK && noNote) {
            throw new BusinessRuleException("Status RETEST_OK wajib menyertakan evidence retest yang dapat direview");
        }
        if (newStatus == FindingStatus.ACCEPTED_RISK) {
            if (noNote) {
                throw new BusinessRuleException("ACCEPTED_RISK wajib menyertakan justifikasi");
            }
            if (severity == Severity.CRITICAL) {
                throw new BusinessRuleException("Temuan CRITICAL tidak boleh diterima sebagai risiko, wajib diperbaiki");
            }
        }
        this.status = newStatus;
        if (!noNote) {
            this.retestEvidence = evidenceOrJustification;
        }
        this.updatedAt = now;
    }
}
