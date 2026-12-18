package id.autochem.hacktiv8.appsec.finding;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.17
 */
public record FindingResponse(String code, String title, String category, Severity severity, Likelihood likelihood,
                              int priorityScore, boolean releaseBlocker, String evidence, String owner,
                              String remediation, FindingStatus status, String retestEvidence, Instant createdAt,
                              Instant updatedAt) {

    static FindingResponse from(SecurityFinding f) {
        return new FindingResponse(f.getCode(), f.getTitle(), f.getCategory(), f.getSeverity(), f.getLikelihood(),
                f.priorityScore(), f.isReleaseBlocker(), f.getEvidence(), f.getOwner(), f.getRemediation(),
                f.getStatus(), f.getRetestEvidence(), f.getCreatedAt(), f.getUpdatedAt());
    }
}
