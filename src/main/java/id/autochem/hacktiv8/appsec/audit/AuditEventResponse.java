package id.autochem.hacktiv8.appsec.audit;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.23
 */
public record AuditEventResponse(Long id, Instant occurredAt, String actor, String action, String targetType,
                                 String targetId, AuditOutcome outcome, String ipAddress, String detail) {

    static AuditEventResponse from(AuditEvent e) {
        return new AuditEventResponse(e.getId(), e.getOccurredAt(), e.getActor(), e.getAction(), e.getTargetType(),
                e.getTargetId(), e.getOutcome(), e.getIpAddress(), e.getDetail());
    }
}
