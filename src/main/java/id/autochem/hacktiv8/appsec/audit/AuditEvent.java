package id.autochem.hacktiv8.appsec.audit;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Immutable;

import java.time.Instant;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 13.54
 */
/** Audit trail append-only (DB menolak UPDATE/DELETE lewat trigger, entity juga @Immutable). */
@Entity
@Table(name = "audit_event")
@Immutable
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Instant occurredAt;

    private String actor;

    private Long companyId;

    private String action;

    private String targetType;

    private String targetId;

    @Enumerated(EnumType.STRING)
    private AuditOutcome outcome;

    private String ipAddress;

    private String detail;

    public AuditEvent(String actor, Long companyId, String action, String targetType, String targetId,
                      AuditOutcome outcome, String ipAddress, String detail) {
        this.occurredAt = Instant.now();
        this.actor = actor;
        this.companyId = companyId;
        this.action = action;
        this.targetType = targetType;
        this.targetId = targetId;
        this.outcome = outcome;
        this.ipAddress = ipAddress;
        this.detail = detail;
    }
}
