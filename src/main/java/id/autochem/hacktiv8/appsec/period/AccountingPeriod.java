package id.autochem.hacktiv8.appsec.period;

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
 * Time: 14.21
 */
@Entity
@Table(name = "accounting_period")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AccountingPeriod {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long companyId;

    private int year;

    private int month;

    @Enumerated(EnumType.STRING)
    private PeriodStatus status;

    private String lockedBy;

    private Instant lockedAt;

    public void lock(String actor, Instant now) {
        if (status == PeriodStatus.LOCKED) {
            throw new BusinessRuleException("Periode " + year + "-" + month + " sudah terkunci");
        }
        status = PeriodStatus.LOCKED;
        lockedBy = actor;
        lockedAt = now;
    }

    public boolean isOpen() {
        return status == PeriodStatus.OPEN;
    }
}
