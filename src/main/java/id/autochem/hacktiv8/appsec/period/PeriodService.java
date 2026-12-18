package id.autochem.hacktiv8.appsec.period;

import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.common.ResourceNotFoundException;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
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
 * Time: 14.24
 */
@Service
@RequiredArgsConstructor
public class PeriodService {

    private final AccountingPeriodRepository repository;
    private final AuditService auditService;
    private final Clock clock;

    @Transactional(readOnly = true)
    public List<PeriodResponse> list(CurrentUser user) {
        return repository.findByCompanyIdOrderByYearDescMonthDesc(user.companyId()).stream()
                .map(PeriodResponse::from)
                .toList();
    }

    @Transactional
    public PeriodResponse lock(CurrentUser user, int year, int month) {
        AccountingPeriod period = repository.findByCompanyIdAndYearAndMonth(user.companyId(), year, month)
                .orElseThrow(() -> new ResourceNotFoundException("Periode"));
        period.lock(user.username(), clock.instant());
        auditService.record(user.username(), user.companyId(), "PERIOD_LOCK", "PERIOD", year + "-" + month,
                AuditOutcome.SUCCESS, null);
        return PeriodResponse.from(period);
    }

    /** Dipakai jurnal: transaksi hanya boleh di periode yang ada dan masih OPEN. */
    @Transactional(readOnly = true)
    public void requireOpen(Long companyId, LocalDate date) {
        AccountingPeriod period = repository
                .findByCompanyIdAndYearAndMonth(companyId, date.getYear(), date.getMonthValue())
                .orElseThrow(() -> new BusinessRuleException("Periode " + date.getYear() + "-" + date.getMonthValue()
                        + " belum dibuka"));
        if (!period.isOpen()) {
            throw new BusinessRuleException("Periode " + date.getYear() + "-" + date.getMonthValue()
                    + " sudah terkunci");
        }
    }
}
