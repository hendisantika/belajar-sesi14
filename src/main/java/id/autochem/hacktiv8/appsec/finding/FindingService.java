package id.autochem.hacktiv8.appsec.finding;

import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.common.ResourceNotFoundException;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Comparator;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.21
 */
@Service
@RequiredArgsConstructor
public class FindingService {

    private static final Comparator<SecurityFinding> BY_PRIORITY = Comparator
            .comparing((SecurityFinding f) -> f.getStatus().isClosed())
            .thenComparing(SecurityFinding::priorityScore, Comparator.reverseOrder())
            .thenComparing(SecurityFinding::getCode);

    private final SecurityFindingRepository repository;
    private final AuditService auditService;
    private final Clock clock;

    /** Urutan: yang masih terbuka dulu, lalu prioritas (severity x likelihood) tertinggi. */
    @Transactional(readOnly = true)
    public List<FindingResponse> list() {
        return repository.findAll().stream().sorted(BY_PRIORITY).map(FindingResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public FindingResponse get(String code) {
        return FindingResponse.from(load(code));
    }

    @Transactional
    public FindingResponse create(CurrentUser user, CreateFindingRequest r) {
        if (repository.existsByCode(r.code())) {
            throw new BusinessRuleException("Kode temuan " + r.code() + " sudah ada");
        }
        SecurityFinding finding = repository.save(new SecurityFinding(r.code(), r.title(), r.category(), r.severity(),
                r.likelihood(), r.evidence(), r.owner(), r.remediation(), clock.instant()));
        auditService.record(user.username(), user.companyId(), "FINDING_CREATE", "FINDING", r.code(),
                AuditOutcome.SUCCESS, r.severity() + " " + r.title());
        return FindingResponse.from(finding);
    }

    @Transactional
    public FindingResponse changeStatus(CurrentUser user, String code, UpdateFindingStatusRequest r) {
        SecurityFinding finding = load(code);
        FindingStatus previous = finding.getStatus();
        finding.changeStatus(r.status(), r.retestEvidence(), clock.instant());
        auditService.record(user.username(), user.companyId(), "FINDING_STATUS", "FINDING", code,
                AuditOutcome.SUCCESS, previous + " -> " + r.status());
        return FindingResponse.from(finding);
    }

    @Transactional(readOnly = true)
    public ReleaseGateResponse releaseGate() {
        List<String> blockers = repository.findAll().stream()
                .filter(SecurityFinding::isReleaseBlocker)
                .sorted(BY_PRIORITY)
                .map(f -> f.getCode() + " (" + f.getSeverity() + ", " + f.getStatus() + ")")
                .toList();
        return new ReleaseGateResponse(blockers.isEmpty(), blockers);
    }

    private SecurityFinding load(String code) {
        return repository.findByCode(code).orElseThrow(() -> new ResourceNotFoundException("Temuan"));
    }
}
