package id.autochem.hacktiv8.appsec.audit;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.24
 */
/** Audit trail perusahaan pengguna (read-only) untuk review Repudiation &amp; investigasi insiden. */
@Tag(name = "Audit Trail")
@RestController
@RequestMapping("/api/v1/audit-events")
@RequiredArgsConstructor
public class AuditEventController {

    private final AuditEventRepository repository;

    @Operation(summary = "Event audit terbaru perusahaan pengguna")
    @GetMapping
    @PreAuthorize("hasAnyRole('AUDITOR','ADMIN','SECURITY')")
    @Transactional(readOnly = true)
    public List<AuditEventResponse> list(@RequestParam(defaultValue = "0") @Min(0) int page,
                                         @RequestParam(defaultValue = "50") @Min(1) @Max(100) int size) {
        return repository.findByCompanyIdOrderByIdDesc(CurrentUser.get().companyId(), PageRequest.of(page, size))
                .map(AuditEventResponse::from)
                .getContent();
    }
}
