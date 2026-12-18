package id.autochem.hacktiv8.appsec.period;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.25
 */
/**
 * Kasus API5 (Broken Function Level Authorization): lock periode adalah fungsi administratif.
 * AUDITOR/ACCOUNTANT memanggil endpoint ini -> 403 dan tercatat ACCESS_DENIED di audit trail.
 */
@Tag(name = "Accounting Period")
@RestController
@RequestMapping("/api/v1/periods")
@RequiredArgsConstructor
public class PeriodController {

    private final PeriodService service;

    @Operation(summary = "Daftar periode akuntansi perusahaan pengguna")
    @GetMapping
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR','ADMIN')")
    public List<PeriodResponse> list() {
        return service.list(CurrentUser.get());
    }

    @Operation(summary = "Kunci periode (ADMIN saja)")
    @PostMapping("/{year}/{month}/lock")
    @PreAuthorize("hasRole('ADMIN')")
    public PeriodResponse lock(@PathVariable @Min(2000) @Max(2100) int year,
                               @PathVariable @Min(1) @Max(12) int month) {
        return service.lock(CurrentUser.get(), year, month);
    }
}
