package id.autochem.hacktiv8.appsec.finding;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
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
 * Time: 15.22
 */
/** Security Findings Register: ID, temuan, severity, evidence, owner, remediasi, status, retest. */
@Tag(name = "Security Findings Register")
@RestController
@RequestMapping("/api/v1/findings")
@RequiredArgsConstructor
public class FindingController {

    private final FindingService service;

    @Operation(summary = "Daftar temuan, terurut prioritas (severity x likelihood)")
    @GetMapping
    @PreAuthorize("hasAnyRole('SECURITY','ADMIN','AUDITOR')")
    public List<FindingResponse> list() {
        return service.list();
    }

    @Operation(summary = "Gate rilis: ditolak jika masih ada temuan HIGH/CRITICAL yang terbuka")
    @GetMapping("/release-gate")
    @PreAuthorize("hasAnyRole('SECURITY','ADMIN','AUDITOR')")
    public ReleaseGateResponse releaseGate() {
        return service.releaseGate();
    }

    @Operation(summary = "Detail temuan")
    @GetMapping("/{code}")
    @PreAuthorize("hasAnyRole('SECURITY','ADMIN','AUDITOR')")
    public FindingResponse get(@PathVariable String code) {
        return service.get(code);
    }

    @Operation(summary = "Catat temuan baru (SECURITY)")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('SECURITY')")
    public FindingResponse create(@Valid @RequestBody CreateFindingRequest request) {
        return service.create(CurrentUser.get(), request);
    }

    @Operation(summary = "Ubah status temuan; RETEST_OK wajib evidence (SECURITY)")
    @PatchMapping("/{code}/status")
    @PreAuthorize("hasRole('SECURITY')")
    public FindingResponse changeStatus(@PathVariable String code,
                                        @Valid @RequestBody UpdateFindingStatusRequest request) {
        return service.changeStatus(CurrentUser.get(), code, request);
    }
}
