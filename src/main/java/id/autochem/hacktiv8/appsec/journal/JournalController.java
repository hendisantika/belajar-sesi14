package id.autochem.hacktiv8.appsec.journal;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDate;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.40
 */
@Tag(name = "Journal")
@RestController
@RequestMapping("/api/v1/journals")
@RequiredArgsConstructor
public class JournalController {

    private final JournalService service;

    @Operation(summary = "Cari jurnal (filter bind parameter, sort dari whitelist, size maks 100)")
    @GetMapping
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR')")
    public PageResponse<JournalSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) JournalStatus status,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate to,
            @RequestParam(defaultValue = "journalDate") String sort,
            @RequestParam(defaultValue = "desc") String direction,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(JournalSearchRepository.MAX_PAGE_SIZE) int size) {
        return service.search(CurrentUser.get(),
                new JournalSearchCriteria(q, status, from, to, sort, direction, page, size));
    }

    @Operation(summary = "Detail jurnal milik perusahaan pengguna (jurnal perusahaan lain -> 404)")
    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR')")
    public JournalResponse get(@PathVariable Long id) {
        return service.get(CurrentUser.get(), id);
    }

    @Operation(summary = "Buat jurnal DRAFT (ACCOUNTANT)")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('ACCOUNTANT')")
    public JournalResponse create(@Valid @RequestBody CreateJournalRequest request) {
        return service.create(CurrentUser.get(), request);
    }

    @Operation(summary = "Setujui jurnal (APPROVER, bukan pembuatnya)")
    @PostMapping("/{id}/approve")
    @PreAuthorize("hasRole('APPROVER')")
    public JournalResponse approve(@PathVariable Long id) {
        return service.approve(CurrentUser.get(), id);
    }

    @Operation(summary = "Posting jurnal APPROVED (APPROVER); setelah POSTED immutable")
    @PostMapping("/{id}/post")
    @PreAuthorize("hasRole('APPROVER')")
    public JournalResponse post(@PathVariable Long id) {
        return service.post(CurrentUser.get(), id);
    }
}
