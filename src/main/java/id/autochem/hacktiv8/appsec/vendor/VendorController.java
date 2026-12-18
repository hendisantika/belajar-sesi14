package id.autochem.hacktiv8.appsec.vendor;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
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
 * Time: 14.56
 */
@Tag(name = "Vendor")
@RestController
@RequestMapping("/api/v1/vendors")
@RequiredArgsConstructor
public class VendorController {

    private final VendorService service;

    @Operation(summary = "Daftarkan vendor (NPWP & rekening disimpan terenkripsi AES-GCM)")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('ACCOUNTANT')")
    public VendorResponse create(@Valid @RequestBody CreateVendorRequest request) {
        return service.create(CurrentUser.get(), request);
    }

    @Operation(summary = "Daftar vendor (NPWP & rekening masked)")
    @GetMapping
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR','ADMIN')")
    public List<VendorResponse> list() {
        return service.list(CurrentUser.get());
    }

    @Operation(summary = "Cari vendor berdasarkan NPWP (exact match via blind index)")
    @GetMapping("/search")
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR','ADMIN')")
    public VendorResponse searchByNpwp(@RequestParam @NotBlank @Size(max = 25) String npwp) {
        return service.findByNpwp(CurrentUser.get(), npwp);
    }

    @Operation(summary = "Tampilkan rekening penuh (APPROVER/ADMIN, wajib alasan, diaudit)")
    @GetMapping("/{id}/bank-account")
    @PreAuthorize("hasAnyRole('APPROVER','ADMIN')")
    public BankAccountRevealResponse revealBankAccount(
            @PathVariable Long id,
            @RequestParam @NotBlank @Size(min = 5, max = 200) @Pattern(regexp = "[^\\p{Cntrl}]*") String reason) {
        return service.revealBankAccount(CurrentUser.get(), id, reason);
    }
}
