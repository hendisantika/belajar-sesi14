package id.autochem.hacktiv8.appsec.account;

import id.autochem.hacktiv8.appsec.security.CurrentUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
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
 * Time: 14.19
 */
@Tag(name = "Chart of Accounts")
@RestController
@RequestMapping("/api/v1/accounts")
@RequiredArgsConstructor
public class AccountController {

    private final AccountRepository repository;

    @Operation(summary = "Daftar akun milik perusahaan pengguna (company dari token)")
    @GetMapping
    @PreAuthorize("hasAnyRole('ACCOUNTANT','APPROVER','AUDITOR','ADMIN')")
    public List<AccountResponse> list() {
        return repository.findByCompanyIdOrderByCode(CurrentUser.get().companyId()).stream()
                .map(AccountResponse::from)
                .toList();
    }
}
