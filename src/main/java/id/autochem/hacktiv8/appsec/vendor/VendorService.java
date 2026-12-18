package id.autochem.hacktiv8.appsec.vendor;

import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.common.ResourceNotFoundException;
import id.autochem.hacktiv8.appsec.crypto.DataMasking;
import id.autochem.hacktiv8.appsec.crypto.FieldEncryptor;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.55
 */
@Service
@RequiredArgsConstructor
public class VendorService {

    private final VendorRepository repository;
    private final FieldEncryptor encryptor;
    private final AuditService auditService;
    private final Clock clock;

    @Transactional
    public VendorResponse create(CurrentUser user, CreateVendorRequest request) {
        String npwpHash = encryptor.blindIndex(request.npwp());
        if (repository.existsByCompanyIdAndNpwpHash(user.companyId(), npwpHash)) {
            throw new BusinessRuleException("Vendor dengan NPWP ini sudah terdaftar");
        }
        Vendor vendor = repository.save(new Vendor(user.companyId(), request.name().trim(), request.npwp(), npwpHash,
                request.bankName().trim(), request.bankAccount(), DataMasking.last4(request.bankAccount()),
                user.username(), clock.instant()));
        auditService.record(user.username(), user.companyId(), "VENDOR_CREATE", "VENDOR", vendor.getId().toString(),
                AuditOutcome.SUCCESS, null);
        return VendorResponse.from(vendor);
    }

    @Transactional(readOnly = true)
    public List<VendorResponse> list(CurrentUser user) {
        return repository.findByCompanyIdOrderByName(user.companyId()).stream().map(VendorResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public VendorResponse findByNpwp(CurrentUser user, String npwp) {
        return repository.findByCompanyIdAndNpwpHash(user.companyId(), encryptor.blindIndex(npwp))
                .map(VendorResponse::from)
                .orElseThrow(() -> new ResourceNotFoundException("Vendor"));
    }

    /** Akses nilai penuh rekening: role terbatas + alasan wajib + tercatat di audit (siapa, kapan, kenapa). */
    @Transactional(readOnly = true)
    public BankAccountRevealResponse revealBankAccount(CurrentUser user, Long id, String reason) {
        Vendor vendor = repository.findByIdAndCompanyId(id, user.companyId())
                .orElseThrow(() -> new ResourceNotFoundException("Vendor"));
        auditService.record(user.username(), user.companyId(), "PII_REVEAL", "VENDOR", id.toString(),
                AuditOutcome.SUCCESS, "bank_account; alasan: " + reason);
        return new BankAccountRevealResponse(vendor.getId(), vendor.getBankName(), vendor.getBankAccount());
    }
}
