package id.autochem.hacktiv8.appsec.journal;

import id.autochem.hacktiv8.appsec.account.Account;
import id.autochem.hacktiv8.appsec.account.AccountRepository;
import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.common.BusinessRuleException;
import id.autochem.hacktiv8.appsec.common.ResourceNotFoundException;
import id.autochem.hacktiv8.appsec.period.PeriodService;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.39
 */
/**
 * Semua operasi menerima CurrentUser dari token; companyId TIDAK pernah diambil dari request.
 * Data perusahaan lain diperlakukan seolah tidak ada (404) dan percobaannya dicatat di audit.
 */
@Service
@RequiredArgsConstructor
public class JournalService {

    private final JournalRepository journals;
    private final JournalSearchRepository searchRepository;
    private final AccountRepository accounts;
    private final PeriodService periodService;
    private final AuditService auditService;
    private final Clock clock;

    @Transactional(readOnly = true)
    public JournalResponse get(CurrentUser user, Long id) {
        return JournalResponse.from(load(user, id));
    }

    @Transactional(readOnly = true)
    public PageResponse<JournalSummary> search(CurrentUser user, JournalSearchCriteria criteria) {
        return searchRepository.search(user.companyId(), criteria);
    }

    @Transactional
    public JournalResponse create(CurrentUser user, CreateJournalRequest request) {
        periodService.requireOpen(user.companyId(), request.journalDate());

        // BOLA via referensi: accountId milik perusahaan lain juga harus ditolak
        Set<Long> accountIds = request.lines().stream().map(JournalLineRequest::accountId).collect(Collectors.toSet());
        Set<Long> owned = accounts.findByCompanyIdAndIdIn(user.companyId(), accountIds).stream()
                .filter(Account::isActive)
                .map(Account::getId)
                .collect(Collectors.toSet());
        if (!owned.containsAll(accountIds)) {
            throw new BusinessRuleException("Akun tidak valid untuk perusahaan ini");
        }

        Instant now = clock.instant();
        int year = request.journalDate().getYear();
        String journalNo = "JV-%d-%d-%04d".formatted(user.companyId(), year,
                journals.countByCompanyAndYear(user.companyId(), year) + 1);
        Journal journal = new Journal(user.companyId(), journalNo, request.journalDate(), request.description(),
                user.username(), now);
        request.lines().forEach(l -> journal.addLine(l.accountId(), l.debit(), l.credit(), l.memo()));
        journal.validateBalanced();
        journals.save(journal);
        auditService.record(user.username(), user.companyId(), "JOURNAL_CREATE", "JOURNAL", journalNo,
                AuditOutcome.SUCCESS, null);
        return JournalResponse.from(journal);
    }

    @Transactional
    public JournalResponse approve(CurrentUser user, Long id) {
        Journal journal = load(user, id);
        try {
            journal.approve(user.username(), clock.instant());
        } catch (BusinessRuleException e) {
            auditService.record(user.username(), user.companyId(), "JOURNAL_APPROVE", "JOURNAL",
                    journal.getJournalNo(), AuditOutcome.DENIED, e.getMessage());
            throw e;
        }
        auditService.record(user.username(), user.companyId(), "JOURNAL_APPROVE", "JOURNAL", journal.getJournalNo(),
                AuditOutcome.SUCCESS, null);
        return JournalResponse.from(journal);
    }

    @Transactional
    public JournalResponse post(CurrentUser user, Long id) {
        Journal journal = load(user, id);
        periodService.requireOpen(user.companyId(), journal.getJournalDate());
        journal.post(clock.instant());
        auditService.record(user.username(), user.companyId(), "JOURNAL_POST", "JOURNAL", journal.getJournalNo(),
                AuditOutcome.SUCCESS, null);
        return JournalResponse.from(journal);
    }

    private Journal load(CurrentUser user, Long id) {
        return journals.findByIdAndCompanyId(id, user.companyId()).orElseThrow(() -> {
            if (journals.existsById(id)) {
                // ID ada tapi milik tenant lain: indikasi percobaan BOLA -> audit, respons tetap 404
                auditService.record(user.username(), user.companyId(), "BOLA_ATTEMPT", "JOURNAL", id.toString(),
                        AuditOutcome.DENIED, "akses jurnal perusahaan lain");
            }
            return new ResourceNotFoundException("Jurnal");
        });
    }
}
