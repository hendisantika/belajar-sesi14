package id.autochem.hacktiv8.appsec.reporting;

import id.autochem.hacktiv8.appsec.common.InvalidParameterException;
import id.autochem.hacktiv8.appsec.security.CurrentUser;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.59
 */
/**
 * Least privilege di alur reporting:
 * <ul>
 *   <li>Query ke view v_posted_journal_line (hanya jurnal POSTED, tanpa PII) yang juga di-GRANT ke role DB reporting_ro.</li>
 *   <li>Transaksi read-only, discoping company_id dari token.</li>
 *   <li>API4: rentang maksimal 366 hari agar laporan berat tidak membanjiri DB; laporan lebih besar lewat job async/read replica.</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
public class ReportService {

    static final long MAX_RANGE_DAYS = 366;

    private final NamedParameterJdbcTemplate jdbc;

    @Transactional(readOnly = true)
    public TrialBalanceReport trialBalance(CurrentUser user, LocalDate from, LocalDate to) {
        if (from.isAfter(to)) {
            throw new InvalidParameterException("from harus sebelum atau sama dengan to");
        }
        if (ChronoUnit.DAYS.between(from, to) > MAX_RANGE_DAYS) {
            throw new InvalidParameterException("Rentang laporan maksimal " + MAX_RANGE_DAYS + " hari");
        }
        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("companyId", user.companyId())
                .addValue("from", from)
                .addValue("to", to);
        List<TrialBalanceLine> lines = jdbc.query("""
                SELECT account_code, account_name, account_type, SUM(debit) AS debit, SUM(credit) AS credit
                FROM v_posted_journal_line
                WHERE company_id = :companyId AND journal_date BETWEEN :from AND :to
                GROUP BY account_code, account_name, account_type
                ORDER BY account_code
                """, params, (rs, i) -> {
            BigDecimal debit = rs.getBigDecimal("debit");
            BigDecimal credit = rs.getBigDecimal("credit");
            return new TrialBalanceLine(rs.getString("account_code"), rs.getString("account_name"),
                    rs.getString("account_type"), debit, credit, debit.subtract(credit));
        });
        BigDecimal totalDebit = lines.stream().map(TrialBalanceLine::debit).reduce(BigDecimal.ZERO, BigDecimal::add);
        BigDecimal totalCredit = lines.stream().map(TrialBalanceLine::credit).reduce(BigDecimal.ZERO, BigDecimal::add);
        return new TrialBalanceReport(from, to, lines, totalDebit, totalCredit);
    }
}
