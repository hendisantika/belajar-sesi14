package id.autochem.hacktiv8.appsec.journal;

import id.autochem.hacktiv8.appsec.common.InvalidParameterException;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Map;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.38
 */
/**
 * Kasus 3 (A03 SQL Injection) - versi AMAN untuk query dinamis.
 * <pre>
 * RENTAN : "... WHERE description LIKE '%" + q + "%' ORDER BY " + sort
 * AMAN   : nilai filter selalu bind parameter (:q, :companyId, ...);
 *          nama kolom &amp; arah sort TIDAK bisa di-bind, jadi dipetakan dari whitelist.
 * </pre>
 */
@Repository
@RequiredArgsConstructor
public class JournalSearchRepository {

    /** Nama field API -> kolom DB. Apa pun di luar daftar ini ditolak 400. */
    static final Map<String, String> SORTABLE_COLUMNS = Map.of(
            "journalDate", "journal_date",
            "journalNo", "journal_no",
            "totalAmount", "total_amount",
            "status", "status",
            "createdAt", "created_at");

    /** Exact match (tanpa toUpperCase/equalsIgnoreCase yang rawan transformasi Unicode). */
    static final Map<String, String> SORT_DIRECTIONS = Map.of("asc", "ASC", "ASC", "ASC", "desc", "DESC", "DESC", "DESC");

    public static final int MAX_PAGE_SIZE = 100;

    private final NamedParameterJdbcTemplate jdbc;

    public PageResponse<JournalSummary> search(Long companyId, JournalSearchCriteria c) {
        String column = SORTABLE_COLUMNS.get(c.sort() == null ? "journalDate" : c.sort());
        if (column == null) {
            throw new InvalidParameterException("Parameter sort tidak diizinkan. Pilihan: " + SORTABLE_COLUMNS.keySet());
        }
        String direction = SORT_DIRECTIONS.get(c.direction() == null ? "desc" : c.direction());
        if (direction == null) {
            throw new InvalidParameterException("Parameter direction harus asc atau desc");
        }
        if (c.page() < 0 || c.size() < 1 || c.size() > MAX_PAGE_SIZE) {
            throw new InvalidParameterException("page >= 0 dan size 1.." + MAX_PAGE_SIZE);
        }

        // company_id dari token SELALU jadi filter pertama (anti-BOLA juga berlaku di pencarian)
        StringBuilder where = new StringBuilder(" WHERE company_id = :companyId");
        MapSqlParameterSource params = new MapSqlParameterSource("companyId", companyId);
        if (c.status() != null) {
            where.append(" AND status = :status");
            params.addValue("status", c.status().name());
        }
        if (c.from() != null) {
            where.append(" AND journal_date >= :from");
            params.addValue("from", c.from());
        }
        if (c.to() != null) {
            where.append(" AND journal_date <= :to");
            params.addValue("to", c.to());
        }
        if (c.q() != null && !c.q().isBlank()) {
            where.append(" AND (description ILIKE :q ESCAPE '\\' OR journal_no ILIKE :q ESCAPE '\\')");
            params.addValue("q", "%" + escapeLike(c.q().trim()) + "%");
        }

        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM journal" + where, params, Long.class);
        params.addValue("limit", c.size()).addValue("offset", (long) c.page() * c.size());
        String sql = "SELECT id, journal_no, journal_date, description, status, total_amount, created_by FROM journal"
                + where + " ORDER BY " + column + " " + direction + ", id " + direction
                + " LIMIT :limit OFFSET :offset";
        List<JournalSummary> rows = jdbc.query(sql, params, (rs, i) -> new JournalSummary(
                rs.getLong("id"),
                rs.getString("journal_no"),
                rs.getObject("journal_date", java.time.LocalDate.class),
                rs.getString("description"),
                JournalStatus.valueOf(rs.getString("status")),
                rs.getBigDecimal("total_amount"),
                rs.getString("created_by")));
        return new PageResponse<>(rows, c.page(), c.size(), total == null ? 0 : total);
    }

    /** % dan _ dari user diperlakukan sebagai karakter biasa, bukan wildcard. */
    static String escapeLike(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
