package id.autochem.hacktiv8.appsec.audit;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 13.56
 */
/**
 * Mencatat event keamanan ke tabel audit_event (append-only) dan logger SECURITY_AUDIT (diteruskan ke SIEM).
 * REQUIRES_NEW: event tetap tersimpan walaupun transaksi bisnis pemanggil di-rollback (mis. login gagal).
 */
@Service
@RequiredArgsConstructor
public class AuditService {

    private static final Logger SECURITY_AUDIT = LoggerFactory.getLogger("SECURITY_AUDIT");

    private final AuditEventRepository repository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String actor, Long companyId, String action, String targetType, String targetId,
                       AuditOutcome outcome, String detail) {
        String ip = clientIp();
        String safeDetail = detail == null ? null : truncate(detail.replaceAll("[\\r\\n]", " "), 500);
        repository.save(new AuditEvent(truncate(actor, 60), companyId, action, targetType, targetId, outcome, ip,
                safeDetail));
        SECURITY_AUDIT.info("action={} outcome={} actor={} company={} target={}:{} ip={}",
                action, outcome, actor, companyId, targetType, targetId, ip);
    }

    private static String clientIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            HttpServletRequest request = attrs.getRequest();
            return request.getRemoteAddr();
        }
        return null;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
