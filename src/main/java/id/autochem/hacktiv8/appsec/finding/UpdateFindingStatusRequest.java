package id.autochem.hacktiv8.appsec.finding;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 15.19
 */
/** retestEvidence: bukti retest (RETEST_OK) atau justifikasi (ACCEPTED_RISK). */
public record UpdateFindingStatusRequest(@NotNull FindingStatus status, @Size(max = 1000) String retestEvidence) {
}
