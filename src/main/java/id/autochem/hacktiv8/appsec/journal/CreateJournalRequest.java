package id.autochem.hacktiv8.appsec.journal;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;
import java.util.List;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.32
 */
/**
 * Kasus 2 - versi AMAN: DTO hanya berisi field yang boleh diisi client.
 * Tidak ada status, companyId, createdBy, approvedBy: semua ditentukan server/domain.
 * Field lain di JSON ditolak 400 (spring.jackson.deserialization.fail-on-unknown-properties=true).
 */
public record CreateJournalRequest(
        @NotNull LocalDate journalDate,
        @NotBlank @Size(max = 255) @Pattern(regexp = "[^\\p{Cntrl}<>]*", message = "mengandung karakter terlarang")
        String description,
        @NotNull @Size(min = 2, max = 100) List<@Valid @NotNull JournalLineRequest> lines) {
}
