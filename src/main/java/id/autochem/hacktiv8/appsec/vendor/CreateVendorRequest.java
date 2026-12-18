package id.autochem.hacktiv8.appsec.vendor;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.52
 */
public record CreateVendorRequest(
        @NotBlank @Size(max = 150) @Pattern(regexp = "[^\\p{Cntrl}<>]*", message = "mengandung karakter terlarang")
        String name,
        @NotBlank @Pattern(regexp = "\\d{2}\\.\\d{3}\\.\\d{3}\\.\\d-\\d{3}\\.\\d{3}|\\d{15,16}",
                message = "format NPWP tidak valid") String npwp,
        @NotBlank @Size(max = 60) @Pattern(regexp = "[A-Za-z0-9 .-]+", message = "nama bank tidak valid")
        String bankName,
        @NotBlank @Pattern(regexp = "\\d{6,20}", message = "nomor rekening 6-20 digit") String bankAccount) {

    /** A09: toString DTO tidak mencetak NPWP/rekening. */
    @Override
    public String toString() {
        return "CreateVendorRequest[name=" + name + ", npwp=***, bankName=" + bankName + ", bankAccount=***]";
    }
}
