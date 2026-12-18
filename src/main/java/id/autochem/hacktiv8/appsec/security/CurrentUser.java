package id.autochem.hacktiv8.appsec.security;

import id.autochem.hacktiv8.appsec.user.Role;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.00
 */
/**
 * Identitas pemanggil diambil dari token yang SUDAH diverifikasi, tidak pernah dari body/query/header buatan client.
 * companyId inilah yang dipakai memfilter setiap query data finansial (anti-BOLA).
 */
public record CurrentUser(String username, Long companyId, Set<Role> roles) {

    public static final String CLAIM_COMPANY_ID = "company_id";
    public static final String CLAIM_ROLES = "roles";

    public static CurrentUser get() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            throw new AuthenticationCredentialsNotFoundException("Tidak ada autentikasi");
        }
        return fromJwt(jwt);
    }

    public static CurrentUser fromJwt(Jwt jwt) {
        Number companyId = jwt.getClaim(CLAIM_COMPANY_ID);
        List<String> roleNames = jwt.getClaimAsStringList(CLAIM_ROLES);
        Set<Role> roles = EnumSet.noneOf(Role.class);
        if (roleNames != null) {
            roleNames.forEach(r -> roles.add(Role.valueOf(r)));
        }
        return new CurrentUser(jwt.getSubject(), companyId == null ? null : companyId.longValue(), roles);
    }

    public boolean has(Role role) {
        return roles.contains(role);
    }
}
