package id.autochem.hacktiv8.appsec.auth;

import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import id.autochem.hacktiv8.appsec.config.AppProperties;
import id.autochem.hacktiv8.appsec.security.TokenService;
import id.autochem.hacktiv8.appsec.user.AppUser;
import id.autochem.hacktiv8.appsec.user.AppUserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.09
 */
/**
 * Kasus 7 (A07) - Brute force &amp; credential stuffing:
 * pesan error seragam, lockout sementara setelah N gagal berturut-turut, setiap kegagalan diaudit,
 * dan waktu respons disamakan untuk username yang tidak ada (dummy BCrypt match).
 */
@Service
public class LoginService {

    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final AuditService auditService;
    private final AppProperties.Security props;
    private final Clock clock;
    private final String dummyHash;

    public LoginService(AppUserRepository users, PasswordEncoder passwordEncoder, TokenService tokenService,
                        AuditService auditService, AppProperties properties, Clock clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.auditService = auditService;
        this.props = properties.security();
        this.clock = clock;
        this.dummyHash = passwordEncoder.encode("dummy-password-untuk-menyamakan-waktu");
    }

    @Transactional(noRollbackFor = InvalidCredentialsException.class)
    public TokenResponse login(LoginRequest request) {
        Instant now = clock.instant();
        Optional<AppUser> found = users.findByUsername(request.username());
        if (found.isEmpty()) {
            passwordEncoder.matches(request.password(), dummyHash);
            auditService.record(request.username(), null, "LOGIN", "USER", null, AuditOutcome.FAILURE,
                    "username tidak dikenal");
            throw new InvalidCredentialsException();
        }
        AppUser user = found.get();
        if (!user.isEnabled() || user.isLocked(now)) {
            passwordEncoder.matches(request.password(), dummyHash);
            auditService.record(user.getUsername(), user.getCompanyId(), "LOGIN", "USER", user.getId().toString(),
                    AuditOutcome.DENIED, user.isEnabled() ? "akun terkunci sementara" : "akun nonaktif");
            throw new InvalidCredentialsException();
        }
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            boolean lockedNow = user.registerFailedLogin(props.maxFailedAttempts(), props.lockoutDuration(), now);
            auditService.record(user.getUsername(), user.getCompanyId(), "LOGIN", "USER", user.getId().toString(),
                    AuditOutcome.FAILURE, "password salah");
            if (lockedNow) {
                auditService.record(user.getUsername(), user.getCompanyId(), "ACCOUNT_LOCKED", "USER",
                        user.getId().toString(), AuditOutcome.DENIED,
                        "terkunci " + props.lockoutDuration().toMinutes() + " menit setelah "
                                + props.maxFailedAttempts() + " kali gagal");
            }
            throw new InvalidCredentialsException();
        }
        user.registerSuccessfulLogin(now);
        auditService.record(user.getUsername(), user.getCompanyId(), "LOGIN", "USER", user.getId().toString(),
                AuditOutcome.SUCCESS, null);
        TokenService.IssuedToken token = tokenService.issue(user);
        return new TokenResponse(token.value(), "Bearer", token.expiresInSeconds());
    }
}
