package id.autochem.hacktiv8.appsec.security;

import id.autochem.hacktiv8.appsec.audit.AuditOutcome;
import id.autochem.hacktiv8.appsec.audit.AuditService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.03
 */
/**
 * 401 / 403 dalam format ProblemDetail yang seragam. Setiap akses ditolak (403) dicatat di audit trail:
 * pola ini (mis. AUDITOR mencoba lock periode) adalah sinyal serangan Broken Function Level Authorization.
 */
@Component
@RequiredArgsConstructor
public class SecurityProblemHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final AuditService auditService;
    private final JsonMapper jsonMapper;

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        response.setHeader("WWW-Authenticate", "Bearer");
        write(response, HttpStatus.UNAUTHORIZED, "Autentikasi diperlukan atau token tidak valid");
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
            throws IOException {
        auditDenied(request.getMethod() + " " + request.getRequestURI());
        write(response, HttpStatus.FORBIDDEN, "Anda tidak memiliki akses ke operasi ini");
    }

    public void auditDenied(String target) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            CurrentUser user = CurrentUser.fromJwt(jwt);
            auditService.record(user.username(), user.companyId(), "ACCESS_DENIED", "ENDPOINT", null,
                    AuditOutcome.DENIED, target);
        }
    }

    /** Serialisasi lewat Jackson (escaping JSON benar), bukan concat string ke PrintWriter (temuan SAST XSS_SERVLET). */
    private void write(HttpServletResponse response, HttpStatus status, String detail) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        jsonMapper.writeValue(response.getOutputStream(), ProblemDetail.forStatusAndDetail(status, detail));
    }
}
