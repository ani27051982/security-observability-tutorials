// HTTP: login, refresh (rotation), logout (deny-list), logout everywhere (version bump), /me.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RevocationController {
    private final TokenService service;
    private final RefreshTokens refresh;

    @Autowired
    public RevocationController() throws JOSEException {
        this(new TokenService(new Stores.DenyList(RevocationController::now, 30), new Stores.Versions(),
                RevocationController::now, 300, 30, true, true), new RefreshTokens(RevocationController::now, 14 * 86400));
    }

    RevocationController(TokenService service, RefreshTokens refresh) {
        this.service = service;
        this.refresh = refresh;
    }

    private static long now() {
        return System.currentTimeMillis() / 1000;
    }

    @ExceptionHandler({TokenService.Invalid.class, RefreshTokens.InvalidRefresh.class})
    ResponseEntity<Map<String, String>> unauthorized(Exception e) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", e.getMessage()));
    }

    private JWTClaimsSet checked(String auth) throws TokenService.Invalid {
        return service.verify(auth.replaceFirst("^Bearer ", ""));
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> body) throws JOSEException {
        String sub = body.get("sub");
        return Map.of("access_token", service.issue(sub), "refresh_token", refresh.issue(sub), "expires_in", service.accessTtl());
    }

    @PostMapping("/refresh")
    public Map<String, Object> refresh(@RequestBody Map<String, String> body) throws Exception {
        RefreshTokens.Rotated r = refresh.rotate(String.valueOf(body.get("refresh_token")));
        String access = service.issue(r.sub());
        refresh.check(r.refreshToken()); // logged out everywhere meanwhile? Then access has the new version already
        return Map.of("access_token", access, "refresh_token", r.refreshToken());
    }

    @GetMapping("/me")
    public Map<String, Object> me(@RequestHeader(value = "Authorization", defaultValue = "") String auth) throws Exception {
        JWTClaimsSet c = checked(auth);
        return Map.of("sub", c.getSubject(), "jti", c.getJWTID(), "ver", c.getClaim("ver"));
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(@RequestHeader(value = "Authorization", defaultValue = "") String auth,
                                      @RequestBody(required = false) Map<String, String> body) throws Exception {
        // Without its refresh token in the body, whoever holds a copy can still mint new access tokens.
        // It goes first: the access token has often expired by the time a user logs out.
        boolean ended = body != null && refresh.revoke(String.valueOf(body.get("refresh_token")));
        checked(auth);
        String jti = service.revoke(auth.replaceFirst("^Bearer ", "")).getJWTID();
        return Map.of("revoked_jti", jti, "refresh_revoked", ended);
    }

    @PostMapping("/logout-all")
    public Map<String, Object> logoutAll(@RequestHeader(value = "Authorization", defaultValue = "") String auth) throws Exception {
        JWTClaimsSet c = checked(auth);
        int families = refresh.revokeUser(c.getSubject()); // first: a refresh that sees the new version must fail
        return Map.of("version", service.revokeAll(c.getSubject()), "refresh_families", families);
    }
}
