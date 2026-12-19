/*
 * The vulnerable endpoints: every interpreter receives a string the user helped write.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.vuln;

import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.SearchResult;
import com.unboundid.ldap.sdk.SearchScope;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.springframework.dao.DataAccessException;
import org.springframework.expression.common.TemplateParserContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ShopController {
    public record Login(String username, String password) {}

    public record Greeting(String name) {}

    private final Backends backends;

    public ShopController(Backends backends) {
        this.backends = backends;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/api/products")
    public ResponseEntity<?> products(@RequestParam String category) {
        String sql = "SELECT id, name, price_eur FROM products WHERE category = '" + category + "'"; // BUG
        try {
            List<Map<String, Object>> rows = backends.jdbc.query(sql, (rs, i) ->
                    Map.of("id", rs.getInt(1), "name", rs.getString(2), "price_eur", rs.getInt(3)));
            return ResponseEntity.ok(rows);
        } catch (DataAccessException e) {
            return ResponseEntity.status(500).body(Map.of("detail", "query failed: " + e.getMostSpecificCause().getMessage()));
        }
    }

    @PostMapping("/api/login")
    public ResponseEntity<?> login(@RequestBody Login body) throws Exception {
        String sql = "SELECT id, username FROM users WHERE username = '" + body.username() // BUG
                + "' AND password_hash = '" + Backends.sha256(body.password()) + "'";
        List<String> users = backends.jdbc.query(sql, (rs, i) -> rs.getString(2));
        return users.isEmpty() ? ResponseEntity.status(401).body(Map.of("detail", "bad credentials"))
                : ResponseEntity.ok(Map.of("user", users.get(0)));
    }

    @GetMapping("/api/tools/lookup")
    public Map<String, String> lookup(@RequestParam String host) throws Exception {
        Process p = new ProcessBuilder("sh", "-c", "getent hosts " + host).start(); // BUG: a shell
        p.waitFor(10, TimeUnit.SECONDS);
        return Map.of("output", new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    }

    @PostMapping("/api/greeting")
    public Map<String, String> greeting(@RequestBody Greeting body) {
        Object message = new SpelExpressionParser()
                .parseExpression("Hello " + body.name() + "!", new TemplateParserContext()) // BUG: user text is code
                .getValue(new StandardEvaluationContext());
        return Map.of("message", String.valueOf(message));
    }

    @PostMapping("/api/ldap/login")
    public ResponseEntity<?> ldapLogin(@RequestBody Login body) throws Exception {
        String filter = "(&(uid=" + body.username() + ")(userPassword=" + body.password() + "))"; // BUG
        try (LDAPConnection conn = backends.connect()) {
            SearchResult found = conn.search(Backends.BASE_DN, SearchScope.SUB, filter, "uid");
            if (found.getEntryCount() == 0) {
                return ResponseEntity.status(401).body(Map.of("detail", "bad credentials"));
            }
            return ResponseEntity.ok(Map.of("user", found.getSearchEntries().get(0).getAttributeValue("uid")));
        } catch (LDAPException e) {
            return ResponseEntity.badRequest().body(Map.of("detail", "bad filter"));
        }
    }
}
