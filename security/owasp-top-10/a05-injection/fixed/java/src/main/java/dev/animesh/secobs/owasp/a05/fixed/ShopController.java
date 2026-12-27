/*
 * The fixed endpoints: bind parameters, an argv with a validated host name, a constant SpEL template with the name
 * as a read-only variable, and an escaped LDAP lookup followed by a bind with the user's password.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.fixed;

import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.SearchResult;
import com.unboundid.ldap.sdk.SearchScope;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.expression.Expression;
import org.springframework.expression.common.TemplateParserContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

@RestController
public class ShopController {
    static final Logger LOG = LoggerFactory.getLogger("owasp_a05_fixed.security");
    static final Pattern HOSTNAME = Pattern.compile("^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            + "(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$");
    static final Expression GREETING = new SpelExpressionParser().parseExpression("Hello #{#name}!", new TemplateParserContext());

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
    public List<Map<String, Object>> products(@RequestParam String category) {
        return backends.jdbc.query("SELECT id, name, price_eur FROM products WHERE category = ?", (rs, i) ->
                Map.of("id", rs.getInt(1), "name", rs.getString(2), "price_eur", rs.getInt(3)), category);
    }

    @PostMapping("/api/login")
    public ResponseEntity<?> login(@RequestBody Login body) throws Exception {
        List<String> users = backends.jdbc.query("SELECT id, username FROM users WHERE username = ? AND password_hash = ?",
                (rs, i) -> rs.getString(2), body.username(), Backends.sha256(body.password()));
        return users.isEmpty() ? ResponseEntity.status(401).body(Map.of("detail", "bad credentials"))
                : ResponseEntity.ok(Map.of("user", users.get(0)));
    }

    @GetMapping("/api/tools/lookup")
    public ResponseEntity<?> lookup(@RequestParam String host) throws Exception {
        if (!HOSTNAME.matcher(host).matches()) {
            LOG.warn("{\"field\": \"host\", \"path\": \"/api/tools/lookup\", \"security_event\": \"injection_rejected\"}");
            return ResponseEntity.badRequest().body(Map.of("detail", "not a host name"));
        }
        return answer(run(10, "getent", "hosts", host)); // no shell: host is one argument
    }

    static ResponseEntity<?> answer(Optional<String> output) {
        return output.isPresent() ? ResponseEntity.ok(Map.of("output", output.get()))
                : ResponseEntity.status(504).body(Map.of("detail", "the lookup took too long"));
    }

    /** The program's output, or empty when it is still running after the limit; it never outlives this call. */
    static Optional<String> run(long seconds, String... argv) throws Exception {
        Process p = new ProcessBuilder(argv).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        FutureTask<byte[]> output = new FutureTask<>(() -> p.getInputStream().readAllBytes());
        Thread.startVirtualThread(output); // read while it runs: a full pipe would stop the program
        try {
            return Optional.of(new String(output.get(seconds, TimeUnit.SECONDS), StandardCharsets.UTF_8));
        } catch (TimeoutException e) {
            return Optional.empty();
        } finally {
            p.destroyForcibly();
        }
    }

    @PostMapping("/api/greeting")
    public Map<String, String> greeting(@RequestBody Greeting body) {
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        ctx.setVariable("name", HtmlUtils.htmlEscape(body.name()));
        return Map.of("message", String.valueOf(GREETING.getValue(ctx)));
    }

    @PostMapping("/api/ldap/login")
    public ResponseEntity<?> ldapLogin(@RequestBody Login body) throws Exception {
        try (LDAPConnection conn = backends.connect()) {
            SearchResult found = conn.search(Backends.BASE_DN, SearchScope.SUB,
                    Filter.createEqualityFilter("uid", body.username()), "uid"); // the value is encoded, never parsed
            if (found.getEntryCount() != 1 || body.password() == null || body.password().isEmpty()) {
                return ResponseEntity.status(401).body(Map.of("detail", "bad credentials"));
            }
            try (LDAPConnection user = backends.connect()) {
                user.bind(found.getSearchEntries().get(0).getDN(), body.password()); // the directory checks it
            } catch (LDAPException e) {
                return ResponseEntity.status(401).body(Map.of("detail", "bad credentials"));
            }
            return ResponseEntity.ok(Map.of("user", found.getSearchEntries().get(0).getAttributeValue("uid")));
        }
    }
}
