/*
 * The fixed endpoints: owner check with a uniform 404, a path that must stay inside the folder,
 * admin-only routes, and a binder that only accepts displayName.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.Principal;
import java.util.Comparator;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.beans.MutablePropertyValues;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.DataBinder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    static final Set<String> EDITABLE = Set.of("displayName");
    private final Store store;

    public ApiController(Store store) {
        this.store = store;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/api/invoices/{id}")
    public ResponseEntity<?> invoice(@PathVariable int id, Principal me, HttpServletRequest req) {
        Store.Invoice found = store.invoices.get(id);
        boolean admin = "ADMIN".equals(store.users.get(me.getName()).getRole());
        if (found == null || (!found.owner().equals(me.getName()) && !admin)) {
            if (found != null) {
                SecurityEvents.record("access_denied", me.getName(), req.getMethod(), req.getRequestURI(),
                        Map.of("reason", "not_owner", "invoice", id));
            }
            return ResponseEntity.notFound().build(); // the same answer either way: no enumeration oracle
        }
        return ResponseEntity.ok(found);
    }

    /** The file inside root, or empty when the name resolves anywhere else (.., absolute, symlink). */
    static Optional<Path> safePath(Path root, String name) {
        try {
            Path base = root.toRealPath();
            Path target = base.resolve(name).normalize();
            if (Files.exists(target)) {
                target = target.toRealPath();
            }
            return target.startsWith(base) && !target.equals(base) ? Optional.of(target) : Optional.empty();
        } catch (InvalidPathException | IOException e) {
            return Optional.empty();
        }
    }

    @GetMapping("/api/files")
    public ResponseEntity<?> file(@RequestParam String name, Principal me, HttpServletRequest req) throws IOException {
        Optional<Path> path = safePath(store.docs, name);
        if (path.isEmpty()) {
            SecurityEvents.record("path_traversal", me.getName(), req.getMethod(), req.getRequestURI(), Map.of("name", name));
            return ResponseEntity.badRequest().body(Map.of("detail", "invalid file name"));
        }
        if (!Files.isRegularFile(path.get())) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(Map.of("name", name, "content", Files.readString(path.get())));
    }

    @GetMapping("/admin/report")
    public Map<String, Object> report() {
        return Map.of("users", store.users.values().stream().sorted(Comparator.comparing(Store.User::getName))
                        .map(u -> Map.of("name", u.getName(), "role", u.getRole().toLowerCase())).toList(),
                "revenue_eur", store.invoices.values().stream().mapToInt(Store.Invoice::amount_eur).sum());
    }

    @DeleteMapping("/api/users/{name}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> delete(@PathVariable String name, Principal me) {
        if (store.users.remove(name) == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(Map.of("deleted", name, "by", me.getName()));
    }

    @GetMapping("/api/me")
    public Map<String, String> me(Principal me) {
        return store.users.get(me.getName()).view();
    }

    @PatchMapping("/api/me")
    public ResponseEntity<?> updateMe(@RequestBody Map<String, String> body, Principal me, HttpServletRequest req) {
        Set<String> refused = new TreeSet<>(body.keySet());
        refused.removeAll(EDITABLE);
        if (!refused.isEmpty()) { // all or nothing: a refused field means nothing is written
            SecurityEvents.record("mass_assignment", me.getName(), req.getMethod(), req.getRequestURI(),
                    Map.of("reason", "forbidden_field", "fields", String.join(",", refused)));
            return ResponseEntity.status(422).body(Map.of("detail", "not allowed: " + String.join(",", refused)));
        }
        Store.User user = store.users.get(me.getName());
        DataBinder binder = new DataBinder(user);
        binder.setAllowedFields(EDITABLE.toArray(String[]::new)); // the allowlist, enforced by the binder too
        binder.bind(new MutablePropertyValues(body));
        return ResponseEntity.ok(user.view());
    }
}
