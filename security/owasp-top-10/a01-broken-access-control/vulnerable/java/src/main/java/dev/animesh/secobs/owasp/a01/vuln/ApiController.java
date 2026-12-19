/*
 * The vulnerable endpoints: IDOR, path traversal, forced browsing, missing function-level check, mass assignment.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.vuln;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Principal;
import java.util.Comparator;
import java.util.Map;
import org.springframework.beans.MutablePropertyValues;
import org.springframework.http.ResponseEntity;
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
    private final Store store;

    public ApiController(Store store) {
        this.store = store;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/api/invoices/{id}")
    public ResponseEntity<?> invoice(@PathVariable int id) {
        Store.Invoice found = store.invoices.get(id); // BUG: never compared with the caller
        return found == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(found);
    }

    @GetMapping("/api/files")
    public ResponseEntity<?> file(@RequestParam String name) throws IOException {
        Path path = store.docs.resolve(name); // BUG: "../" and absolute names leave the folder
        if (!Files.isRegularFile(path)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(Map.of("name", name, "content", Files.readString(path)));
    }

    @GetMapping("/admin/report")
    public Map<String, Object> report() {
        return Map.of("users", store.users.values().stream().sorted(Comparator.comparing(Store.User::getName))
                        .map(u -> Map.of("name", u.getName(), "role", u.getRole().toLowerCase())).toList(),
                "revenue_eur", store.invoices.values().stream().mapToInt(Store.Invoice::amount_eur).sum());
    }

    @DeleteMapping("/api/users/{name}")
    public ResponseEntity<?> delete(@PathVariable String name, Principal me) {
        if (store.users.remove(name) == null) { // BUG: any signed-in user may call this
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(Map.of("deleted", name, "by", me.getName()));
    }

    @GetMapping("/api/me")
    public Map<String, String> me(Principal me) {
        return store.users.get(me.getName()).view();
    }

    @PatchMapping("/api/me")
    public Map<String, String> updateMe(@RequestBody Map<String, String> body, Principal me) {
        Store.User user = store.users.get(me.getName());
        new DataBinder(user).bind(new MutablePropertyValues(body)); // BUG: binds "role" too
        return user.view();
    }
}
