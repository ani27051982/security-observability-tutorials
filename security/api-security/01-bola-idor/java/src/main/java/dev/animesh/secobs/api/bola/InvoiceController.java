// HTTP: the invoice endpoints under /vulnerable (authenticated, not authorized) and /fixed.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.bola;

import dev.animesh.secobs.api.bola.InvoiceRepository.Invoice;
import dev.animesh.secobs.api.bola.InvoiceRepository.User;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class InvoiceController {
    private final InvoiceRepository repo;

    public InvoiceController(InvoiceRepository repo) {
        this.repo = repo;
    }

    private User user(String auth) {
        return repo.userFor(auth.replaceFirst("^Bearer ", ""))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "unauthenticated"));
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "not found");
    }

    /** A field the body must carry: without this check a missing status is stored as null and breaks the owner's list. */
    private static String required(Map<String, String> body, String field) {
        if (body.get(field) == null) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, field + " is required");
        }
        return body.get(field);
    }

    @ExceptionHandler(ResponseStatusException.class)
    org.springframework.http.ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return org.springframework.http.ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Map<String, String> body) {
        return Map.of("token", repo.login(required(body, "user"))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "unknown user")));
    }

    // ------------------------------------------------------------ vulnerable
    @GetMapping("/vulnerable/invoices")
    public List<Map<String, Object>> vList(@RequestHeader(value = "Authorization", defaultValue = "") String a,
                                           @RequestParam("owner_id") long ownerId) {
        user(a);
        return repo.ownedBy(ownerId).stream().map(Invoice::view).toList();
    }

    @GetMapping("/vulnerable/invoices/by-ref/{publicId}")
    public Map<String, Object> vByRef(@RequestHeader(value = "Authorization", defaultValue = "") String a, @PathVariable String publicId) {
        user(a);
        return repo.byPublicId(publicId).orElseThrow(InvoiceController::notFound).view();
    }

    @GetMapping("/vulnerable/invoices/{id}")
    public Map<String, Object> vGet(@RequestHeader(value = "Authorization", defaultValue = "") String a, @PathVariable long id) {
        user(a);
        return repo.byId(id).orElseThrow(InvoiceController::notFound).view();
    }

    @PatchMapping("/vulnerable/invoices/{id}")
    public Map<String, Object> vPatch(@RequestHeader(value = "Authorization", defaultValue = "") String a, @PathVariable long id,
                                      @RequestBody Map<String, String> body) {
        user(a);
        Invoice inv = repo.byId(id).orElseThrow(InvoiceController::notFound);
        inv.status = required(body, "status");
        return Map.of("id", id, "status", inv.status);
    }

    // ------------------------------------------------------------ fixed
    @GetMapping("/fixed/invoices")
    public List<Map<String, Object>> fList(@RequestHeader(value = "Authorization", defaultValue = "") String a) {
        return repo.ownedBy(user(a).id()).stream().map(Invoice::view).toList();
    }

    @GetMapping("/fixed/invoices/{id}")
    public Map<String, Object> fGet(@RequestHeader(value = "Authorization", defaultValue = "") String a, @PathVariable long id) {
        return repo.forUser(user(a), id).orElseThrow(InvoiceController::notFound).view();
    }

    @PatchMapping("/fixed/invoices/{id}")
    @ResponseStatus(HttpStatus.OK)
    public Map<String, Object> fPatch(@RequestHeader(value = "Authorization", defaultValue = "") String a, @PathVariable long id,
                                      @RequestBody Map<String, String> body) {
        Invoice inv = repo.writableBy(user(a), id).orElseThrow(InvoiceController::notFound);
        inv.status = required(body, "status");
        return Map.of("id", id, "status", inv.status);
    }
}
