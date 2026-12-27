/*
 * HTTP API: write and read records, rotate the KEK, re-wrap every record, retire old KEK keys.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class RecordController {

    private final KekRing kek;
    private final EnvelopeCipher cipher;
    private final Map<String, Envelope> rows = new ConcurrentHashMap<>();

    @Autowired
    public RecordController() throws GeneralSecurityException {
        this(new KekRing());
    }

    RecordController(KekRing kek) {
        this.kek = kek;
        this.cipher = new EnvelopeCipher(kek);
    }

    @PutMapping(path = "/records/{id}", consumes = "text/plain")
    public Map<String, Object> put(@PathVariable String id, @RequestBody String text) throws GeneralSecurityException {
        rows.put(id, cipher.encrypt(text.getBytes(StandardCharsets.UTF_8), id.getBytes(StandardCharsets.UTF_8)));
        return Map.of("id", id, "kekKeyId", kek.primaryKeyId());
    }

    @GetMapping("/records/{id}")
    public Map<String, Object> get(@PathVariable String id) {
        Envelope env = rows.get(id);
        if (env == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        try {
            return Map.of("id", id, "text", new String(cipher.decrypt(env, id.getBytes(StandardCharsets.UTF_8)),
                    StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new ResponseStatusException(HttpStatus.GONE, "record is encrypted under a retired key");
        }
    }

    @PostMapping("/admin/rotate")
    public Map<String, Object> rotate() throws GeneralSecurityException {
        return Map.of("primary", kek.rotate(), "recordsByKek", byKek());
    }

    @PostMapping("/admin/rewrap")
    public Map<String, Object> rewrap() throws GeneralSecurityException {
        int rewrapped = 0;
        long untouched = 0;
        for (String id : rows.keySet()) {
            Envelope old;
            Envelope next;
            do { // a request wrote the record meanwhile: read it again, never put the old one back
                old = rows.get(id);
                next = cipher.rewrap(old, id.getBytes(StandardCharsets.UTF_8));
            } while (next != old && !rows.replace(id, old, next));
            untouched += next.ciphertext().length;
            if (next != old) {
                rewrapped++;
            }
        }
        return Map.of("rewrapped", rewrapped, "dataBytesUntouched", untouched, "recordsByKek", byKek());
    }

    @PostMapping("/admin/retire")
    public Map<String, Object> retire() throws GeneralSecurityException {
        kek.retireAllButPrimary();
        return Map.of("keys", kek.keyIds());
    }

    private Map<Integer, Integer> byKek() {
        Map<Integer, Integer> out = new TreeMap<>();
        rows.values().forEach(e -> out.merge(e.kekKeyId(), 1, Integer::sum));
        return out;
    }
}
