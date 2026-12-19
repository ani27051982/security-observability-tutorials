/*
 * Orders, an admin login and an XML import; the XML parser keeps the JDK defaults (DTDs and external entities on).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.vuln;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.NodeList;

@RestController
public class OrdersController {
    static final Map<Integer, Map<String, Object>> ORDERS = Map.of(
            1, Map.of("id", 1, "item", "keyboard", "total_eur", 49),
            2, Map.of("id", 2, "item", "monitor", "total_eur", 189));
    static final String INDEX = """
            <!doctype html><html><head><title>Orders</title></head><body>
            <h1>Orders</h1><p><a href="/api/orders/1">order 1</a> <a href="/api/orders/7">order 7</a></p>
            </body></html>""";

    private final String adminPassword;
    private final String databaseUrl;

    public OrdersController(@Value("${lesson.admin.password}") String adminPassword,
                            @Value("${lesson.database-url}") String databaseUrl) {
        this.adminPassword = adminPassword;
        this.databaseUrl = databaseUrl;
    }

    @GetMapping(value = "/", produces = "text/html")
    public String index() {
        return INDEX;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/api/orders/{id}")
    public Map<String, Object> order(@PathVariable int id) {
        if (!ORDERS.containsKey(id)) {
            throw new IllegalStateException("archive lookup failed for order " + id + " via " + databaseUrl);
        }
        return ORDERS.get(id);
    }

    @PostMapping("/admin/login")
    public Map<String, Boolean> login(@RequestBody Map<String, String> body) {
        return Map.of("admin", "admin".equals(body.get("username")) && adminPassword.equals(body.get("password")));
    }

    @PostMapping(value = "/api/orders/import", consumes = "application/xml")
    public ResponseEntity<?> importOrders(@RequestBody byte[] xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); // BUG: JDK defaults resolve entities
        NodeList items = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml)).getElementsByTagName("item");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < items.getLength(); i++) {
            out.add(items.item(i).getTextContent().strip());
        }
        return ResponseEntity.ok(Map.of("items", out));
    }
}
