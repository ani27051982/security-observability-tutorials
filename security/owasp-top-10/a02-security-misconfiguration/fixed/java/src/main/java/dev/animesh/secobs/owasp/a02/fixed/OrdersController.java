/*
 * Orders, an admin login and an XML import: constant-time password check, DOCTYPE refused,
 * and one generic error answer with a correlation id (the details go to the log).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.fixed;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

@RestController
public class OrdersController {
    static final Logger LOG = LoggerFactory.getLogger(OrdersController.class);
    static final Map<Integer, Map<String, Object>> ORDERS = Map.of(
            1, Map.of("id", 1, "item", "keyboard", "total_eur", 49),
            2, Map.of("id", 2, "item", "monitor", "total_eur", 189));
    static final String INDEX = """
            <!doctype html><html><head><title>Orders</title></head><body>
            <h1>Orders</h1><p><a href="/api/orders/1">order 1</a> <a href="/api/orders/7">order 7</a></p>
            </body></html>""";

    private final byte[] adminPassword;
    private final String databaseUrl;

    public OrdersController(@Value("${lesson.admin.password:}") String adminPassword,
                            @Value("${lesson.database-url}") String databaseUrl) {
        this.adminPassword = Hardening.checkAdminPassword(adminPassword).getBytes(StandardCharsets.UTF_8);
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
        byte[] given = String.valueOf(body.get("password")).getBytes(StandardCharsets.UTF_8);
        return Map.of("admin", "admin".equals(body.get("username")) && MessageDigest.isEqual(given, adminPassword));
    }

    static DocumentBuilderFactory hardenedFactory() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); // no DTD, no entities
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        return dbf;
    }

    @PostMapping(value = "/api/orders/import", consumes = "application/xml")
    public ResponseEntity<?> importOrders(@RequestBody byte[] xml) throws Exception {
        NodeList items;
        try {
            items = hardenedFactory().newDocumentBuilder().parse(new ByteArrayInputStream(xml)).getElementsByTagName("item");
        } catch (SAXException | IOException e) { // IOException: bytes that are not valid UTF-8
            String why = String.valueOf(e.getMessage()).contains("DOCTYPE") ? "DOCTYPE is not allowed" : "not well-formed";
            return ResponseEntity.badRequest().body(Map.of("detail", "rejected XML: " + why));
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < items.getLength(); i++) {
            out.add(items.item(i).getTextContent().strip());
        }
        return ResponseEntity.ok(Map.of("items", out));
    }

    /** An id that is not a number or a body that is not JSON is the client's mistake: 4xx, and no error in the log. */
    @ExceptionHandler({TypeMismatchException.class, HttpMessageNotReadableException.class, HttpMediaTypeNotSupportedException.class})
    public ResponseEntity<Map<String, String>> malformed(Exception e) {
        int status = e instanceof HttpMediaTypeNotSupportedException ? 415 : 400;
        return ResponseEntity.status(status).body(Map.of("error", "bad request"));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> unexpected(Exception e) {
        String correlationId = UUID.randomUUID().toString().replace("-", "");
        LOG.error("unhandled error correlation_id={}", correlationId, e);
        return ResponseEntity.status(500).body(Map.of("error", "internal error", "correlation_id", correlationId));
    }
}
