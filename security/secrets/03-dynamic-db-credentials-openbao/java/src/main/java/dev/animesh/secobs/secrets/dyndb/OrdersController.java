/*
 * POST /orders writes a row as the current dynamic user; GET /db-user shows which user and its lease state.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {

    private final JdbcTemplate jdbc;
    private final LeaseKeeper keeper;

    public OrdersController(JdbcTemplate jdbc, LeaseKeeper keeper) {
        this.jdbc = jdbc;
        this.keeper = keeper;
    }

    @PostMapping("/orders")
    public Map<String, Object> create(@RequestParam String item) {
        return jdbc.queryForMap("INSERT INTO orders (item, created_by) VALUES (?, current_user) RETURNING id, created_by",
                item);
    }

    @GetMapping("/db-user")
    public Map<String, Object> dbUser() {
        Credentials c = keeper.current();
        return Map.of("username", c.username(), "ttl", c.ttlSeconds(), "renewals", keeper.renewals(),
                "rotations", keeper.rotations());
    }
}
