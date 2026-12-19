// The transfer in one transaction: debit and credit commit together or roll back together.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Bank {
    private final JdbcTemplate db;

    public Bank(JdbcTemplate db) {
        this.db = db;
    }

    @Transactional          // any RuntimeException, expected or not, rolls back both updates
    public void transfer(String source, String target, long amount) {
        if (amount <= 0) throw new ResponseStatusException(HttpStatus.valueOf(422), "amount must be positive");
        try {
            if (db.update("UPDATE accounts SET balance = balance - ? WHERE name = ?", amount, source) != 1) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown source account");
            }
        } catch (DataIntegrityViolationException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "insufficient funds");
        }
        if (db.update("UPDATE accounts SET balance = balance + ? WHERE name = ?", amount, target) != 1) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown target account");
        }
    }
}
