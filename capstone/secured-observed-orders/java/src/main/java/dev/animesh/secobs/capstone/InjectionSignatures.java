/*
 * Labels a rejected input as an injection attempt (for the security event). Not a defence:
 * validation and parameterised queries are. Same signatures as python/capstone_orders/guard.py.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

public final class InjectionSignatures {

    static final Map<String, Pattern> SIGNATURES = signatures();

    private InjectionSignatures() { }

    public static List<String> of(Object... values) {
        TreeSet<String> found = new TreeSet<>();
        for (Object v : values) {
            if (v instanceof String s) {
                SIGNATURES.forEach((name, rx) -> {
                    if (rx.matcher(s).find()) {
                        found.add(name);
                    }
                });
            }
        }
        return List.copyOf(found);
    }

    private static Map<String, Pattern> signatures() {
        Map<String, Pattern> m = new LinkedHashMap<>();
        int ci = Pattern.CASE_INSENSITIVE;
        m.put("sql", Pattern.compile("('|--|;|/\\*|\\b(or|and)\\b\\s+\\S+\\s*=\\s*\\S+|\\bunion\\b\\s+\\bselect\\b|\\bdrop\\b\\s+\\btable\\b)", ci));
        m.put("xss", Pattern.compile("<\\s*script|javascript:|on(error|load)\\s*=", ci));
        m.put("jndi", Pattern.compile("\\$\\{\\s*jndi:", ci));
        m.put("log_forging", Pattern.compile("[\\r\\n]"));
        m.put("path_traversal", Pattern.compile("\\.\\./|%2e%2e%2f", ci));
        return java.util.Collections.unmodifiableMap(m);
    }
}
