/*
 * Removes secret values and secret-looking key/value pairs from text; used by the Logback converters.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.regex.Pattern;

public final class Redactor {

    public static final String MASK = "[REDACTED]";
    private static final Set<String> VALUES = new CopyOnWriteArraySet<>();
    private static final List<Pattern> PATTERNS = List.of(
            // before "token:", which would stop at the word Bearer
            Pattern.compile("(?i)\\b(Bearer\\s+)()([A-Za-z0-9._~+/-]+=*)"),
            // user:password@host and :password@host in URLs; the length limit keeps a long line cheap to scan
            Pattern.compile("(://[^:/\\s]*:)()([^@\\s]{1,256})(?=@)"),
            // ORDERS_DB_PASSWORD=x, api_key: x, password="x y" and "password": "x"; a quoted value goes as a whole
            Pattern.compile("(?i)((?:password|passwd|pwd|secret|api[_-]?key|token)[\"']?)(\\s*[=:]\\s*)"
                    + "(\"(?s:.*?)(?:(?<!\\\\)\"|$)|'(?s:.*?)(?:(?<!\\\\)'|$)|[^\\s,;&'\"]+)"));

    private Redactor() {
    }

    /** Register values to mask; values shorter than 4 characters are ignored (they would mask everything). */
    public static void register(String... values) {
        for (String v : values) {
            if (v != null && v.length() >= 4) {
                VALUES.add(v);
            }
        }
    }

    public static void clear() {
        VALUES.clear();
    }

    public static String redact(String text) {
        if (text == null) {
            return null;
        }
        String out = text;
        for (String v : VALUES.stream().sorted(Comparator.comparingInt(String::length).reversed()).toList()) {
            out = out.replace(v, MASK);
        }
        for (Pattern p : PATTERNS) {
            out = p.matcher(out).replaceAll(m -> java.util.regex.Matcher.quoteReplacement(m.group(1) + m.group(2) + MASK));
        }
        return out;
    }
}
