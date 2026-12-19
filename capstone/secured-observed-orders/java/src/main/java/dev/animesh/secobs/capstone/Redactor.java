/*
 * PII and secret redaction for log fields: by key name, then by value pattern (e-mail, card numbers
 * that pass Luhn, bearer tokens, JWTs). Same rules as python/capstone_orders/redact.py; a test
 * checks both against tests/regression/golden/redaction_cases.json.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Redactor {

    static final Pattern SECRET_KEYS = Pattern.compile(
            "pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|card|cvv|ssn", Pattern.CASE_INSENSITIVE);
    static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");
    static final Pattern BEARER = Pattern.compile("\\b(Bearer)\\s+\\S+", Pattern.CASE_INSENSITIVE);
    static final Pattern EMAIL = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
    static final Pattern CARD = Pattern.compile("\\b\\d(?:[ -]?\\d){12,18}\\b");

    private Redactor() { }

    public static String field(String key, Object value) {
        if (key != null && SECRET_KEYS.matcher(key).find()) {
            return "[REDACTED]";
        }
        return value == null ? null : text(String.valueOf(value));
    }

    public static String text(String s) {
        s = JWT.matcher(s).replaceAll("[JWT]");
        s = BEARER.matcher(s).replaceAll("$1 [REDACTED]");
        s = EMAIL.matcher(s).replaceAll("[EMAIL]");
        Matcher m = CARD.matcher(s);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String digits = m.group().replaceAll("[ -]", "");
            m.appendReplacement(out, luhn(digits) ? "[CARD]" : Matcher.quoteReplacement(m.group()));
        }
        m.appendTail(out);
        return out.toString();
    }

    static boolean luhn(String digits) {
        int total = 0;
        boolean alt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (alt) {
                d = d > 4 ? d * 2 - 9 : d * 2;
            }
            total += d;
            alt = !alt;
        }
        return total % 10 == 0;
    }
}
