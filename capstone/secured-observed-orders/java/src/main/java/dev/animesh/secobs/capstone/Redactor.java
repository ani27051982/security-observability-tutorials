/*
 * PII and secret redaction for log fields: by key name, then by value pattern (e-mail, card numbers
 * that pass Luhn, bearer tokens, JWTs). Same rules as python/capstone_orders/redact.py; a test
 * checks both against tests/regression/golden/redaction_cases.json. The formatter runs inside the request, on text
 * the caller chose, so each pattern reads a text once and nothing starts again at every word boundary.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Redactor {

    static final Pattern SECRET_KEYS = Pattern.compile(
            "pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|card|cvv|ssn", Pattern.CASE_INSENSITIVE);
    /** The first eyJ of a run of token characters; the atomic group (?>...) never goes back for a later one. */
    static final Pattern JWT = Pattern.compile("(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?<![A-Za-z0-9])(?=eyJ))"
            + "(?<secret>eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*)");
    static final Pattern BEARER = Pattern.compile("\\b(Bearer)\\s+\\S+", Pattern.CASE_INSENSITIVE);
    /** A whole run of address characters at a time: a secret when a domain follows, otherwise only read past. */
    static final Pattern EMAIL = Pattern.compile("(?<secret>LOCAL++@DOMAIN|LOCAL*?%40DOMAIN)|LOCAL++"
            .replace("LOCAL", "[A-Za-z0-9._%+\\x{80}-\\x{10ffff}-]")
            .replace("DOMAIN", "[A-Za-z0-9.\\x{80}-\\x{10ffff}-]+\\.[A-Za-z\\x{80}-\\x{10ffff}]{2,}"));
    /** Groups of digits, 13 or more in all. */
    static final Pattern DIGITS = Pattern.compile("\\b(?=\\d(?:[ -]?\\d){12})\\d++\\b(?:[ -]\\d++\\b)*+");

    private Redactor() { }

    public static String field(String key, Object value) {
        if (key != null && SECRET_KEYS.matcher(key).find()) {
            return "[REDACTED]";
        }
        return value == null ? null : text(String.valueOf(value));
    }

    public static String text(String s) {
        s = mask(JWT, s, "[JWT]");
        s = BEARER.matcher(s).replaceAll("$1 [REDACTED]");
        s = s.indexOf('@') < 0 && !s.contains("%40") ? s : mask(EMAIL, s, "[EMAIL]");
        return DIGITS.matcher(s).replaceAll(m -> Matcher.quoteReplacement(cards(m.group())));
    }

    /**
     * Masks each card in a run of digits. A card is one to five groups: "4111 1111 1111 1111 12/27" is a card and a
     * month, and as one number they would fail the Luhn check.
     */
    private static String cards(String run) {
        String[] parts = run.split("(?=[ -])|(?<=[ -])"); // groups at the even places, separators between them
        StringBuilder out = new StringBuilder();
        int hidden = 0; // the parts before this index belong to a card already
        for (int i = 0; i < parts.length; i += 2) {
            StringBuilder digits = new StringBuilder();
            String best = "";
            int end = 0;
            for (int j = i; j < Math.min(i + 10, parts.length) && digits.length() <= 19; j += 2) {
                String number = digits.append(parts[j]).toString();
                if (rank(number) > rank(best) && luhn(number)) {
                    best = number;
                    end = j + 1;
                }
            }
            if (i >= hidden) {
                out.append(i > 0 ? parts[i - 1] : "").append(end > 0 ? "[CARD]" : parts[i]);
            }
            hidden = Math.max(hidden, end);
        }
        String all = run.replaceAll("[ -]", "");
        return hidden == 0 && rank(all) > 0 && luhn(all) ? "[CARD]" : out.toString(); // the first: digit by digit
    }

    /** How much a number looks like a card: 16 digits before 15 before any other length from 13 to 19. */
    private static int rank(String number) {
        int n = number.length();
        return n < 13 || n > 19 ? 0 : n == 16 ? 100 : n == 15 ? 99 : n;
    }

    /** Replaces the group "secret" and puts back what the pattern only read past. */
    private static String mask(Pattern pattern, String s, String label) {
        return pattern.matcher(s).replaceAll(m -> Matcher.quoteReplacement(
                m.group("secret") == null ? m.group() : m.group().substring(0, m.start("secret") - m.start()) + label));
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
