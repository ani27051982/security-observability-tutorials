/*
 * The same rules as the Python redact.py: secret keys are masked whole; inside any string, e-mails keep their
 * first letter and domain, Luhn-valid card numbers their last four digits, and JWTs, bearer tokens, URL
 * credentials and secret query parameters are masked. Every pattern reads a text once, however it was crafted, and
 * none has a length limit (a value longer than the limit would reach the log). E-mails, JWTs and URLs need no word
 * boundary at their edges, because jane@example.com_x has none.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Redactor {

    public static final String MASK = "[REDACTED]";
    static final Pattern SECRET_KEYS = Pattern.compile("^(password|passwd|pwd|secret|client_secret|token|access_token"
            + "|refresh_token|id_token|api[_-]?key|authorization|proxy-authorization|cookie|set-cookie|session|ssn"
            + "|card_?number|cardNumber|cvv|cvc|pin)$", Pattern.CASE_INSENSITIVE);
    static final Set<String> SAFE_KEYS = Set.of("trace_id", "span_id", "request_id", "@timestamp");
    /** Tried once per run of address characters (the lookbehind); the domain may be the start of the next address. */
    static final Pattern EMAIL = Pattern.compile("(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@"
            + "(?=[A-Za-z0-9.-]+\\.[A-Za-z]{2,})");
    static final Pattern CARD = Pattern.compile("(?<![\\w-])(?:\\d[ -]?){12,18}\\d(?![\\w-])");
    /** The atomic group (?>...) stops at the first eyJ of a run and never goes back to try a later one. */
    static final Pattern JWT = Pattern.compile("(?<![A-Za-z0-9_-])(?>([A-Za-z0-9_-]*?)eyJ)[A-Za-z0-9_-]{5,}"
            + "\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");
    static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s+[A-Za-z0-9._~+/=-]{8,}");
    /** The user name may be empty: redis://:password@host. */
    static final Pattern URL_CREDENTIALS = Pattern.compile("(://)[^\\s:/@]*:[^\\s@/]+@");
    static final Pattern QUERY_SECRET = Pattern.compile(
            "(?i)([?&](?:password|token|access_token|api_key|apikey|secret|session|code)=)[^&\\s\"']+");

    private Redactor() {
    }

    public static boolean secretKey(String key) {
        return key != null && SECRET_KEYS.matcher(key).matches();
    }

    public static boolean luhn(String digits) {
        int total = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d = d > 4 ? d * 2 - 9 : d * 2;
            }
            total += d;
            dbl = !dbl;
        }
        return total % 10 == 0;
    }

    public static String redact(String text) {
        if (text == null) {
            return null;
        }
        text = JWT.matcher(text).replaceAll("$1[REDACTED_JWT]");
        text = BEARER.matcher(text).replaceAll("$1 " + Matcher.quoteReplacement(MASK));
        text = URL_CREDENTIALS.matcher(text).replaceAll("$1" + Matcher.quoteReplacement(MASK) + "@");
        text = QUERY_SECRET.matcher(text).replaceAll("$1" + Matcher.quoteReplacement(MASK));
        text = EMAIL.matcher(text).replaceAll("$1***@");
        return CARD.matcher(text).replaceAll(m -> {
            String digits = m.group().replaceAll("[ -]", "");
            return Matcher.quoteReplacement(luhn(digits) ? "[CARD ****" + digits.substring(digits.length() - 4) + "]" : m.group());
        });
    }

    /** Redact one value written under {@code key}; non-strings are turned into their string form first. */
    public static Object redact(String key, Object value) {
        if (secretKey(key)) {
            return MASK;
        }
        if (value == null || SAFE_KEYS.contains(key) || value instanceof Boolean) {
            return value;
        }
        if (value instanceof Number n) {
            String s = n.toString();
            return s.length() >= 13 && s.chars().allMatch(Character::isDigit) && luhn(s)
                    ? "[CARD ****" + s.substring(s.length() - 4) + "]" : value;
        }
        if (value instanceof java.util.Map<?, ?> || value instanceof Iterable<?> || value instanceof Object[]
                || value instanceof org.springframework.boot.json.WritableJson) {
            return value; // the JSON writer descends into these (and its own nested objects) and calls us per element
        }
        return redact(value.toString());
    }
}
