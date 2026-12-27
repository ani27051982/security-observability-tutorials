/*
 * Redaction rules: by attribute key, and by value (Luhn-checked card numbers, JWTs, AWS key ids, e-mails).
 * Each value rule replaces its group "secret" and reads a text once, however it was crafted.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Redaction {
    static final Pattern KEY = Pattern.compile("(?i)(authorization|cookie|password|passwd|secret|api[_.-]?key|card\\.number|cvv|ssn)");
    static final Pattern PAN = Pattern.compile("\\b\\d(?:[ -]?\\d){12,18}\\b");
    static final Map<String, Pattern> VALUE_RULES = new LinkedHashMap<>();

    static {
        // the first eyJ of a run of token characters; the atomic group (?>...) never goes back for a later one
        VALUE_RULES.put("jwt", Pattern.compile("(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?=eyJ))"
                + "(?<secret>eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]+)"));
        VALUE_RULES.put("aws_key_id", Pattern.compile("\\b(?<secret>(AKIA|ASIA)[0-9A-Z]{16})\\b"));
        // a whole run of address characters at a time: a secret when a domain follows, otherwise only read past
        VALUE_RULES.put("email", Pattern.compile("(?<secret>[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})"
                + "|[A-Za-z0-9._%+-]++"));
    }

    public record Result(String value, List<String> hits) {
    }

    private Redaction() {
    }

    public static boolean luhn(String digits) {
        int sum = 0;
        for (int i = 0; i < digits.length(); i++) {
            int d = digits.charAt(digits.length() - 1 - i) - '0';
            if (i % 2 == 1) {
                d = d * 2 > 9 ? d * 2 - 9 : d * 2;
            }
            sum += d;
        }
        return sum % 10 == 0;
    }

    public static Result redact(String key, String value) {
        List<String> hits = new ArrayList<>();
        if (KEY.matcher(key).find()) {
            return new Result("[REDACTED:key]", List.of("key"));
        }
        Matcher m = PAN.matcher(value);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            boolean card = luhn(m.group().replaceAll("\\D", ""));
            if (card) {
                hits.add("card_number");
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(card ? "[REDACTED:card_number]" : m.group()));
        }
        m.appendTail(sb);
        String out = sb.toString();
        for (var rule : VALUE_RULES.entrySet()) {
            out = rule.getValue().matcher(out).replaceAll(r -> {
                if (r.group("secret") == null) {
                    return Matcher.quoteReplacement(r.group());
                }
                hits.add(rule.getKey());
                String before = r.group().substring(0, r.start("secret") - r.start());
                return Matcher.quoteReplacement(before + "[REDACTED:" + rule.getKey() + "]");
            });
        }
        return new Result(out, hits);
    }
}
