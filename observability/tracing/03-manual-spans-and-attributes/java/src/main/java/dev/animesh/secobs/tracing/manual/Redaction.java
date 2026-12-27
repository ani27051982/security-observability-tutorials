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
    /** Groups of digits, 13 or more in all. */
    static final Pattern DIGITS = Pattern.compile("\\b(?=\\d(?:[ -]?\\d){12})\\d++\\b(?:[ -]\\d++\\b)*+");
    static final Map<String, Pattern> VALUE_RULES = new LinkedHashMap<>();

    static {
        // the first eyJ of a run of token characters; the atomic group (?>...) never goes back for a later one
        VALUE_RULES.put("jwt", Pattern.compile("(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?=eyJ))"
                + "(?<secret>eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]+)"));
        VALUE_RULES.put("aws_key_id", Pattern.compile("\\b(?<secret>(AKIA|ASIA)[0-9A-Z]{16})\\b"));
        // a whole run of address characters at a time: a secret when a domain follows, otherwise only read past
        // letters outside ASCII are ordinary in names, and a query string carries the @ as %40
        VALUE_RULES.put("email", Pattern.compile("(?<secret>LOCAL++@DOMAIN|LOCAL*?%40DOMAIN)|LOCAL++"
                .replace("LOCAL", "[A-Za-z0-9._%+\\x{80}-\\x{10ffff}-]")
                .replace("DOMAIN", "[A-Za-z0-9.\\x{80}-\\x{10ffff}-]+\\.[A-Za-z\\x{80}-\\x{10ffff}]{2,}")));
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
        String out = DIGITS.matcher(value).replaceAll(m -> Matcher.quoteReplacement(cards(m.group(), hits)));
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

    /**
     * Masks each card in a run of digits. A card is one to five groups: "4111 1111 1111 1111 12/27" is a card and a
     * month, and as one number they would fail the Luhn check.
     */
    private static String cards(String run, List<String> hits) {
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
                if (end > 0) {
                    hits.add("card_number");
                }
                out.append(i > 0 ? parts[i - 1] : "").append(end > 0 ? "[REDACTED:card_number]" : parts[i]);
            }
            hidden = Math.max(hidden, end);
        }
        String all = run.replaceAll("[ -]", "");
        if (hidden == 0 && rank(all) > 0 && luhn(all)) { // written digit by digit
            hits.add("card_number");
            return "[REDACTED:card_number]";
        }
        return out.toString();
    }

    /** How much a number looks like a card: 16 digits before 15 before any other length from 13 to 19. */
    private static int rank(String number) {
        int n = number.length();
        return n < 13 || n > 19 ? 0 : n == 16 ? 100 : n == 15 ? 99 : n;
    }
}
