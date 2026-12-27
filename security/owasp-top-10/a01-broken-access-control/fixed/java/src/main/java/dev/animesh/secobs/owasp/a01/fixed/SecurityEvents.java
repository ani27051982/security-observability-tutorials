/*
 * One JSON log line per refused request ("security_event"), the signal an alert or a SIEM rule keys on.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import java.util.Map;
import java.util.TreeMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.io.JsonStringEncoder;

public final class SecurityEvents {
    static final Logger LOG = LoggerFactory.getLogger("owasp_a01_fixed.security");

    private SecurityEvents() {}

    public static String record(String event, String user, String method, String path, Map<String, ?> extra) {
        Map<String, Object> fields = new TreeMap<>(extra);
        fields.put("security_event", event);
        fields.put("user", user);
        fields.put("method", method);
        fields.put("path", path);
        StringBuilder json = new StringBuilder("{");
        fields.forEach((k, v) -> json.append(json.length() > 1 ? ", " : "").append('"').append(k).append("\": ").append(value(v)));
        String line = json.append('}').toString();
        LOG.warn(line);
        return line;
    }

    /** One JSON value. Quotes, backslashes and control characters are escaped, so a caller's text stays on this line. */
    private static String value(Object v) {
        return v == null || v instanceof Number ? String.valueOf(v)
                : '"' + new String(JsonStringEncoder.getInstance().quoteAsCharArray(v.toString())) + '"';
    }
}
