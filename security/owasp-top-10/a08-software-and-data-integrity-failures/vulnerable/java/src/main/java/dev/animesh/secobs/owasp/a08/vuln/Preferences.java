// The object the vulnerable service puts in the prefs cookie with Java serialization.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.vuln;

import java.io.Serial;
import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;

public class Preferences implements Serializable {
    @Serial private static final long serialVersionUID = 1L;
    private final HashMap<String, String> values;

    public Preferences(Map<String, String> values) {
        this.values = new HashMap<>(values);
    }

    public Map<String, String> values() {
        return values;
    }
}
