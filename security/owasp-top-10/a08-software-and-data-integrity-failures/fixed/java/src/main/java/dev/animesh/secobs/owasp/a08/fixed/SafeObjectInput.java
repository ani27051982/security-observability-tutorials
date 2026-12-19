// If Java serialization cannot be removed yet: a JEP 290 filter that allows exactly the expected classes.
// The filter runs when a class descriptor is read, before any readObject of that class.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

public final class SafeObjectInput {
    private SafeObjectInput() {}

    /** Reads one object whose classes all match {@code allowlist} (JEP 290 pattern syntax); "!*" rejects the rest. */
    public static <T> T read(byte[] bytes, Class<T> type, String allowlist) throws IOException, ClassNotFoundException {
        ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(allowlist + ";maxdepth=5;maxrefs=100;maxbytes=4096;!*");
        try (var in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
            in.setObjectInputFilter(filter);
            return type.cast(in.readObject());
        }
    }
}
