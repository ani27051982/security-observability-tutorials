// An opaque server session: 256 random bits, idle and absolute timeouts, delete to revoke.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

public class SessionStore {
    public static final class Session {
        final String sub;
        final List<String> permissions;
        final long created;
        long lastSeen;

        Session(String sub, List<String> permissions, long now) {
            this.sub = sub;
            this.permissions = permissions;
            this.created = now;
            this.lastSeen = now;
        }

        public String sub() {
            return sub;
        }

        public List<String> permissions() {
            return permissions;
        }
    }

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final LongSupplier clock;
    private final long idle;
    private final long absolute;

    public SessionStore(LongSupplier clock, long idle, long absolute) {
        this.clock = clock;
        this.idle = idle;
        this.absolute = absolute;
    }

    public String create(String sub, List<String> permissions) {
        byte[] b = new byte[32];
        random.nextBytes(b);
        String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        sessions.put(sid, new Session(sub, permissions, clock.getAsLong()));
        return sid;
    }

    public Session get(String sid) {
        Session s = sid == null ? null : sessions.get(sid);
        long now = clock.getAsLong();
        if (s == null) {
            return null;
        }
        if (now - s.lastSeen > idle || now - s.created > absolute) {
            sessions.remove(sid);
            return null;
        }
        s.lastSeen = now;
        return s;
    }

    public boolean revoke(String sid) {
        return sid != null && sessions.remove(sid) != null;
    }

    public int revokeUser(String sub) {
        int before = sessions.size();
        sessions.values().removeIf(s -> s.sub.equals(sub));
        return before - sessions.size();
    }
}
