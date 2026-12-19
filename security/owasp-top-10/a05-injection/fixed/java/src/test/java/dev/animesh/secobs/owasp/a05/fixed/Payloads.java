/*
 * The attack payloads, the same strings the Python attack script sends.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.fixed;

final class Payloads {
    static final String UNION = "' UNION SELECT id, username || ':' || password_hash, 0 FROM users--";
    static final String SLEEP = "' || (SELECT '' FROM pg_sleep(2)) || '";
    static final String BYPASS = "{\"username\":\"admin'--\",\"password\":\"anything\"}";
    static final String COMMAND = "localhost; echo INJECTED-$((6*7))";
    static final String TEMPLATE = "{\"name\":\"{{7*7}}#{7*7}\"}";
    static final String SPEL_RCE = "{\"name\":\"#{new java.util.Scanner(T(java.lang.Runtime).getRuntime()"
            + ".exec(new String[]{'sh','-c','echo SSTI-$((6*7))'}).getInputStream()).next()}\"}";
    static final String LDAP_STAR = "{\"username\":\"admin\",\"password\":\"*\"}";
    static final String PASSWORDS = "admin:admin-test-pw-1,alice:alice-test-pw-1";

    private Payloads() {}
}
