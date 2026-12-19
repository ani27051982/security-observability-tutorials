/*
 * The keep/drop decision per trace id, bit for bit the same as the Python version: the rightmost 56 bits of
 * the trace id (random under W3C trace context level 2) compared with rate x 2^56. Every service in every
 * language keeps the same traces, so a kept request is kept everywhere.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

final class Sampling {

    static final int RANDOMNESS_BITS = 56;

    private Sampling() {
    }

    static boolean keepTrace(String traceId, double rate) {
        if (rate >= 1.0) {
            return true;
        }
        if (rate <= 0.0) {
            return false;
        }
        long randomness = Long.parseUnsignedLong(traceId.substring(traceId.length() - 14), 16);
        long threshold = (long) (rate * (1L << RANDOMNESS_BITS));
        return randomness < threshold;
    }
}
