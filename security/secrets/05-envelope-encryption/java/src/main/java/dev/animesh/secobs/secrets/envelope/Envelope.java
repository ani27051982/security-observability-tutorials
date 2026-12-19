/*
 * One encrypted record: the wrapped DEK (an encrypted Tink keyset), the id of the KEK that wrapped it,
 * and the data ciphertext.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

public record Envelope(int kekKeyId, byte[] wrappedDek, byte[] ciphertext) {
}
