/*
 * Envelope encryption with Tink: a fresh AES-256-GCM DEK per record, serialized encrypted under the KEK;
 * re-wrap parses the DEK with any KEK key and re-serializes it under the primary. The data is not touched.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkProtoKeysetFormat;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import java.security.GeneralSecurityException;

public class EnvelopeCipher {

    private final KekRing kek;

    public EnvelopeCipher(KekRing kek) {
        this.kek = kek;
    }

    public Envelope encrypt(byte[] plaintext, byte[] context) throws GeneralSecurityException {
        KeysetHandle dek = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
        byte[] ciphertext = dek.getPrimitive(RegistryConfiguration.get(), Aead.class).encrypt(plaintext, context);
        // The record id is the associated data of both layers: a wrapped DEK copied to another record fails.
        byte[] wrapped = TinkProtoKeysetFormat.serializeEncryptedKeyset(dek, kek.aead(), context);
        return new Envelope(kek.primaryKeyId(), wrapped, ciphertext);
    }

    public byte[] decrypt(Envelope env, byte[] context) throws GeneralSecurityException {
        KeysetHandle dek = TinkProtoKeysetFormat.parseEncryptedKeyset(env.wrappedDek(), kek.aead(), context);
        return dek.getPrimitive(RegistryConfiguration.get(), Aead.class).decrypt(env.ciphertext(), context);
    }

    public Envelope rewrap(Envelope env, byte[] context) throws GeneralSecurityException {
        if (env.kekKeyId() == kek.primaryKeyId()) {
            return env;
        }
        KeysetHandle dek = TinkProtoKeysetFormat.parseEncryptedKeyset(env.wrappedDek(), kek.aead(), context);
        return new Envelope(kek.primaryKeyId(), TinkProtoKeysetFormat.serializeEncryptedKeyset(dek, kek.aead(), context),
                env.ciphertext());
    }
}
