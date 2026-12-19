/*
 * The key-encryption key as a Tink keyset: rotation adds a key and makes it primary; old keys still
 * decrypt (Tink finds them by the 5-byte key-id prefix) until they are deleted.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

public class KekRing {

    static {
        try {
            AeadConfig.register();
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private volatile KeysetHandle keyset;

    public KekRing() throws GeneralSecurityException {
        keyset = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
    }

    public Aead aead() throws GeneralSecurityException {
        return keyset.getPrimitive(RegistryConfiguration.get(), Aead.class);
    }

    public int primaryKeyId() {
        return keyset.getPrimary().getId();
    }

    public List<Integer> keyIds() {
        List<Integer> ids = new ArrayList<>();
        for (int i = 0; i < keyset.size(); i++) {
            ids.add(keyset.getAt(i).getId());
        }
        return ids;
    }

    public synchronized int rotate() throws GeneralSecurityException {
        KeysetHandle.Builder b = KeysetHandle.newBuilder(keyset);
        b.addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM).withRandomId()
                .makePrimary());
        keyset = b.build();
        return primaryKeyId();
    }

    /** Delete every key except the primary: anything still wrapped by them is unreadable from now on. */
    public synchronized void retireAllButPrimary() throws GeneralSecurityException {
        KeysetHandle.Builder b = KeysetHandle.newBuilder(keyset);
        for (int i = b.size() - 1; i >= 0; i--) {
            if (!b.getAt(i).isPrimary()) {
                b.deleteAt(i);
            }
        }
        keyset = b.build();
    }
}
