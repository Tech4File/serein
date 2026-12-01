package io.serein.chat;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Server identity pins encrypted by a non-exportable Android Keystore key. */
final class SereinServerIdentityStore {
    static final class PinRecord {
        final String origin;
        final byte[] pin;
        PinRecord(String origin, byte[] pin) { this.origin = origin; this.pin = pin; }
    }
    private static final String ALIAS = "io.serein.chat.server-identity.v1";
    private static final String PREFS = "serein_server_identity_v1";
    private static final String PREFIX = "pin_";
    private final Context context;
    SereinServerIdentityStore(Context context) { this.context = context.getApplicationContext(); }

    synchronized byte[] load(String origin) throws Exception {
        String packed = prefs().getString(keyName(origin), null);
        return packed == null ? null : decrypt(packed, origin);
    }

    synchronized List<PinRecord> loadAll() throws Exception {
        List<PinRecord> records = new ArrayList<>();
        for (String name : prefs().getAll().keySet()) {
            if (!name.startsWith(PREFIX)) continue;
            String encoded = prefs().getString(name, null);
            if (encoded == null) throw new IllegalStateException("Stored server identity pin is malformed.");
            byte[] packed = decode(encoded);
            if (packed.length < 2) throw new IllegalStateException("Stored server identity pin is truncated.");
            int originLength = ((packed[0] & 255) << 8) | (packed[1] & 255);
            if (originLength < 1 || originLength > 512 || packed.length < 2 + originLength) throw new IllegalStateException("Stored server identity origin is invalid.");
            String origin = new String(packed, 2, originLength, StandardCharsets.UTF_8);
            if (!keyName(origin).equals(name)) throw new IllegalStateException("Stored server identity origin index is invalid.");
            byte[] pin = decrypt(encoded, origin);
            records.add(new PinRecord(origin, pin));
        }
        return records;
    }

    synchronized void save(String origin, byte[] pin) throws Exception {
        if (origin == null || pin == null || pin.length != 94) throw new IllegalArgumentException("Server identity pin is malformed.");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        cipher.updateAAD(origin.getBytes(StandardCharsets.UTF_8));
        byte[] encrypted = cipher.doFinal(pin);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length != 12) throw new IllegalStateException("Unexpected Android Keystore IV length.");
        ByteBuffer packed = ByteBuffer.allocate(2 + origin.getBytes(StandardCharsets.UTF_8).length + iv.length + encrypted.length);
        byte[] originBytes = origin.getBytes(StandardCharsets.UTF_8);
        packed.putShort((short) originBytes.length).put(originBytes).put(iv).put(encrypted);
        boolean saved = prefs().edit().putString(keyName(origin), Base64.encodeToString(packed.array(), Base64.NO_WRAP)).commit();
        Arrays.fill(encrypted, (byte) 0);
        if (!saved) throw new IllegalStateException("Could not persist the server identity pin.");
    }

    private byte[] decrypt(String encoded, String expectedOrigin) throws Exception {
        byte[] packed = decode(encoded);
        if (packed.length < 2 + 1 + 12 + 16) throw new IllegalStateException("Stored server identity pin is truncated.");
        ByteBuffer buffer = ByteBuffer.wrap(packed);
        int originLength = buffer.getShort() & 0xffff;
        if (originLength < 1 || originLength > 512 || buffer.remaining() < originLength + 28) throw new IllegalStateException("Stored server identity pin header is invalid.");
        byte[] originBytes = new byte[originLength]; buffer.get(originBytes);
        String origin = new String(originBytes, StandardCharsets.UTF_8);
        if (!origin.equals(expectedOrigin)) throw new IllegalStateException("Stored server identity origin binding is invalid.");
        byte[] iv = new byte[12]; buffer.get(iv);
        byte[] ciphertext = new byte[buffer.remaining()]; buffer.get(ciphertext);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
            cipher.updateAAD(originBytes);
            byte[] pin = cipher.doFinal(ciphertext);
            if (pin.length != 94) { Arrays.fill(pin, (byte) 0); throw new IllegalStateException("Stored server identity pin has invalid length."); }
            return pin;
        } finally { Arrays.fill(packed, (byte) 0); Arrays.fill(ciphertext, (byte) 0); }
    }

    private byte[] decode(String encoded) {
        byte[] packed = Base64.decode(encoded, Base64.NO_WRAP);
        if (!Base64.encodeToString(packed, Base64.NO_WRAP).equals(encoded)) throw new IllegalStateException("Stored server identity encoding is not canonical.");
        return packed;
    }
    private String keyName(String origin) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(origin.getBytes(StandardCharsets.UTF_8));
        StringBuilder name = new StringBuilder(PREFIX);
        for (byte value : hash) name.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
        Arrays.fill(hash, (byte) 0);
        return name.toString();
    }
    private SharedPreferences prefs() { return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE); }
    private SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey) store.getKey(ALIAS, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }
}
