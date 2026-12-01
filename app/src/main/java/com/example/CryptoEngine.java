package com.example;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure Java End-to-End Encryption & Password Auth Engine:
 *  - Per-account ECDH (P-256 / secp256r1) identity keypairs wrapped with AndroidKeyStore
 *  - HKDF-SHA256 key derivation + AES-256-GCM authenticated encryption with AAD
 *  - PBKDF2WithHmacSHA256 (120,000 iterations) salted password hashing with constant-time verify
 */
public final class CryptoEngine {

    private static final String PREFS_NAME = "cipherchat_keystore_v2";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String MASTER_KEY_ALIAS = "cipherchat_identity_wrap_key_v1";

    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 120000;
    private static final int PBKDF2_KEY_BITS = 256;

    private final SecureRandom secureRandom = new SecureRandom();
    private final SharedPreferences prefs;
    private volatile String activeAccountScope = "default";
    private KeyPair cachedKeyPair;
    private String cachedScope;

    public CryptoEngine(Context context) {
        this.prefs = context.getApplicationContext()
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /**
     * Switches the active account namespace so each signed-in user gets a dedicated
     * ECDH P-256 identity keypair protected at rest on this device.
     */
    public synchronized void setActiveAccount(String username) {
        String scope = (username == null || username.trim().isEmpty())
                ? "default"
                : LocalStore.sanitizeId(username);
        if (scope.isEmpty()) scope = "default";
        if (!scope.equals(this.activeAccountScope)) {
            this.activeAccountScope = scope;
            this.cachedKeyPair = null;
            this.cachedScope = null;
        }
    }

    // ==================== PASSWORD HASHING (PBKDF2-HMAC-SHA256) ====================

    public static final class PasswordHash {
        public final String saltB64;
        public final String hashB64;
        public final int iterations;

        public PasswordHash(String saltB64, String hashB64, int iterations) {
            this.saltB64 = saltB64;
            this.hashB64 = hashB64;
            this.iterations = iterations;
        }
    }

    public PasswordHash hashPassword(String password) throws Exception {
        byte[] salt = new byte[16];
        secureRandom.nextBytes(salt);
        byte[] derived = pbkdf2(password, salt, PBKDF2_ITERATIONS);
        return new PasswordHash(
                Base64.encodeToString(salt, Base64.NO_WRAP),
                Base64.encodeToString(derived, Base64.NO_WRAP),
                PBKDF2_ITERATIONS
        );
    }

    public boolean verifyPassword(String password, String saltB64, String expectedHashB64, int iterations) {
        if (password == null || saltB64 == null || expectedHashB64 == null
                || saltB64.isEmpty() || expectedHashB64.isEmpty()) {
            return false;
        }
        try {
            int iters = iterations > 0 ? Math.min(iterations, 500000) : PBKDF2_ITERATIONS;
            byte[] salt = Base64.decode(saltB64, Base64.NO_WRAP);
            byte[] expected = Base64.decode(expectedHashB64, Base64.NO_WRAP);
            byte[] actual = pbkdf2(password, salt, iters);
            boolean eq = MessageDigest.isEqual(expected, actual);
            Arrays.fill(actual, (byte) 0);
            return eq;
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations) throws Exception {
        char[] chars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, iterations, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(chars, '\0');
        }
    }

    // ==================== ECDH P-256 IDENTITY KEYS ====================

    public synchronized KeyPair getOrCreateIdentityKeyPair() throws Exception {
        String scope = activeAccountScope;
        if (cachedKeyPair != null && scope.equals(cachedScope)) {
            return cachedKeyPair;
        }

        String pubKeyPref = "ec_pub_" + scope;
        String pubB64 = prefs.getString(pubKeyPref, null);
        if (pubB64 != null) {
            byte[] pubBytes = Base64.decode(pubB64, Base64.NO_WRAP);
            byte[] privBytes = loadPrivateKeyBytes(scope);
            if (privBytes != null) {
                KeyFactory kf = KeyFactory.getInstance("EC");
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
                cachedKeyPair = new KeyPair(pub, priv);
                cachedScope = scope;
                return cachedKeyPair;
            }
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), secureRandom);
        KeyPair kp = kpg.generateKeyPair();

        String newPubB64 = Base64.encodeToString(kp.getPublic().getEncoded(), Base64.NO_WRAP);
        savePrivateKeyBytes(scope, kp.getPrivate().getEncoded(), newPubB64);
        cachedKeyPair = kp;
        cachedScope = scope;
        return kp;
    }

    public String getPublicKeyBase64() throws Exception {
        KeyPair kp = getOrCreateIdentityKeyPair();
        return Base64.encodeToString(kp.getPublic().getEncoded(), Base64.NO_WRAP);
    }

    public String getShortKeyId() throws Exception {
        return computeShortKeyId(getPublicKeyBase64());
    }

    public static String computeShortKeyId(String pubKeyB64) throws Exception {
        if (pubKeyB64 == null || pubKeyB64.isEmpty()) {
            return "00000000";
        }
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(Base64.decode(pubKeyB64, Base64.NO_WRAP));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            sb.append(String.format("%02X", digest[i]));
        }
        return sb.toString();
    }

    public static String computeSafetyNumber(String pubKeyA, String pubKeyB) throws Exception {
        String first = pubKeyA == null ? "" : pubKeyA;
        String second = pubKeyB == null ? "" : pubKeyB;
        if (first.compareTo(second) > 0) {
            String tmp = first;
            first = second;
            second = tmp;
        }

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] state = ("CipherChat-SafetyNumber-v1|" + first + "|" + second)
                .getBytes(StandardCharsets.UTF_8);
        for (int r = 0; r < 64; r++) {
            md.reset();
            md.update(state);
            md.update((byte) r);
            state = md.digest();
        }

        StringBuilder digits = new StringBuilder(72);
        byte[] block = state;
        int groupCount = 0;
        while (groupCount < 12) {
            for (int i = 0; i + 4 <= block.length && groupCount < 12; i += 4) {
                long val = ((block[i] & 0xFFL) << 24)
                        | ((block[i + 1] & 0xFFL) << 16)
                        | ((block[i + 2] & 0xFFL) << 8)
                        | (block[i + 3] & 0xFFL);
                long fiveDigit = val % 100000L;
                if (groupCount > 0) {
                    digits.append(groupCount % 4 == 0 ? "\n" : " ");
                }
                digits.append(String.format("%05d", fiveDigit));
                groupCount++;
            }
            if (groupCount < 12) {
                md.reset();
                block = md.digest(block);
            }
        }
        return digits.toString();
    }

    public byte[] deriveDirectChatKey(String peerPublicKeyB64, String chatId) throws Exception {
        KeyPair myKp = getOrCreateIdentityKeyPair();
        byte[] peerBytes = Base64.decode(peerPublicKeyB64, Base64.NO_WRAP);
        KeyFactory kf = KeyFactory.getInstance("EC");
        PublicKey peerPub = kf.generatePublic(new X509EncodedKeySpec(peerBytes));

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(myKp.getPrivate());
        ka.doPhase(peerPub, true);
        byte[] sharedSecret = ka.generateSecret();

        byte[] salt = sha256(("CipherChat-Salt-v1|" + chatId).getBytes(StandardCharsets.UTF_8));
        byte[] info = ("CipherChat-DirectKey-v1|" + chatId).getBytes(StandardCharsets.UTF_8);
        return hkdfSha256(sharedSecret, salt, info, 32);
    }

    public byte[] deriveSelfVaultKey(String chatId) throws Exception {
        return deriveDirectChatKey(getPublicKeyBase64(), chatId);
    }

    public byte[] generateRandomAes256Key() {
        byte[] key = new byte[32];
        secureRandom.nextBytes(key);
        return key;
    }

    public JSONObject wrapRoomKeyForPeer(byte[] roomKey, String peerPublicKeyB64, String chatId) throws Exception {
        byte[] kek = deriveDirectChatKey(peerPublicKeyB64, "wrap|" + chatId);
        return encryptAesGcm(kek, roomKey, "room-key|" + chatId);
    }

    public byte[] unwrapRoomKeyFromPeer(JSONObject wrappedObj, String senderPublicKeyB64, String chatId) throws Exception {
        byte[] kek = deriveDirectChatKey(senderPublicKeyB64, "wrap|" + chatId);
        String iv = wrappedObj.getString("iv");
        String ct = wrappedObj.getString("ct");
        return decryptAesGcm(kek, iv, ct, "room-key|" + chatId);
    }

    public JSONObject encryptAesGcm(byte[] keyBytes, byte[] plaintext, String aad) throws Exception {
        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
        if (aad != null && !aad.isEmpty()) {
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        }
        byte[] ciphertext = cipher.doFinal(plaintext);

        JSONObject result = new JSONObject();
        result.put("alg", "ECDH-P256+HKDF-SHA256+AES-256-GCM");
        result.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
        result.put("ct", Base64.encodeToString(ciphertext, Base64.NO_WRAP));
        if (aad != null) {
            result.put("aad", aad);
        }
        return result;
    }

    public byte[] decryptAesGcm(byte[] keyBytes, String ivB64, String ctB64, String aad) throws Exception {
        byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
        byte[] ct = Base64.decode(ctB64, Base64.NO_WRAP);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
        if (aad != null && !aad.isEmpty()) {
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        }
        return cipher.doFinal(ct);
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outLen) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] actualSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        mac.init(new SecretKeySpec(actualSalt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        byte[] result = new byte[outLen];
        byte[] t = new byte[0];
        int offset = 0;
        byte counter = 1;
        while (offset < outLen) {
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(t);
            if (info != null) {
                mac.update(info);
            }
            mac.update(counter);
            t = mac.doFinal();
            int copyLen = Math.min(t.length, outLen - offset);
            System.arraycopy(t, 0, result, offset, copyLen);
            offset += copyLen;
            counter++;
        }
        Arrays.fill(prk, (byte) 0);
        return result;
    }

    public static byte[] sha256(byte[] input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(input);
    }

    private void savePrivateKeyBytes(String scope, byte[] privateKeyBytes, String pubB64) {
        String pubKeyPref = "ec_pub_" + scope;
        String encPref = "ec_priv_enc_" + scope;
        String ivPref = "ec_priv_iv_" + scope;
        String rawPref = "ec_priv_raw_" + scope;
        try {
            SecretKey masterKey = getOrCreateKeystoreWrapKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, masterKey);
            byte[] iv = cipher.getIV();
            byte[] encrypted = cipher.doFinal(privateKeyBytes);

            prefs.edit()
                    .putString(pubKeyPref, pubB64)
                    .putString(encPref, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                    .putString(ivPref, Base64.encodeToString(iv, Base64.NO_WRAP))
                    .remove(rawPref)
                    .apply();
        } catch (Throwable ignored) {
            prefs.edit()
                    .putString(pubKeyPref, pubB64)
                    .putString(rawPref, Base64.encodeToString(privateKeyBytes, Base64.NO_WRAP))
                    .apply();
        }
    }

    private byte[] loadPrivateKeyBytes(String scope) {
        String encPref = "ec_priv_enc_" + scope;
        String ivPref = "ec_priv_iv_" + scope;
        String rawPref = "ec_priv_raw_" + scope;
        String encB64 = prefs.getString(encPref, null);
        String ivB64 = prefs.getString(ivPref, null);
        if (encB64 != null && ivB64 != null) {
            try {
                SecretKey masterKey = getOrCreateKeystoreWrapKey();
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, masterKey,
                        new GCMParameterSpec(GCM_TAG_BITS, Base64.decode(ivB64, Base64.NO_WRAP)));
                return cipher.doFinal(Base64.decode(encB64, Base64.NO_WRAP));
            } catch (Throwable ignored) {
                return null;
            }
        }
        String rawB64 = prefs.getString(rawPref, null);
        if (rawB64 != null) {
            return Base64.decode(rawB64, Base64.NO_WRAP);
        }
        return null;
    }

    private SecretKey getOrCreateKeystoreWrapKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(MASTER_KEY_ALIAS)) {
            return (SecretKey) ks.getKey(MASTER_KEY_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                MASTER_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }
}
