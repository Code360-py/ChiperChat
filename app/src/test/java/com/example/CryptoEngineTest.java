package com.example;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;

import javax.crypto.AEADBadTagException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 35)
public class CryptoEngineTest {

    @Test
    public void testAesGcmEncryptDecryptAndTamperRejection() throws Exception {
        CryptoEngine engine = new CryptoEngine(RuntimeEnvironment.getApplication());
        engine.setActiveAccount("alice");
        byte[] key = engine.generateRandomAes256Key();
        String aad = "dm_alice__bob|m_12345|alice";
        String secretText = "Hello CipherChat E2EE!";

        JSONObject enc = engine.encryptAesGcm(key, secretText.getBytes(StandardCharsets.UTF_8), aad);
        byte[] dec = engine.decryptAesGcm(key, enc.getString("iv"), enc.getString("ct"), aad);
        assertEquals(secretText, new String(dec, StandardCharsets.UTF_8));

        try {
            engine.decryptAesGcm(key, enc.getString("iv"), enc.getString("ct"), "dm_other|m_12345|alice");
            fail("Expected AEADBadTagException for mismatched AAD");
        } catch (AEADBadTagException expected) {
            // Expected authentication failure
        }
    }

    @Test
    public void testSafetyNumberSymmetryAndFormat() throws Exception {
        CryptoEngine engine = new CryptoEngine(RuntimeEnvironment.getApplication());
        engine.setActiveAccount("alice");
        String pubA = engine.getPublicKeyBase64();
        engine.setActiveAccount("bob");
        String pubB = engine.getPublicKeyBase64();

        assertNotEquals(pubA, pubB);

        String numAB = CryptoEngine.computeSafetyNumber(pubA, pubB);
        String numBA = CryptoEngine.computeSafetyNumber(pubB, pubA);

        assertEquals(numAB, numBA);
        assertEquals(60, numAB.replaceAll("\\s+", "").length());
        assertTrue(engine.getShortKeyId().matches("^[0-9A-F]{8}$"));
    }

    @Test
    public void testPbkdf2PasswordHashingAndVerification() throws Exception {
        CryptoEngine engine = new CryptoEngine(RuntimeEnvironment.getApplication());
        CryptoEngine.PasswordHash hash1 = engine.hashPassword("S3cur3!PassPhrase");
        CryptoEngine.PasswordHash hash2 = engine.hashPassword("S3cur3!PassPhrase");

        // Random salt ensures identical passwords produce different hashes
        assertNotEquals(hash1.saltB64, hash2.saltB64);
        assertNotEquals(hash1.hashB64, hash2.hashB64);

        assertTrue(engine.verifyPassword("S3cur3!PassPhrase", hash1.saltB64, hash1.hashB64, hash1.iterations));
        assertFalse(engine.verifyPassword("WrongPassword123", hash1.saltB64, hash1.hashB64, hash1.iterations));
    }
}
