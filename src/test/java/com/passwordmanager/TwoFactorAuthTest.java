package com.passwordmanager;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorConfig;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import org.junit.jupiter.api.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class TwoFactorAuthTest {

    private static int testUserId;
    private static final String TEST_USERNAME = "test_2fa_user";
    private static final String TEST_PASSWORD = "MasterP@ssword123!";

    @BeforeAll
    static void initSuite() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
            // Already initialized
        }

        DBConnection.initDatabase();

        // Create a dedicated clean test user for 2FA integration testing
        try (Connection conn = DBConnection.getConnection()) {
            // Clean up any previous test user
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM users WHERE username = ?")) {
                ps.setString(1, TEST_USERNAME);
                ps.executeUpdate();
            }

            String hashedPwd = EncryptionService.hashPassword(TEST_PASSWORD);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO users (username, password) VALUES (?, ?)", PreparedStatement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, TEST_USERNAME);
                ps.setString(2, hashedPwd);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (rs.next()) {
                        testUserId = rs.getInt(1);
                    }
                }
            }
        } catch (SQLException e) {
            fail("Failed to setup test user: " + e.getMessage());
        }
        assertTrue(testUserId > 0, "Test user ID must be valid");
    }

    @AfterAll
    static void cleanupSuite() {
        try (Connection conn = DBConnection.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM users WHERE username = ?")) {
                ps.setString(1, TEST_USERNAME);
                ps.executeUpdate();
            }
        } catch (SQLException ignored) {}
    }

    @BeforeEach
    void resetState() {
        TwoFactorService.resetRateLimit(testUserId);
    }

    @Test
    @Order(1)
    @DisplayName("Test 1: FXML Loading for All 2FA Screens")
    void testFxmlScreensLoading() {
        String[] fxmls = {
            "/two_factor_setup.fxml",
            "/two_factor_verify.fxml",
            "/dashboard.fxml",
            "/login.fxml",
            "/lock_screen.fxml"
        };
        for (String path : fxmls) {
            assertDoesNotThrow(() -> {
                FXMLLoader loader = new FXMLLoader(getClass().getResource(path));
                Object root = loader.load();
                assertNotNull(root, "Root node must not be null for " + path);
            }, "Failed loading " + path);
        }
    }

    @Test
    @Order(2)
    @DisplayName("Test 2: RFC 6238 TOTP Generation and Validation with Drift Allowance")
    void testTotpGenerationAndValidation() {
        String secret = TwoFactorService.generateNewSecret();
        assertNotNull(secret, "Secret key must not be null");
        assertTrue(secret.length() >= 16, "Base32 secret length should be at least 16 chars");

        // Generate current valid code using GoogleAuthenticator
        GoogleAuthenticator gAuth = new GoogleAuthenticator();
        int currentCode = gAuth.getTotpPassword(secret);
        String codeStr = String.format("%06d", currentCode);

        // Valid code should pass
        assertTrue(TwoFactorService.verifyTotpCode(secret, codeStr),
                "Current valid TOTP code must verify successfully");

        // Invalid codes should fail
        assertFalse(TwoFactorService.verifyTotpCode(secret, "000000".equals(codeStr) ? "999999" : "000000"),
                "Wrong code must be rejected");
        assertFalse(TwoFactorService.verifyTotpCode(secret, "12345"),
                "Code with incorrect length must be rejected");
        assertFalse(TwoFactorService.verifyTotpCode(secret, "abcdef"),
                "Non-numeric code must be rejected");
        assertFalse(TwoFactorService.verifyTotpCode(secret, ""),
                "Empty code must be rejected");
        assertFalse(TwoFactorService.verifyTotpCode(null, codeStr),
                "Null secret must be rejected");
    }

    @Test
    @Order(3)
    @DisplayName("Test 3: Clock-Drift Window Allowance (RFC 6238)")
    void testClockDriftAllowance() {
        String secret = TwoFactorService.generateNewSecret();
        GoogleAuthenticator gAuth = new GoogleAuthenticator();

        long now = System.currentTimeMillis();
        long stepMs = TimeUnit.SECONDS.toMillis(30);

        // Previous window (-30s)
        int prevCode = gAuth.getTotpPassword(secret, now - stepMs);
        assertTrue(TwoFactorService.verifyTotpCode(secret, String.format("%06d", prevCode)),
                "Code from previous 30s step (-1 window) should be accepted by drift tolerance");

        // Next window (+30s)
        int nextCode = gAuth.getTotpPassword(secret, now + stepMs);
        assertTrue(TwoFactorService.verifyTotpCode(secret, String.format("%06d", nextCode)),
                "Code from next 30s step (+1 window) should be accepted by drift tolerance");

        // Distant past (-10 minutes) must fail
        int ancientCode = gAuth.getTotpPassword(secret, now - TimeUnit.MINUTES.toMillis(10));
        assertFalse(TwoFactorService.verifyTotpCode(secret, String.format("%06d", ancientCode)),
                "Code from outside the drift window must be rejected");
    }

    @Test
    @Order(4)
    @DisplayName("Test 4: Pure Offline QR Code Generation")
    void testOfflineQrCodeGeneration() {
        String secret = TwoFactorService.generateNewSecret();
        String uri = TwoFactorService.getOtpAuthUri(TEST_USERNAME, secret);

        assertTrue(uri.startsWith("otpauth://totp/SecureVault:"), "URI must begin with otpauth://totp/SecureVault:");
        assertTrue(uri.contains("secret=" + secret), "URI must contain secret");
        assertTrue(uri.contains("digits=6"), "URI must specify 6 digits");
        assertTrue(uri.contains("period=30"), "URI must specify 30s period");

        WritableImage qr = TwoFactorService.generateQrCodeImage(uri, 180, 180);
        assertNotNull(qr, "Generated QR image must not be null");
        assertEquals(180, (int) qr.getWidth(), "QR image width should be 180");
        assertEquals(180, (int) qr.getHeight(), "QR image height should be 180");
    }

    @Test
    @Order(5)
    @DisplayName("Test 5: Recovery Codes Generation, Formatting, and Salted Hashing")
    void testRecoveryCodesGeneration() {
        List<String> codes = TwoFactorService.generateRecoveryCodes();
        assertNotNull(codes);
        assertEquals(8, codes.size(), "Should generate exactly 8 recovery codes");

        for (String c : codes) {
            assertNotNull(c);
            assertEquals(9, c.length(), "Raw formatted code should be 9 characters including hyphen (XXXX-XXXX)");
            assertTrue(c.contains("-"), "Code must contain hyphen");
            String norm = TwoFactorService.normalizeRecoveryCode(c);
            assertEquals(8, norm.length(), "Normalized code must be 8 alphanumeric characters");
        }
    }

    @Test
    @Order(6)
    @DisplayName("Test 6: 2FA Activation & Secret Encrypted Storage at Rest")
    void testActivationAndEncryptedStorage() {
        assertFalse(TwoFactorService.is2FAEnabled(testUserId), "2FA should initially be disabled");

        String secret = TwoFactorService.generateNewSecret();
        List<String> codes = TwoFactorService.generateRecoveryCodes();

        boolean activated = TwoFactorService.activateTwoFactor(testUserId, secret, codes);
        assertTrue(activated, "activateTwoFactor must succeed");
        assertTrue(TwoFactorService.is2FAEnabled(testUserId), "2FA must now be enabled");

        // Verify storage in database: totp_secret must be encrypted at rest, NOT plaintext!
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT totp_secret FROM user_2fa WHERE user_id = ?")) {
            ps.setInt(1, testUserId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "user_2fa row must exist");
                String stored = rs.getString("totp_secret");
                assertNotNull(stored);
                assertNotEquals(secret, stored, "Secret must NOT be stored in plaintext!");
                assertTrue(stored.startsWith("GCM:"), "Secret must be encrypted with AES-GCM");

                // Decrypted value should match original
                String decrypted = EncryptionService.decrypt(stored);
                assertEquals(secret, decrypted, "Decrypted secret must match original secret");
            }
        } catch (SQLException e) {
            fail("Database check failed: " + e.getMessage());
        }

        // Verify recovery codes are stored as salted hashes, NOT plaintext!
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT code_hash FROM user_recovery_codes WHERE user_id = ?")) {
            ps.setInt(1, testUserId);
            try (ResultSet rs = ps.executeQuery()) {
                int count = 0;
                while (rs.next()) {
                    count++;
                    String hash = rs.getString("code_hash");
                    assertTrue(hash.startsWith("$2a$") || hash.startsWith("$2b$"),
                            "Recovery code must be stored as a BCrypt salted hash");
                    for (String plain : codes) {
                        assertNotEquals(plain, hash, "Plaintext recovery code must never be in DB!");
                    }
                }
                assertEquals(8, count, "All 8 recovery code hashes must be stored");
            }
        } catch (SQLException e) {
            fail("Database check failed: " + e.getMessage());
        }
    }

    @Test
    @Order(7)
    @DisplayName("Test 7: Recovery Code Single-Use (Burn Upon Use) Enforcement")
    void testRecoveryCodeSingleUse() {
        String secret = TwoFactorService.generateNewSecret();
        List<String> codes = TwoFactorService.generateRecoveryCodes();
        TwoFactorService.activateTwoFactor(testUserId, secret, codes);

        assertEquals(8, TwoFactorService.getRemainingRecoveryCodesCount(testUserId));

        String firstCode = codes.get(0);

        // First use: should succeed
        TwoFactorService.VerificationResult res1 = TwoFactorService.verifyChallenge(testUserId, firstCode);
        assertTrue(res1.isSuccess(), "First use of valid recovery code must succeed");
        assertTrue(res1.isUsedRecoveryCode(), "Result should indicate recovery code was used");
        assertEquals(7, TwoFactorService.getRemainingRecoveryCodesCount(testUserId),
                "Remaining recovery codes count must decrement to 7");

        // Second use of the EXACT SAME code: must be rejected (burned)
        TwoFactorService.VerificationResult res2 = TwoFactorService.verifyChallenge(testUserId, firstCode);
        assertFalse(res2.isSuccess(), "Re-using the same recovery code must be rejected");
        assertEquals(7, TwoFactorService.getRemainingRecoveryCodesCount(testUserId),
                "Burned code rejection should not change remaining count");

        // Using a different unused code: should succeed
        String secondCode = codes.get(1);
        TwoFactorService.VerificationResult res3 = TwoFactorService.verifyChallenge(testUserId, secondCode);
        assertTrue(res3.isSuccess(), "Using another unused recovery code must succeed");
        assertEquals(6, TwoFactorService.getRemainingRecoveryCodesCount(testUserId));
    }

    @Test
    @Order(8)
    @DisplayName("Test 8: Brute-Force Rate Limiting (Lockout after 5 Failures)")
    void testBruteForceRateLimiting() {
        TwoFactorService.resetRateLimit(testUserId);

        // Submit 4 bad codes: should fail but not locked out yet
        for (int i = 0; i < 4; i++) {
            TwoFactorService.VerificationResult r = TwoFactorService.verifyChallenge(testUserId, "99999" + i);
            assertFalse(r.isSuccess());
            assertEquals(0, r.getRemainingLockoutSeconds(), "Should not be locked out before threshold");
        }

        // 5th bad code: triggers lockout
        TwoFactorService.VerificationResult r5 = TwoFactorService.verifyChallenge(testUserId, "999995");
        assertFalse(r5.isSuccess());
        assertTrue(r5.getRemainingLockoutSeconds() > 0, "5th failed attempt must trigger lockout");

        // Even a valid code is rejected during active lockout
        String validSecret = TwoFactorService.getDecryptedSecret(testUserId);
        GoogleAuthenticator gAuth = new GoogleAuthenticator();
        String validCode = String.format("%06d", gAuth.getTotpPassword(validSecret));

        TwoFactorService.VerificationResult rBlocked = TwoFactorService.verifyChallenge(testUserId, validCode);
        assertFalse(rBlocked.isSuccess(), "Valid code must be blocked while security cooldown is active");

        // Reset rate limit
        TwoFactorService.resetRateLimit(testUserId);
        TwoFactorService.VerificationResult rAfterReset = TwoFactorService.verifyChallenge(testUserId, validCode);
        assertTrue(rAfterReset.isSuccess(), "Valid code must succeed once lockout is cleared");
    }

    @Test
    @Order(9)
    @DisplayName("Test 9: Recovery Codes Regeneration (Old Codes Invalidated)")
    void testRecoveryCodesRegeneration() {
        String secret = TwoFactorService.generateNewSecret();
        List<String> oldCodes = TwoFactorService.generateRecoveryCodes();
        TwoFactorService.activateTwoFactor(testUserId, secret, oldCodes);

        List<String> newCodes = TwoFactorService.regenerateRecoveryCodes(testUserId);
        assertNotNull(newCodes);
        assertEquals(8, newCodes.size());
        assertEquals(8, TwoFactorService.getRemainingRecoveryCodesCount(testUserId));

        // Old codes must now fail
        for (String oldC : oldCodes) {
            TwoFactorService.VerificationResult r = TwoFactorService.verifyChallenge(testUserId, oldC);
            assertFalse(r.isSuccess(), "Old recovery code must be invalidated after regeneration");
        }

        // New code must succeed
        TwoFactorService.resetRateLimit(testUserId);
        TwoFactorService.VerificationResult rNew = TwoFactorService.verifyChallenge(testUserId, newCodes.get(0));
        assertTrue(rNew.isSuccess(), "New recovery code must succeed");
    }

    @Test
    @Order(10)
    @DisplayName("Test 10: Disabling 2FA Cleans Up Records & Restores Master Password Direct Login")
    void testDisablingTwoFactor() {
        assertTrue(TwoFactorService.is2FAEnabled(testUserId));

        boolean disabled = TwoFactorService.disableTwoFactor(testUserId);
        assertTrue(disabled, "disableTwoFactor must succeed");
        assertFalse(TwoFactorService.is2FAEnabled(testUserId), "2FA must now be disabled");
        assertNull(TwoFactorService.getDecryptedSecret(testUserId), "Secret must be removed");
        assertEquals(0, TwoFactorService.getRemainingRecoveryCodesCount(testUserId), "Recovery codes must be deleted");

        // Verify database tables are clean
        try (Connection conn = DBConnection.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement("SELECT COUNT(*) FROM user_2fa WHERE user_id = ?")) {
                ps.setInt(1, testUserId);
                try (ResultSet rs = ps.executeQuery()) {
                    rs.next();
                    assertEquals(0, rs.getInt(1), "user_2fa record must be deleted");
                }
            }
            try (PreparedStatement ps = conn.prepareStatement("SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?")) {
                ps.setInt(1, testUserId);
                try (ResultSet rs = ps.executeQuery()) {
                    rs.next();
                    assertEquals(0, rs.getInt(1), "user_recovery_codes records must be deleted");
                }
            }
        } catch (SQLException e) {
            fail("Database check failed: " + e.getMessage());
        }
    }

    @Test
    @Order(11)
    @DisplayName("Test 11: Backward Compatibility for Non-2FA Users")
    void testNon2FaUserCompatibility() {
        // Existing user 'shyam' (ID: 1) has never enrolled in 2FA
        assertFalse(TwoFactorService.is2FAEnabled(1), "Existing user 'shyam' must have 2FA disabled by default");

        // Master password authentication must continue working without any 2FA challenge
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT password FROM users WHERE username = 'shyam'")) {
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "User 'shyam' must exist");
                String storedHash = rs.getString("password");
                assertTrue(EncryptionService.verifyPassword("123", storedHash),
                        "User 'shyam' master password '123' must authenticate directly");
            }
        } catch (SQLException e) {
            fail("Authentication failed: " + e.getMessage());
        }
    }

    @Test
    @Order(12)
    @DisplayName("Test 12: End-to-End Authenticator Code Generation, QR Decoding, and Verification against Same Secret")
    void testEndToEndAuthenticatorCodeGenerationAndVerification() throws Exception {
        // 1. Generate Base32 secret
        String secret = TwoFactorService.generateNewSecret();
        assertNotNull(secret, "Secret must not be null");
        assertEquals(32, secret.length(), "Secret must be 32 Base32 characters (160 bits)");
        assertTrue(secret.matches("^[A-Z2-7]+$"), "Secret must only contain RFC 4648 Base32 characters (A-Z, 2-7)");

        // 2. Format secret for human display
        String formattedSecret = TwoFactorService.formatSecretKeyForDisplay(secret);
        assertEquals(39, formattedSecret.length(), "Formatted secret must be 39 chars (8 groups of 4 separated by 7 spaces)");
        assertEquals(secret, formattedSecret.replaceAll("\\s+", ""), "Stripping spaces must yield original secret");

        // 3. Build otpauth:// URI
        String uri = TwoFactorService.getOtpAuthUri(TEST_USERNAME, secret);
        assertTrue(uri.startsWith("otpauth://totp/SecureVault:"), "URI must begin with otpauth://totp/SecureVault:");
        assertTrue(uri.contains("secret=" + secret), "URI must contain secret parameter");
        assertTrue(uri.contains("issuer=SecureVault"), "URI must contain issuer parameter");
        assertTrue(uri.contains("algorithm=SHA1"), "URI must contain algorithm=SHA1");
        assertTrue(uri.contains("digits=6"), "URI must specify digits=6");
        assertTrue(uri.contains("period=30"), "URI must specify period=30");

        // 4. Generate high-contrast offline QR code image
        int size = 240;
        WritableImage qrImage = TwoFactorService.generateQrCodeImage(uri, size, size);
        assertNotNull(qrImage, "Generated QR image must not be null");

        // 5. Decode the QR code image using ZXing to simulate phone camera scan
        int w = (int) qrImage.getWidth();
        int h = (int) qrImage.getHeight();
        int[] pixels = new int[w * h];
        PixelReader reader = qrImage.getPixelReader();
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                javafx.scene.paint.Color c = reader.getColor(x, y);
                int r = (int) (c.getRed() * 255);
                int g = (int) (c.getGreen() * 255);
                int b = (int) (c.getBlue() * 255);
                pixels[y * w + x] = (0xFF << 24) | (r << 16) | (g << 8) | b;
            }
        }
        RGBLuminanceSource source = new RGBLuminanceSource(w, h, pixels);
        BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
        Result decodedResult = new QRCodeReader().decode(bitmap);
        assertNotNull(decodedResult, "Decoded result must not be null");
        assertEquals(uri, decodedResult.getText(), "Decoded text from QR code image must exactly match generated otpauth URI");

        // 6. Simulate the authenticator app generating a 6-digit TOTP code from the secret
        GoogleAuthenticator phoneApp = new GoogleAuthenticator();
        int phoneGeneratedCode = phoneApp.getTotpPassword(secret);
        String codeString = String.format("%06d", phoneGeneratedCode);
        assertEquals(6, codeString.length(), "Generated TOTP code must be 6 digits");

        // 7. Verify the authenticator code against the exact same secret in TwoFactorService
        boolean verified = TwoFactorService.verifyTotpCode(secret, codeString);
        assertTrue(verified, "Code generated by authenticator app must successfully verify against the same secret");

        // 8. Verify tolerance for spaces and hyphens (e.g. '123 456' or '123-456')
        String spacedCode = codeString.substring(0, 3) + " " + codeString.substring(3);
        String hyphenCode = codeString.substring(0, 3) + "-" + codeString.substring(3);
        assertTrue(TwoFactorService.verifyTotpCode(secret, spacedCode), "Code with space must verify");
        assertTrue(TwoFactorService.verifyTotpCode(secret, hyphenCode), "Code with hyphen must verify");
    }
}
