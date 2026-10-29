package com.passwordmanager;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorConfig;
import com.warrenstrange.googleauth.GoogleAuthenticatorKey;
import javafx.scene.image.PixelWriter;
import javafx.scene.image.WritableImage;
import javafx.scene.paint.Color;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Enterprise Two-Factor Authentication Service.
 * Implements RFC 6238 TOTP, QR code generation, AES-256-GCM secret storage,
 * salted recovery codes, and brute-force rate limiting.
 */
public class TwoFactorService {

    public static final int RECOVERY_CODES_COUNT = 8;
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCKOUT_DURATION_MS = TimeUnit.SECONDS.toMillis(60);

    private static final String RECOVERY_CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    // Standard RFC 6238 configuration: 30s step, window size 5 (+/- 2 steps for clock drift), 6 digits
    private static final GoogleAuthenticatorConfig GAUTH_CONFIG = new GoogleAuthenticatorConfig.GoogleAuthenticatorConfigBuilder()
            .setTimeStepSizeInMillis(TimeUnit.SECONDS.toMillis(30))
            .setWindowSize(5) // current step +/- 2 steps allowance (60 seconds drift window)
            .setCodeDigits(6)
            .build();

    private static final GoogleAuthenticator GAUTH = new GoogleAuthenticator(GAUTH_CONFIG);

    // Rate-limiting state per user ID: [consecutiveFailures, lockoutExpiryTimestamp]
    private static final ConcurrentHashMap<Integer, FailedAttemptState> RATE_LIMIT_MAP = new ConcurrentHashMap<>();

    public static class FailedAttemptState {
        int failures;
        long lockoutUntil;

        FailedAttemptState(int failures, long lockoutUntil) {
            this.failures = failures;
            this.lockoutUntil = lockoutUntil;
        }
    }

    public static class VerificationResult {
        private final boolean success;
        private final boolean usedRecoveryCode;
        private final String errorMessage;
        private final int remainingLockoutSeconds;

        private VerificationResult(boolean success, boolean usedRecoveryCode, String errorMessage, int remainingLockoutSeconds) {
            this.success = success;
            this.usedRecoveryCode = usedRecoveryCode;
            this.errorMessage = errorMessage;
            this.remainingLockoutSeconds = remainingLockoutSeconds;
        }

        public static VerificationResult success(boolean usedRecoveryCode) {
            return new VerificationResult(true, usedRecoveryCode, null, 0);
        }

        public static VerificationResult failure(String errorMessage) {
            return new VerificationResult(false, false, errorMessage, 0);
        }

        public static VerificationResult lockedOut(int seconds) {
            return new VerificationResult(false, false,
                    "Too many failed attempts. Security cooldown active for " + seconds + " seconds.", seconds);
        }

        public boolean isSuccess() { return success; }
        public boolean isUsedRecoveryCode() { return usedRecoveryCode; }
        public String getErrorMessage() { return errorMessage; }
        public int getRemainingLockoutSeconds() { return remainingLockoutSeconds; }
    }

    /**
     * Checks if Two-Factor Authentication is active and enforced for the given user.
     */
    public static boolean is2FAEnabled(int userId) {
        if (userId <= 0) return false;
        String sql = "SELECT is_enabled FROM user_2fa WHERE user_id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt("is_enabled") == 1;
                }
            }
        } catch (SQLException e) {
            System.err.println("Error checking 2FA status: " + e.getMessage());
        }
        return false;
    }

    /**
     * Generates a new cryptographically random Base32 secret for authenticator apps.
     */
    public static String generateNewSecret() {
        GoogleAuthenticatorKey key = GAUTH.createCredentials();
        return key.getKey();
    }

    /**
     * Constructs a standards-compliant otpauth:// URI.
     */
    public static String getOtpAuthUri(String username, String secret) {
        String cleanUser = (username != null && !username.trim().isEmpty()) ? username.trim() : "User";
        String encodedUser = URLEncoder.encode(cleanUser, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/SecureVault:" + encodedUser
                + "?secret=" + secret
                + "&issuer=SecureVault"
                + "&algorithm=SHA1"
                + "&digits=6"
                + "&period=30";
    }

    /**
     * Generates an offline QR code JavaFX Image from an otpauth URI.
     * Uses ZXing BitMatrix with pure black modules on white background,
     * standard quiet zone, and Medium error correction for 100% optical scanning reliability.
     */
    public static WritableImage generateQrCodeImage(String otpAuthUri, int width, int height) {
        try {
            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
            hints.put(EncodeHintType.MARGIN, 2);

            QRCodeWriter writer = new QRCodeWriter();
            BitMatrix bitMatrix = writer.encode(otpAuthUri, BarcodeFormat.QR_CODE, width, height, hints);

            int bmWidth = bitMatrix.getWidth();
            int bmHeight = bitMatrix.getHeight();
            WritableImage image = new WritableImage(bmWidth, bmHeight);
            PixelWriter pw = image.getPixelWriter();

            Color black = Color.rgb(0, 0, 0); // Pure black modules for optimal optical contrast
            Color white = Color.rgb(255, 255, 255); // Pure white background and quiet zone

            for (int y = 0; y < bmHeight; y++) {
                for (int x = 0; x < bmWidth; x++) {
                    pw.setColor(x, y, bitMatrix.get(x, y) ? black : white);
                }
            }
            return image;
        } catch (Exception e) {
            System.err.println("QR generation error: " + e.getMessage());
            return null;
        }
    }

    /**
     * Formats a Base32 secret key into space-separated 4-character chunks for human readability:
     * e.g. "TW42 XRTK TCAB PFC6 EBIN WGN4 7WNQ MEQE"
     */
    public static String formatSecretKeyForDisplay(String secret) {
        if (secret == null) return "";
        String clean = secret.replaceAll("\\s+", "").toUpperCase();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < clean.length(); i++) {
            if (i > 0 && i % 4 == 0) {
                sb.append(" ");
            }
            sb.append(clean.charAt(i));
        }
        return sb.toString();
    }

    /**
     * Validates a 6-digit TOTP code against a plaintext secret with clock-drift allowance.
     * Tolerates spaces and hyphens (e.g. "123 456" or "123-456").
     */
    public static boolean verifyTotpCode(String secret, String codeStr) {
        if (secret == null || codeStr == null) return false;
        String cleanCode = codeStr.replaceAll("[\\s-]+", "").trim();
        if (!cleanCode.matches("^\\d{6}$")) {
            return false;
        }
        try {
            int code = Integer.parseInt(cleanCode);
            return GAUTH.authorize(secret, code);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /**
     * Generates a batch of 8 cryptographically secure, random recovery codes (e.g. ABCD-EFGH).
     */
    public static List<String> generateRecoveryCodes() {
        List<String> codes = new ArrayList<>(RECOVERY_CODES_COUNT);
        for (int i = 0; i < RECOVERY_CODES_COUNT; i++) {
            StringBuilder sb = new StringBuilder();
            for (int c = 0; c < 8; c++) {
                if (c == 4) sb.append("-");
                int idx = SECURE_RANDOM.nextInt(RECOVERY_CODE_CHARS.length());
                sb.append(RECOVERY_CODE_CHARS.charAt(idx));
            }
            codes.add(sb.toString());
        }
        return Collections.unmodifiableList(codes);
    }

    /**
     * Normalizes a recovery code for comparison (uppercase, alphanumeric only).
     */
    public static String normalizeRecoveryCode(String code) {
        if (code == null) return "";
        return code.replaceAll("[^A-Za-z0-9]", "").toUpperCase().trim();
    }

    /**
     * Formats a raw 8-character normalized code into XXXX-XXXX for readable display.
     */
    public static String formatRecoveryCode(String raw) {
        String norm = normalizeRecoveryCode(raw);
        if (norm.length() == 8) {
            return norm.substring(0, 4) + "-" + norm.substring(4);
        }
        return norm;
    }

    /**
     * Enrolls and activates 2FA for a user.
     * Encrypts the secret at rest with AES-GCM and stores salted hashes of recovery codes.
     */
    public static boolean activateTwoFactor(int userId, String plainSecret, List<String> plainRecoveryCodes) {
        if (userId <= 0 || plainSecret == null || plainRecoveryCodes == null || plainRecoveryCodes.isEmpty()) {
            return false;
        }

        String encryptedSecret = EncryptionService.encrypt(plainSecret);

        String save2FaSql = "INSERT INTO user_2fa (user_id, totp_secret, is_enabled, updated_at) "
                + "VALUES (?, ?, 1, CURRENT_TIMESTAMP) "
                + "ON CONFLICT(user_id) DO UPDATE SET "
                + "totp_secret = excluded.totp_secret, is_enabled = 1, updated_at = CURRENT_TIMESTAMP;";

        String deleteOldCodesSql = "DELETE FROM user_recovery_codes WHERE user_id = ?";
        String insertCodeSql = "INSERT INTO user_recovery_codes (user_id, code_hash, used) VALUES (?, ?, 0)";

        try (Connection conn = DBConnection.getConnection()) {
            conn.setAutoCommit(false);
            try {
                // 1. Save user_2fa
                try (PreparedStatement ps = conn.prepareStatement(save2FaSql)) {
                    ps.setInt(1, userId);
                    ps.setString(2, encryptedSecret);
                    ps.executeUpdate();
                }

                // 2. Delete existing recovery codes
                try (PreparedStatement ps = conn.prepareStatement(deleteOldCodesSql)) {
                    ps.setInt(1, userId);
                    ps.executeUpdate();
                }

                // 3. Insert salted hashes of recovery codes
                try (PreparedStatement ps = conn.prepareStatement(insertCodeSql)) {
                    for (String code : plainRecoveryCodes) {
                        String normalized = normalizeRecoveryCode(code);
                        String hashed = EncryptionService.hashPassword(normalized);
                        ps.setInt(1, userId);
                        ps.setString(2, hashed);
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }

                conn.commit();
                resetRateLimit(userId);
                return true;
            } catch (SQLException ex) {
                conn.rollback();
                throw ex;
            } finally {
                conn.setAutoCommit(true);
            }
        } catch (SQLException e) {
            System.err.println("Error activating 2FA: " + e.getMessage());
            return false;
        }
    }

    /**
     * Authenticates an entered 2FA challenge (either a 6-digit TOTP code or an 8-character recovery code).
     * Protected against brute force by rate-limiting (lockout after 5 failures).
     */
    public static VerificationResult verifyChallenge(int userId, String input) {
        if (userId <= 0 || input == null || input.trim().isEmpty()) {
            return VerificationResult.failure("Code cannot be empty.");
        }

        // Check rate limiting first
        int lockoutSeconds = getRemainingLockoutSeconds(userId);
        if (lockoutSeconds > 0) {
            return VerificationResult.lockedOut(lockoutSeconds);
        }

        String cleanInput = input.trim();

        // 1. Check if input matches 6-digit TOTP code format (tolerate spaces and hyphens)
        if (cleanInput.replaceAll("[\\s-]+", "").matches("^\\d{6}$")) {
            String decryptedSecret = getDecryptedSecret(userId);
            if (decryptedSecret != null && verifyTotpCode(decryptedSecret, cleanInput)) {
                resetRateLimit(userId);
                return VerificationResult.success(false);
            }
        }

        // 2. Otherwise check if input matches a valid, unused recovery code
        String normRecovery = normalizeRecoveryCode(cleanInput);
        if (normRecovery.length() == 8) {
            if (verifyAndBurnRecoveryCode(userId, normRecovery)) {
                resetRateLimit(userId);
                return VerificationResult.success(true);
            }
        }

        // Record failure
        int remaining = recordFailedAttempt(userId);
        if (remaining > 0) {
            return VerificationResult.lockedOut(remaining);
        }

        int attemptsLeft = MAX_FAILED_ATTEMPTS - getConsecutiveFailures(userId);
        String msg = "Invalid verification code.";
        if (attemptsLeft > 0) {
            msg += " " + attemptsLeft + " attempt" + (attemptsLeft > 1 ? "s" : "") + " remaining.";
        }
        return VerificationResult.failure(msg);
    }

    /**
     * Checks an entered recovery code against active recovery code hashes,
     * immediately marking the matching code as used (burned) in an atomic transaction.
     */
    private static boolean verifyAndBurnRecoveryCode(int userId, String normalizedCode) {
        String selectSql = "SELECT id, code_hash FROM user_recovery_codes WHERE user_id = ? AND used = 0";
        String burnSql = "UPDATE user_recovery_codes SET used = 1, used_at = CURRENT_TIMESTAMP WHERE id = ?";

        try (Connection conn = DBConnection.getConnection()) {
            conn.setAutoCommit(false);
            try (PreparedStatement psSelect = conn.prepareStatement(selectSql)) {
                psSelect.setInt(1, userId);
                try (ResultSet rs = psSelect.executeQuery()) {
                    while (rs.next()) {
                        int codeId = rs.getInt("id");
                        String hash = rs.getString("code_hash");

                        if (EncryptionService.verifyPassword(normalizedCode, hash)) {
                            // Match! Burn code immediately
                            try (PreparedStatement psBurn = conn.prepareStatement(burnSql)) {
                                psBurn.setInt(1, codeId);
                                psBurn.executeUpdate();
                            }
                            conn.commit();
                            return true;
                        }
                    }
                }
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
        } catch (SQLException e) {
            System.err.println("Error verifying recovery code: " + e.getMessage());
        }
        return false;
    }

    /**
     * Retrieves the decrypted TOTP secret from storage for verification.
     */
    public static String getDecryptedSecret(int userId) {
        String sql = "SELECT totp_secret FROM user_2fa WHERE user_id = ? AND is_enabled = 1";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String encrypted = rs.getString("totp_secret");
                    return EncryptionService.decrypt(encrypted);
                }
            }
        } catch (SQLException e) {
            System.err.println("Error fetching 2FA secret: " + e.getMessage());
        }
        return null;
    }

    /**
     * Returns count of unused recovery codes remaining for the user.
     */
    public static int getRemainingRecoveryCodesCount(int userId) {
        String sql = "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used = 0";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt(1);
                }
            }
        } catch (SQLException e) {
            System.err.println("Error counting recovery codes: " + e.getMessage());
        }
        return 0;
    }

    /**
     * Regenerates a new set of 8 recovery codes. Replaces existing hashes in database.
     * Returns plaintext codes for one-time display to user.
     */
    public static List<String> regenerateRecoveryCodes(int userId) {
        if (!is2FAEnabled(userId)) return Collections.emptyList();

        List<String> newCodes = generateRecoveryCodes();
        String deleteSql = "DELETE FROM user_recovery_codes WHERE user_id = ?";
        String insertSql = "INSERT INTO user_recovery_codes (user_id, code_hash, used) VALUES (?, ?, 0)";

        try (Connection conn = DBConnection.getConnection()) {
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement psDel = conn.prepareStatement(deleteSql)) {
                    psDel.setInt(1, userId);
                    psDel.executeUpdate();
                }
                try (PreparedStatement psIns = conn.prepareStatement(insertSql)) {
                    for (String c : newCodes) {
                        String norm = normalizeRecoveryCode(c);
                        psIns.setInt(1, userId);
                        psIns.setString(2, EncryptionService.hashPassword(norm));
                        psIns.addBatch();
                    }
                    psIns.executeBatch();
                }
                conn.commit();
                return newCodes;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
        } catch (SQLException e) {
            System.err.println("Error regenerating recovery codes: " + e.getMessage());
            return Collections.emptyList();
        }
    }

    /**
     * Completely disables Two-Factor Authentication for the specified user and cleans up secrets/codes.
     */
    public static boolean disableTwoFactor(int userId) {
        if (userId <= 0) return false;

        String del2fa = "DELETE FROM user_2fa WHERE user_id = ?";
        String delCodes = "DELETE FROM user_recovery_codes WHERE user_id = ?";

        try (Connection conn = DBConnection.getConnection()) {
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps1 = conn.prepareStatement(del2fa)) {
                    ps1.setInt(1, userId);
                    ps1.executeUpdate();
                }
                try (PreparedStatement ps2 = conn.prepareStatement(delCodes)) {
                    ps2.setInt(1, userId);
                    ps2.executeUpdate();
                }
                conn.commit();
                resetRateLimit(userId);
                return true;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
        } catch (SQLException e) {
            System.err.println("Error disabling 2FA: " + e.getMessage());
            return false;
        }
    }

    // --- RATE LIMITING HELPERS ---

    private static synchronized int recordFailedAttempt(int userId) {
        long now = System.currentTimeMillis();
        FailedAttemptState state = RATE_LIMIT_MAP.get(userId);
        if (state == null) {
            state = new FailedAttemptState(1, 0);
            RATE_LIMIT_MAP.put(userId, state);
            return 0;
        }

        if (state.lockoutUntil > now) {
            return (int) Math.ceil((state.lockoutUntil - now) / 1000.0);
        }

        state.failures++;
        if (state.failures >= MAX_FAILED_ATTEMPTS) {
            state.lockoutUntil = now + LOCKOUT_DURATION_MS;
            return (int) (LOCKOUT_DURATION_MS / 1000);
        }
        return 0;
    }

    public static synchronized int getRemainingLockoutSeconds(int userId) {
        FailedAttemptState state = RATE_LIMIT_MAP.get(userId);
        if (state == null) return 0;
        long now = System.currentTimeMillis();
        if (state.lockoutUntil > now) {
            return (int) Math.ceil((state.lockoutUntil - now) / 1000.0);
        }
        return 0;
    }

    private static synchronized int getConsecutiveFailures(int userId) {
        FailedAttemptState state = RATE_LIMIT_MAP.get(userId);
        return state != null ? state.failures : 0;
    }

    public static synchronized void resetRateLimit(int userId) {
        RATE_LIMIT_MAP.remove(userId);
    }
}
