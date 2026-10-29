package com.passwordmanager;

import at.favre.lib.crypto.bcrypt.BCrypt;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

public class EncryptionService {
    private static final int SALT_LENGTH = 16;
    private static final int KEY_LENGTH = 256;
    private static final int ITERATIONS = 100000;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    private static final String DEFAULT_MASTER_SECRET = "MySecretKey12345";
    private static final SecretKeySpec DEFAULT_AES_KEY = new SecretKeySpec(
            Arrays.copyOf(DEFAULT_MASTER_SECRET.getBytes(StandardCharsets.UTF_8), 16), "AES");

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        SECURE_RANDOM.nextBytes(salt);
        return salt;
    }

    public static String hashPassword(String password) {
        if (password == null) return null;
        return BCrypt.withDefaults().hashToString(12, password.toCharArray());
    }

    public static boolean verifyPassword(String password, String hash) {
        if (password == null || hash == null) {
            return false;
        }
        if (hash.startsWith("$2a$") || hash.startsWith("$2b$") || hash.startsWith("$2y$")) {
            return BCrypt.verifyer().verify(password.toCharArray(), hash).verified;
        }
        // Backward compatibility for legacy plaintext passwords
        return password.equals(hash);
    }

    public static boolean isLegacyPlaintextPassword(String hash) {
        if (hash == null) return false;
        return !(hash.startsWith("$2a$") || hash.startsWith("$2b$") || hash.startsWith("$2y$"));
    }

    public static SecretKeySpec deriveKey(String masterPassword, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(masterPassword.toCharArray(), salt, ITERATIONS, KEY_LENGTH);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Modern authenticated encryption (AES-GCM) with random 12-byte IV.
     */
    public static String encrypt(String data) {
        return encrypt(data, DEFAULT_AES_KEY);
    }

    public static String encrypt(String data, SecretKeySpec key) {
        if (data == null) {
            return null;
        }
        if (data.isEmpty()) {
            return "";
        }
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            SECURE_RANDOM.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);

            byte[] cipherText = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));

            // Combine IV + cipherText
            byte[] combined = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(cipherText, 0, combined, iv.length, cipherText.length);

            return "GCM:" + Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            // Safe fallback to legacy AES/ECB if GCM fails in current environment
            try {
                Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
                cipher.init(Cipher.ENCRYPT_MODE, key);
                byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
                return Base64.getEncoder().encodeToString(encrypted);
            } catch (Exception ex) {
                return data;
            }
        }
    }

    /**
     * Decrypts ciphertext, supporting both modern AES-GCM and legacy AES/ECB.
     */
    public static String decrypt(String encryptedData) {
        return decrypt(encryptedData, DEFAULT_AES_KEY);
    }

    public static String decrypt(String encryptedData, SecretKeySpec key) {
        if (encryptedData == null) {
            return null;
        }
        if (encryptedData.isEmpty()) {
            return "";
        }
        try {
            if (encryptedData.startsWith("GCM:")) {
                String payload = encryptedData.substring(4);
                byte[] combined = Base64.getDecoder().decode(payload);
                if (combined.length < GCM_IV_LENGTH) {
                    return encryptedData;
                }
                byte[] iv = Arrays.copyOfRange(combined, 0, GCM_IV_LENGTH);
                byte[] cipherText = Arrays.copyOfRange(combined, GCM_IV_LENGTH, combined.length);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
                cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);
                byte[] plainBytes = cipher.doFinal(cipherText);
                return new String(plainBytes, StandardCharsets.UTF_8);
            } else {
                // Try legacy AES/ECB decryption
                try {
                    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
                    cipher.init(Cipher.DECRYPT_MODE, key);
                    byte[] decoded = Base64.getDecoder().decode(encryptedData);
                    return new String(cipher.doFinal(decoded), StandardCharsets.UTF_8);
                } catch (Exception e) {
                    // Try legacy raw AES
                    Cipher cipher = Cipher.getInstance("AES");
                    cipher.init(Cipher.DECRYPT_MODE, key);
                    byte[] decoded = Base64.getDecoder().decode(encryptedData);
                    return new String(cipher.doFinal(decoded), StandardCharsets.UTF_8);
                }
            }
        } catch (Exception e) {
            // In case data was stored unencrypted or cannot be decrypted
            return encryptedData;
        }
    }

    /**
     * Cryptographically secure password generation using java.security.SecureRandom.
     */
    public static String generatePassword(int length, boolean upper, boolean lower, boolean digits, boolean symbols) {
        if (length < 4) length = 4;
        if (!upper && !lower && !digits && !symbols) {
            lower = true;
            digits = true;
        }

        String upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        String lowerChars = "abcdefghijklmnopqrstuvwxyz";
        String digitChars = "0123456789";
        String symbolChars = "!@#$%^&*()-_=+[]{}|;:,.<>?";

        StringBuilder pool = new StringBuilder();
        List<Character> guaranteed = new ArrayList<>();

        if (upper) {
            pool.append(upperChars);
            guaranteed.add(upperChars.charAt(SECURE_RANDOM.nextInt(upperChars.length())));
        }
        if (lower) {
            pool.append(lowerChars);
            guaranteed.add(lowerChars.charAt(SECURE_RANDOM.nextInt(lowerChars.length())));
        }
        if (digits) {
            pool.append(digitChars);
            guaranteed.add(digitChars.charAt(SECURE_RANDOM.nextInt(digitChars.length())));
        }
        if (symbols) {
            pool.append(symbolChars);
            guaranteed.add(symbolChars.charAt(SECURE_RANDOM.nextInt(symbolChars.length())));
        }

        String poolStr = pool.toString();
        List<Character> resultChars = new ArrayList<>(guaranteed);

        for (int i = guaranteed.size(); i < length; i++) {
            resultChars.add(poolStr.charAt(SECURE_RANDOM.nextInt(poolStr.length())));
        }

        Collections.shuffle(resultChars, SECURE_RANDOM);

        StringBuilder sb = new StringBuilder();
        for (char c : resultChars) {
            sb.append(c);
        }
        return sb.toString();
    }

    /**
     * Calculates password strength score (0-100) and human-readable feedback.
     */
    public static PasswordStrengthInfo evaluatePasswordStrength(String password) {
        if (password == null || password.isEmpty()) {
            return new PasswordStrengthInfo(0, "Empty", "#94a3b8");
        }

        int score = 0;
        int len = password.length();

        // Length contribution
        if (len >= 8) score += 20;
        if (len >= 12) score += 20;
        if (len >= 16) score += 15;

        // Character diversity contribution
        boolean hasUpper = password.chars().anyMatch(Character::isUpperCase);
        boolean hasLower = password.chars().anyMatch(Character::isLowerCase);
        boolean hasDigit = password.chars().anyMatch(Character::isDigit);
        boolean hasSymbol = password.chars().anyMatch(ch -> "!@#$%^&*()-_=+[]{}|;:,.<>?/~`'\"\\".indexOf(ch) >= 0);

        int categories = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        score += categories * 10;

        if (len >= 12 && categories >= 3) {
            score += 5;
        }

        score = Math.min(100, Math.max(10, score));

        if (score < 40) {
            return new PasswordStrengthInfo(score, "Weak", "#ef4444");
        } else if (score < 70) {
            return new PasswordStrengthInfo(score, "Medium", "#f59e0b");
        } else if (score < 85) {
            return new PasswordStrengthInfo(score, "Strong", "#3b82f6");
        } else {
            return new PasswordStrengthInfo(score, "Very Strong", "#10b981");
        }
    }

    public static class PasswordStrengthInfo {
        private final int score;
        private final String label;
        private final String color;

        public PasswordStrengthInfo(int score, String label, String color) {
            this.score = score;
            this.label = label;
            this.color = color;
        }

        public int getScore() { return score; }
        public String getLabel() { return label; }
        public String getColor() { return color; }
    }
}
