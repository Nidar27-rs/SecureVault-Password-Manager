package com.passwordmanager;

import at.favre.lib.crypto.bcrypt.BCrypt;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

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

    private static final String[] COMMON_PASSWORDS = {
            "password", "123456", "12345678", "123456789", "qwerty", "admin", "welcome",
            "letmein", "iloveyou", "monkey", "dragon", "master", "sunshine", "princess",
            "football", "login", "secret", "pass123", "abc123", "default", "changeme", "guest"
    };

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
     * Enforces length between 6 and 32 characters.
     * Ensures every selected character category appears at least once in the generated password.
     * Throws IllegalArgumentException if no categories are selected.
     */
    public static String generatePassword(int length, boolean upper, boolean lower, boolean digits, boolean symbols) {
        if (!upper && !lower && !digits && !symbols) {
            throw new IllegalArgumentException("At least one character category must be selected.");
        }
        if (length < 6) length = 6;
        if (length > 32) length = 32;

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
     * Evaluates length, character category variety, repetitions, predictable patterns,
     * and common dictionary words. Length alone is never sufficient to describe a password as secure.
     */
    public static PasswordStrengthInfo evaluatePasswordStrength(String password) {
        if (password == null || password.isEmpty()) {
            return new PasswordStrengthInfo(0, "Empty", "#64748b", "Enter a password to evaluate strength.");
        }

        int len = password.length();
        int score = 0;
        List<String> suggestions = new ArrayList<>();

        // 1. Length baseline
        if (len < 6) {
            score += 5;
        } else if (len < 8) {
            score += 15;
        } else if (len < 10) {
            score += 25;
        } else if (len < 12) {
            score += 35;
        } else if (len < 16) {
            score += 45;
        } else if (len < 20) {
            score += 55;
        } else {
            score += 65;
        }

        // 2. Character category diversity
        boolean hasUpper = password.chars().anyMatch(Character::isUpperCase);
        boolean hasLower = password.chars().anyMatch(Character::isLowerCase);
        boolean hasDigit = password.chars().anyMatch(Character::isDigit);
        boolean hasSymbol = password.chars().anyMatch(ch -> "!@#$%^&*()-_=+[]{}|;:,.<>?/~`'\"\\".indexOf(ch) >= 0);

        int categories = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);

        if (categories == 2) {
            score += 10;
        } else if (categories == 3) {
            score += 20;
        } else if (categories >= 4) {
            score += 30;
        }

        // 3. Unique character variety & repetition penalties
        long uniqueChars = password.chars().distinct().count();
        double uniqueRatio = (double) uniqueChars / len;
        if (uniqueRatio < 0.4) {
            score -= 25;
            suggestions.add("Avoid repeating the same characters.");
        } else if (uniqueRatio < 0.6) {
            score -= 10;
        } else if (uniqueRatio >= 0.8 && len >= 10) {
            score += 5;
        }

        // 4. Consecutive repeated characters (3+ identical characters in a row)
        int repeatCount = 0;
        for (int i = 0; i < len - 2; i++) {
            if (password.charAt(i) == password.charAt(i + 1) && password.charAt(i) == password.charAt(i + 2)) {
                repeatCount++;
            }
        }
        if (repeatCount > 0) {
            score -= (repeatCount * 12);
            if (!suggestions.contains("Avoid repeating identical characters.")) {
                suggestions.add("Avoid repeating identical characters.");
            }
        }

        // 5. Sequential character patterns (e.g. 'abc', '123', '321')
        boolean hasSequential = false;
        String lowerPwd = password.toLowerCase();
        for (int i = 0; i < lowerPwd.length() - 2; i++) {
            char c1 = lowerPwd.charAt(i);
            char c2 = lowerPwd.charAt(i + 1);
            char c3 = lowerPwd.charAt(i + 2);
            if ((c2 == c1 + 1 && c3 == c2 + 1) || (c2 == c1 - 1 && c3 == c2 - 1)) {
                hasSequential = true;
                break;
            }
        }
        if (hasSequential) {
            score -= 15;
            suggestions.add("Avoid sequential patterns (e.g. '123' or 'abc').");
        }

        // 6. Common passwords and predictable dictionary words
        boolean hasCommon = false;
        for (String pattern : COMMON_PASSWORDS) {
            if (lowerPwd.contains(pattern)) {
                hasCommon = true;
                score -= 30;
                suggestions.add("Avoid common words like '" + pattern + "'.");
                break;
            }
        }

        // Critical Security Guardrails:
        // A. Single character category CANNOT be Medium, Strong, or Very Strong regardless of length!
        if (categories == 1) {
            score = Math.min(score, 25);
        } else if (categories == 2) {
            score = Math.min(score, 50);
        }

        // B. Common dictionary words are capped
        if (hasCommon) {
            score = Math.min(score, 45);
        }

        // C. Very short passwords (< 8) are capped
        if (len < 8) {
            score = Math.min(score, 40);
        }

        // Clamping score between 5 and 100
        score = Math.max(5, Math.min(100, score));

        // Add constructive improvement suggestions if not yet Strong
        if (score < 70) {
            if (len < 12) suggestions.add("Increase length to at least 12 characters.");
            if (!hasUpper) suggestions.add("Add uppercase letters (A-Z).");
            if (!hasLower) suggestions.add("Add lowercase letters (a-z).");
            if (!hasDigit) suggestions.add("Add numbers (0-9).");
            if (!hasSymbol) suggestions.add("Add special symbols (!@#$).");
        }

        String primarySuggestion = suggestions.isEmpty()
                ? "✓ Excellent password! High cryptographic entropy."
                : suggestions.get(0);

        String label;
        String color;

        if (score < 25) {
            label = "Very Weak";
            color = "#ef4444";
        } else if (score < 50) {
            label = "Weak";
            color = "#f87171";
        } else if (score < 70) {
            label = "Medium";
            color = "#f59e0b";
        } else if (score < 85) {
            label = "Strong";
            color = "#3b82f6";
        } else {
            label = "Very Strong";
            color = "#10b981";
        }

        return new PasswordStrengthInfo(score, label, color, primarySuggestion, suggestions);
    }

    public static class PasswordStrengthInfo {
        private final int score;
        private final String label;
        private final String color;
        private final String suggestion;
        private final List<String> allSuggestions;

        public PasswordStrengthInfo(int score, String label, String color) {
            this(score, label, color, "", Collections.emptyList());
        }

        public PasswordStrengthInfo(int score, String label, String color, String suggestion) {
            this(score, label, color, suggestion, Collections.singletonList(suggestion));
        }

        public PasswordStrengthInfo(int score, String label, String color, String suggestion, List<String> allSuggestions) {
            this.score = score;
            this.label = label;
            this.color = color;
            this.suggestion = suggestion != null ? suggestion : "";
            this.allSuggestions = allSuggestions != null ? allSuggestions : Collections.emptyList();
        }

        public int getScore() { return score; }
        public String getLabel() { return label; }
        public String getColor() { return color; }
        public String getSuggestion() { return suggestion; }
        public List<String> getAllSuggestions() { return allSuggestions; }
    }
}
