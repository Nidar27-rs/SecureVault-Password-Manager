package com.passwordmanager;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.List;

public class SystemIntegrationTest {

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("==================================================");
        System.out.println("  STARTING SYSTEM INTEGRATION TESTS (SecureVault) ");
        System.out.println("==================================================");

        try {
            DBConnection.initDatabase();

            testEncryptionAndDecryption();
            testPasswordGenerationAndStrength();
            testUserAuthenticationAndLegacyMigration();
            testVaultItemLifecycleLogin();
            testVaultItemLifecycleCard();
            testVaultItemLifecycleIdentity();
            testVaultItemLifecycleNote();
            testVaultItemLifecycleSSHKey();
            testUserIsolation();
            testSecurityReporting();

            System.out.println("==================================================");
            System.out.println("  TESTS RUN: " + testsRun + " | PASSED: " + testsPassed + " | FAILED: " + (testsRun - testsPassed));
            System.out.println("==================================================");

            if (testsRun == testsPassed) {
                System.out.println("SUCCESS: ALL SYSTEM TESTS COMPLETED SUCCESSFULLY!");
                System.exit(0);
            } else {
                System.err.println("FAILURE: SOME TESTS FAILED!");
                System.exit(1);
            }
        } catch (Throwable t) {
            System.err.println("FATAL ERROR IN TEST SUITE: " + t.getMessage());
            t.printStackTrace();
            System.exit(1);
        }
    }

    private static void assertEquals(String testName, Object expected, Object actual) {
        testsRun++;
        if (expected == null && actual == null) {
            testsPassed++;
            System.out.println("  [PASS] " + testName);
        } else if (expected != null && expected.equals(actual)) {
            testsPassed++;
            System.out.println("  [PASS] " + testName);
        } else {
            System.err.println("  [FAIL] " + testName + " | Expected: <" + expected + "> but got: <" + actual + ">");
        }
    }

    private static void assertTrue(String testName, boolean condition) {
        testsRun++;
        if (condition) {
            testsPassed++;
            System.out.println("  [PASS] " + testName);
        } else {
            System.err.println("  [FAIL] " + testName + " | Condition was FALSE");
        }
    }

    private static void testEncryptionAndDecryption() {
        System.out.println("\n--- 1. Testing Encryption & Decryption (AES-GCM & Legacy) ---");
        String secret = "MyConfidentialPassword!#123";
        String encrypted = EncryptionService.encrypt(secret);

        assertTrue("Encrypted string starts with GCM:", encrypted != null && encrypted.startsWith("GCM:"));
        assertTrue("Encrypted string is not equal to plaintext", !secret.equals(encrypted));

        String decrypted = EncryptionService.decrypt(encrypted);
        assertEquals("Decrypted matches original secret", secret, decrypted);

        // Null and empty safety
        assertEquals("Null encryption safety", null, EncryptionService.encrypt(null));
        assertEquals("Empty encryption safety", "", EncryptionService.encrypt(""));
        assertEquals("Null decryption safety", null, EncryptionService.decrypt(null));
        assertEquals("Empty decryption safety", "", EncryptionService.decrypt(""));

        // BCrypt hashing
        String hash = EncryptionService.hashPassword(secret);
        assertTrue("BCrypt hash starts with $2a$ or $2b$", hash.startsWith("$2a$") || hash.startsWith("$2b$"));
        assertTrue("Verify correct password against hash", EncryptionService.verifyPassword(secret, hash));
        assertTrue("Reject wrong password against hash", !EncryptionService.verifyPassword("WrongPassword123", hash));

        // Legacy plaintext verify fallback
        assertTrue("Verify legacy plaintext password", EncryptionService.verifyPassword("plain123", "plain123"));
    }

    private static void testPasswordGenerationAndStrength() {
        System.out.println("\n--- 2. Testing Password Generator & Strength Evaluation ---");
        String pwd = EncryptionService.generatePassword(16, true, true, true, true);
        assertEquals("Generated password length is 16", 16, pwd.length());

        boolean hasUpper = pwd.chars().anyMatch(Character::isUpperCase);
        boolean hasLower = pwd.chars().anyMatch(Character::isLowerCase);
        boolean hasDigit = pwd.chars().anyMatch(Character::isDigit);
        boolean hasSymbol = pwd.chars().anyMatch(ch -> "!@#$%^&*()-_=+[]{}|;:,.<>?".indexOf(ch) >= 0);
        assertTrue("Every selected category appears in generated password", hasUpper && hasLower && hasDigit && hasSymbol);

        // Test generator rejection when no categories selected
        boolean threwExceptionOnNoCategories = false;
        try {
            EncryptionService.generatePassword(16, false, false, false, false);
        } catch (IllegalArgumentException e) {
            threwExceptionOnNoCategories = true;
        }
        assertTrue("Throws IllegalArgumentException when no categories selected", threwExceptionOnNoCategories);

        // Strength evaluation tests
        EncryptionService.PasswordStrengthInfo strongInfo = EncryptionService.evaluatePasswordStrength(pwd);
        assertTrue("Generated password has Strong/Very Strong rating", strongInfo.getScore() >= 70);

        EncryptionService.PasswordStrengthInfo veryWeakInfo = EncryptionService.evaluatePasswordStrength("12345");
        assertEquals("Short simple password rating is Very Weak", "Very Weak", veryWeakInfo.getLabel());
        assertTrue("Suggestions provided for weak password", veryWeakInfo.getSuggestion() != null && !veryWeakInfo.getSuggestion().isEmpty());

        // Length alone rule verification
        EncryptionService.PasswordStrengthInfo repeatedLong = EncryptionService.evaluatePasswordStrength("aaaaaaaaaaaaaaaa");
        assertEquals("16 identical characters is Very Weak (not secure by length alone)", "Very Weak", repeatedLong.getLabel());

        EncryptionService.PasswordStrengthInfo sequentialLong = EncryptionService.evaluatePasswordStrength("1234567890123456");
        assertEquals("16 sequential digits is Very Weak (not secure by length alone)", "Very Weak", sequentialLong.getLabel());

        EncryptionService.PasswordStrengthInfo dictionaryWeak = EncryptionService.evaluatePasswordStrength("password");
        assertEquals("Common word 'password' is Very Weak", "Very Weak", dictionaryWeak.getLabel());
    }

    private static void testUserAuthenticationAndLegacyMigration() throws Exception {
        System.out.println("\n--- 3. Testing User Authentication & Legacy Migration ---");
        String testUser = "integration_test_user_" + System.currentTimeMillis();
        String plainPassword = "TestSecretPassword#456";

        try (Connection conn = DBConnection.getConnection()) {
            // Insert legacy user with plain text password
            try (PreparedStatement ps = conn.prepareStatement("INSERT INTO users (username, password) VALUES (?, ?)")) {
                ps.setString(1, testUser);
                ps.setString(2, plainPassword); // Plaintext intentionally
                ps.executeUpdate();
            }

            // Retrieve inserted user ID
            int testUserId = -1;
            try (PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE username = ?")) {
                ps.setString(1, testUser);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) testUserId = rs.getInt(1);
                }
            }
            assertTrue("Test user created", testUserId > 0);

            // Verify authentication matches
            assertTrue("Legacy plain password verifies", EncryptionService.verifyPassword(plainPassword, plainPassword));

            // Upgrade user password to BCrypt
            VaultService.upgradeUserPasswordIfLegacy(testUserId, plainPassword);

            // Verify stored password in DB is now hashed
            String storedDbPass = "";
            try (PreparedStatement ps = conn.prepareStatement("SELECT password FROM users WHERE id = ?")) {
                ps.setInt(1, testUserId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) storedDbPass = rs.getString(1);
                }
            }
            assertTrue("Upgraded password is now BCrypt hash", storedDbPass.startsWith("$2a$") || storedDbPass.startsWith("$2b$"));
            assertTrue("User can still authenticate with BCrypt hash", EncryptionService.verifyPassword(plainPassword, storedDbPass));
        }
    }

    private static void testVaultItemLifecycleLogin() {
        System.out.println("\n--- 4. Testing Vault Item: Login Credential Lifecycle ---");
        int testUserId = 1; // Shyam

        LoginItem login = new LoginItem(testUserId, "Test AWS Console", "dev_admin", "SuperP@ssw0rd!999", "https://aws.amazon.com", "TOTP789", true, "Prod root account");
        boolean saved = VaultService.saveItem(login);
        assertTrue("Login item saved successfully", saved);
        assertTrue("Item was assigned positive ID", login.getId() > 0);

        List<VaultItem> items = VaultService.getItemsForUser(testUserId);
        LoginItem retrieved = null;
        for (VaultItem it : items) {
            if (it.getId() == login.getId() && it instanceof LoginItem li) {
                retrieved = li;
                break;
            }
        }
        assertTrue("Retrieved saved login item", retrieved != null);
        assertEquals("Retrieved name matches", "Test AWS Console", retrieved.getName());
        assertEquals("Retrieved username matches", "dev_admin", retrieved.getUsername());
        assertEquals("Retrieved decrypted password matches", "SuperP@ssw0rd!999", retrieved.getPassword());
        assertEquals("Retrieved URL matches", "https://aws.amazon.com", retrieved.getUrl());
        assertEquals("Retrieved TOTP matches", "TOTP789", retrieved.getTotp());
        assertTrue("Retrieved favorite status is true", retrieved.isFavorite());

        // Update login item
        retrieved.setUsername("updated_admin");
        retrieved.setPassword("NewSuperSecret#123");
        boolean updated = VaultService.updateItem(retrieved);
        assertTrue("Login item updated successfully", updated);

        List<VaultItem> itemsAfterUpdate = VaultService.getItemsForUser(testUserId);
        for (VaultItem it : itemsAfterUpdate) {
            if (it.getId() == login.getId() && it instanceof LoginItem li) {
                assertEquals("Updated username matches", "updated_admin", li.getUsername());
                assertEquals("Updated password matches", "NewSuperSecret#123", li.getPassword());
                break;
            }
        }

        // Delete item
        boolean deleted = VaultService.deleteItem(login.getId(), testUserId);
        assertTrue("Login item deleted successfully", deleted);
    }

    private static void testVaultItemLifecycleCard() {
        System.out.println("\n--- 5. Testing Vault Item: Payment Card Lifecycle ---");
        int testUserId = 1;

        CardItem card = new CardItem(testUserId, "Test Visa Platinum", "John Doe", "Visa", "4111222233334444", 11, 2028, "789", false, "Personal travel card");
        boolean saved = VaultService.saveItem(card);
        assertTrue("Card item saved successfully", saved);

        List<VaultItem> items = VaultService.getItemsForUser(testUserId);
        CardItem retrieved = null;
        for (VaultItem it : items) {
            if (it.getId() == card.getId() && it instanceof CardItem ci) {
                retrieved = ci;
                break;
            }
        }
        assertTrue("Retrieved saved card item", retrieved != null);
        assertEquals("Retrieved cardholder matches", "John Doe", retrieved.getCardholderName());
        assertEquals("Retrieved brand matches", "Visa", retrieved.getBrand());
        assertEquals("Retrieved decrypted card number matches", "4111222233334444", retrieved.getCardNumber());
        assertEquals("Retrieved expiry month matches", 11, retrieved.getExpiryMonth());
        assertEquals("Retrieved expiry year matches", 2028, retrieved.getExpiryYear());
        assertEquals("Retrieved decrypted CVV matches", "789", retrieved.getCvv());
        assertEquals("Masked card number displays safely", "•••• •••• •••• 4444", retrieved.getMaskedCardNumber());

        VaultService.deleteItem(card.getId(), testUserId);
    }

    private static void testVaultItemLifecycleIdentity() {
        System.out.println("\n--- 6. Testing Vault Item: Identity Profile Lifecycle ---");
        int testUserId = 1;

        IdentityItem identity = new IdentityItem(testUserId, "Test Personal Profile", "Mr", "Bruce", "T", "Wayne",
                "batman", "Wayne Enterprises", "123-45-6789", "PASS98765", "LIC445566",
                "bruce@wayne.com", "+1-555-0199", "1007 Mountain Drive", "Penthouse",
                "Gotham", "NJ", "07001", "USA", true, "Confidential ID");

        boolean saved = VaultService.saveItem(identity);
        assertTrue("Identity item saved successfully", saved);

        List<VaultItem> items = VaultService.getItemsForUser(testUserId);
        IdentityItem retrieved = null;
        for (VaultItem it : items) {
            if (it.getId() == identity.getId() && it instanceof IdentityItem ii) {
                retrieved = ii;
                break;
            }
        }
        assertTrue("Retrieved saved identity item", retrieved != null);
        assertEquals("Retrieved first name matches", "Bruce", retrieved.getFirstName());
        assertEquals("Retrieved decrypted SSN matches", "123-45-6789", retrieved.getSsn());
        assertEquals("Retrieved decrypted Passport matches", "PASS98765", retrieved.getPassportNumber());
        assertEquals("Retrieved email matches", "bruce@wayne.com", retrieved.getEmail());

        VaultService.deleteItem(identity.getId(), testUserId);
    }

    private static void testVaultItemLifecycleNote() {
        System.out.println("\n--- 7. Testing Vault Item: Secure Note Lifecycle ---");
        int testUserId = 1;

        NoteItem note = new NoteItem(testUserId, "Test Safe Combination", "32-14-88-02 Inner Vault", true, "Office safe");
        boolean saved = VaultService.saveItem(note);
        assertTrue("Note item saved successfully", saved);

        List<VaultItem> items = VaultService.getItemsForUser(testUserId);
        NoteItem retrieved = null;
        for (VaultItem it : items) {
            if (it.getId() == note.getId() && it instanceof NoteItem ni) {
                retrieved = ni;
                break;
            }
        }
        assertTrue("Retrieved saved note item", retrieved != null);
        assertEquals("Retrieved decrypted note text matches", "32-14-88-02 Inner Vault", retrieved.getNoteText());

        VaultService.deleteItem(note.getId(), testUserId);
    }

    private static void testVaultItemLifecycleSSHKey() {
        System.out.println("\n--- 8. Testing Vault Item: SSH Key Lifecycle ---");
        int testUserId = 1;

        SSHKeyItem ssh = new SSHKeyItem(testUserId, "Test Production Key", "-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END OPENSSH PRIVATE KEY-----", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB", "prod.server.internal", false, "Server access");
        boolean saved = VaultService.saveItem(ssh);
        assertTrue("SSH Key item saved successfully", saved);

        List<VaultItem> items = VaultService.getItemsForUser(testUserId);
        SSHKeyItem retrieved = null;
        for (VaultItem it : items) {
            if (it.getId() == ssh.getId() && it instanceof SSHKeyItem si) {
                retrieved = si;
                break;
            }
        }
        assertTrue("Retrieved saved SSH key item", retrieved != null);
        assertTrue("Retrieved decrypted private key contains header", retrieved.getPrivateKey().contains("BEGIN OPENSSH PRIVATE KEY"));
        assertEquals("Retrieved host matches", "prod.server.internal", retrieved.getHost());

        VaultService.deleteItem(ssh.getId(), testUserId);
    }

    private static void testUserIsolation() {
        System.out.println("\n--- 9. Testing User Isolation (Cross-Account Protection) ---");
        int user1 = 1;
        int user2 = 2;

        LoginItem user1Item = new LoginItem(user1, "User1 Private Item", "u1", "u1pass", "", "", false, "");
        VaultService.saveItem(user1Item);

        // User 2 queries their items
        List<VaultItem> user2Items = VaultService.getItemsForUser(user2);
        boolean user2SeesUser1Item = false;
        for (VaultItem it : user2Items) {
            if (it.getId() == user1Item.getId()) {
                user2SeesUser1Item = true;
                break;
            }
        }
        assertTrue("User 2 CANNOT see User 1's vault item", !user2SeesUser1Item);

        // User 2 attempts to delete User 1's item
        boolean user2DeletedUser1 = VaultService.deleteItem(user1Item.getId(), user2);
        assertTrue("User 2 CANNOT delete User 1's item", !user2DeletedUser1);

        // Cleanup
        VaultService.deleteItem(user1Item.getId(), user1);
    }

    private static void testSecurityReporting() {
        System.out.println("\n--- 10. Testing Security Health Reporting ---");
        int testUserId = 1;

        LoginItem strongLogin = new LoginItem(testUserId, "Strong Service", "user", "Kx8#mP2$vQ9@zL1!", "", "", false, "");
        LoginItem weakLogin = new LoginItem(testUserId, "Weak Service", "user", "123", "", "", false, "");
        VaultService.saveItem(strongLogin);
        VaultService.saveItem(weakLogin);

        VaultService.SecurityReport report = VaultService.getSecurityReport(testUserId);
        assertTrue("Report detected at least 1 weak password", report.getWeakCount() >= 1);
        assertTrue("Report calculated overall health score <= 100", report.getHealthScore() <= 100);

        VaultService.deleteItem(strongLogin.getId(), testUserId);
        VaultService.deleteItem(weakLogin.getId(), testUserId);
    }
}
