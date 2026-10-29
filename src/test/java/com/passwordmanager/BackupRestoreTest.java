package com.passwordmanager;

import javafx.application.Platform;
import org.junit.jupiter.api.*;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class BackupRestoreTest {

    private static int testUserId;
    private static final String TEST_USERNAME = "test_backup_restore_user";
    private static final String TEST_PASSWORD = "MasterTestPassword#2026!";
    private static final String BACKUP_PASSWORD = "CorrectBackupPassword#999!";

    private static File tempBackupFile;

    @BeforeAll
    static void initSuite() throws Exception {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}

        DBConnection.initDatabase();

        // Setup clean dedicated test user
        try (Connection conn = DBConnection.getConnection()) {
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
        }
        assertTrue(testUserId > 0, "Test user ID must be valid");

        tempBackupFile = File.createTempFile("securevault_test_backup", ".svbackup");
        tempBackupFile.deleteOnExit();
    }

    @AfterAll
    static void cleanupSuite() {
        if (tempBackupFile != null && tempBackupFile.exists()) {
            tempBackupFile.delete();
        }
        try (Connection conn = DBConnection.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM users WHERE username = ?")) {
                ps.setString(1, TEST_USERNAME);
                ps.executeUpdate();
            }
        } catch (SQLException ignored) {}
    }

    @Test
    @Order(1)
    @DisplayName("Test 1: Empty Vault Backup & Zero-Item Payload Safety")
    void testEmptyVaultBackup() throws Exception {
        // Vault is currently empty for testUserId
        assertEquals(0, VaultService.getItemsForUser(testUserId).size());

        File emptyBackupFile = File.createTempFile("empty_vault_backup", ".svbackup");
        emptyBackupFile.deleteOnExit();

        BackupService.BackupResult result = BackupService.createBackup(testUserId, BACKUP_PASSWORD, emptyBackupFile);
        assertTrue(result.isSuccess(), "Empty vault backup must succeed");
        assertEquals(0, result.getItemCount(), "Item count must be 0");
        assertTrue(emptyBackupFile.length() > 0, "Backup envelope must be written to disk");

        // Inspect the empty vault backup
        BackupService.BackupPreview preview = BackupService.inspectBackup(emptyBackupFile, BACKUP_PASSWORD);
        assertTrue(preview.isValid());
        assertEquals(0, preview.getItemCount());
        assertEquals(TEST_USERNAME, preview.getVaultOwner());
    }

    @Test
    @Order(2)
    @DisplayName("Test 2: Successful Backup and Restore Round Trip with Diverse Items")
    void testBackupAndRestoreRoundTrip() throws Exception {
        // Insert sample items of diverse types
        LoginItem login = new LoginItem(testUserId, "GitHub Work", "shyam_work", "SuperSecretToken#123", "https://github.com", "", true, "Developer account");
        CardItem card = new CardItem(testUserId, "Corporate Visa", "Shyam Sundar", "Visa", "4111222233334444", 11, 2028, "789", false, "Corporate expense");
        NoteItem note = new NoteItem(testUserId, "Server Recovery Notes", "Root recovery keys stored in safe location.", false, "Confidential");
        SSHKeyItem ssh = new SSHKeyItem(testUserId, "Prod Bastion Key", "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", "bastion.example.com", false, "Bastion access");

        assertTrue(VaultService.saveItem(login));
        assertTrue(VaultService.saveItem(card));
        assertTrue(VaultService.saveItem(note));
        assertTrue(VaultService.saveItem(ssh));

        List<VaultItem> itemsBefore = VaultService.getItemsForUser(testUserId);
        assertEquals(4, itemsBefore.size(), "Should have 4 items before backup");

        // Create backup
        BackupService.BackupResult backupResult = BackupService.createBackup(testUserId, BACKUP_PASSWORD, tempBackupFile);
        assertTrue(backupResult.isSuccess());
        assertEquals(4, backupResult.getItemCount());

        // Inspect preview
        BackupService.BackupPreview preview = BackupService.inspectBackup(tempBackupFile, BACKUP_PASSWORD);
        assertTrue(preview.isValid());
        assertEquals(4, preview.getItemCount());
        assertEquals(TEST_USERNAME, preview.getVaultOwner());

        // Restore with REPLACE mode
        BackupService.RestoreResult restoreResult = BackupService.restoreVault(testUserId, preview, BackupService.RestoreMode.REPLACE, false);
        assertTrue(restoreResult.isSuccess());
        assertEquals(4, restoreResult.getImportedCount());

        // Verify all 4 items exist and decrypted values match
        List<VaultItem> itemsAfter = VaultService.getItemsForUser(testUserId);
        assertEquals(4, itemsAfter.size(), "Should have exactly 4 items after restore");

        LoginItem restoredLogin = (LoginItem) itemsAfter.stream().filter(i -> "GitHub Work".equals(i.getName())).findFirst().orElse(null);
        assertNotNull(restoredLogin);
        assertEquals("shyam_work", restoredLogin.getUsername());
        assertEquals("SuperSecretToken#123", restoredLogin.getPassword());
        assertEquals("https://github.com", restoredLogin.getUrl());
        assertTrue(restoredLogin.isFavorite());

        CardItem restoredCard = (CardItem) itemsAfter.stream().filter(i -> "Corporate Visa".equals(i.getName())).findFirst().orElse(null);
        assertNotNull(restoredCard);
        assertEquals("4111222233334444", restoredCard.getCardNumber());
        assertEquals("789", restoredCard.getCvv());

        NoteItem restoredNote = (NoteItem) itemsAfter.stream().filter(i -> "Server Recovery Notes".equals(i.getName())).findFirst().orElse(null);
        assertNotNull(restoredNote);
        assertEquals("Root recovery keys stored in safe location.", restoredNote.getNoteText());
    }

    @Test
    @Order(3)
    @DisplayName("Test 3: No Plaintext Secrets in Raw Backup File on Disk")
    void testNoPlaintextSecretsInRawBackupFile() throws Exception {
        String rawFileContent = Files.readString(tempBackupFile.toPath(), StandardCharsets.UTF_8);

        // Raw file must contain documented authenticated envelope structure
        assertTrue(rawFileContent.contains("\"magic\":\"SECUREVAULT_BACKUP\""));
        assertTrue(rawFileContent.contains("\"kdfAlgorithm\":\"PBKDF2WithHmacSHA256\""));
        assertTrue(rawFileContent.contains("\"cipherAlgorithm\":\"AES/GCM/NoPadding\""));

        // Raw file must NEVER contain plain passwords, card numbers, or notes!
        assertFalse(rawFileContent.contains("SuperSecretToken#123"), "Plaintext password must NOT appear in backup file!");
        assertFalse(rawFileContent.contains("4111222233334444"), "Plaintext credit card must NOT appear in backup file!");
        assertFalse(rawFileContent.contains("Root recovery keys"), "Plaintext notes must NOT appear in backup file!");
        assertFalse(rawFileContent.contains("789"), "Plaintext CVV must NOT appear in backup file!");
    }

    @Test
    @Order(4)
    @DisplayName("Test 4: Incorrect Backup Password Rejection (AEAD Authentication Failure)")
    void testIncorrectBackupPasswordRejection() {
        int countBefore = VaultService.getItemsForUser(testUserId).size();

        SecurityException ex = assertThrows(SecurityException.class, () -> {
            BackupService.inspectBackup(tempBackupFile, "WrongPassword#123456");
        }, "Must reject incorrect backup password");

        assertTrue(ex.getMessage().contains("Authentication failed") || ex.getMessage().contains("AEAD tag mismatch"),
                "Exception message must indicate authentication / tag mismatch failure");

        // Existing vault items must remain completely unchanged
        assertEquals(countBefore, VaultService.getItemsForUser(testUserId).size(),
                "Vault must remain untouched after failed authentication");
    }

    @Test
    @Order(5)
    @DisplayName("Test 5: Tampered or Corrupted Backup File Rejection")
    void testTamperedBackupFileRejection() throws Exception {
        String originalJson = Files.readString(tempBackupFile.toPath(), StandardCharsets.UTF_8);

        // Parse envelope, tamper with the ciphertext payload (flip bytes)
        var envelope = BackupJsonHelper.parseObject(originalJson);
        String originalPayloadB64 = (String) envelope.get("payload");

        // Tamper with base64 string
        char flipped = originalPayloadB64.charAt(10) == 'A' ? 'B' : 'A';
        String tamperedPayloadB64 = originalPayloadB64.substring(0, 10) + flipped + originalPayloadB64.substring(11);
        envelope.put("payload", tamperedPayloadB64);

        File tamperedFile = File.createTempFile("tampered_backup", ".svbackup");
        tamperedFile.deleteOnExit();
        Files.writeString(tamperedFile.toPath(), BackupJsonHelper.toJson(envelope), StandardCharsets.UTF_8);

        int countBefore = VaultService.getItemsForUser(testUserId).size();

        assertThrows(SecurityException.class, () -> {
            BackupService.inspectBackup(tamperedFile, BACKUP_PASSWORD);
        }, "Tampered backup ciphertext must fail AES-GCM authentication tag check");

        assertEquals(countBefore, VaultService.getItemsForUser(testUserId).size(),
                "Vault must remain completely unchanged after tampered backup rejection");
    }

    @Test
    @Order(6)
    @DisplayName("Test 6: Unsupported Backup Version Handling")
    void testUnsupportedBackupVersionHandling() throws Exception {
        String originalJson = Files.readString(tempBackupFile.toPath(), StandardCharsets.UTF_8);
        var envelope = BackupJsonHelper.parseObject(originalJson);
        envelope.put("version", 99); // Unsupported future version

        File futureVersionFile = File.createTempFile("future_version_backup", ".svbackup");
        futureVersionFile.deleteOnExit();
        Files.writeString(futureVersionFile.toPath(), BackupJsonHelper.toJson(envelope), StandardCharsets.UTF_8);

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> {
            BackupService.inspectBackup(futureVersionFile, BACKUP_PASSWORD);
        });

        assertTrue(ex.getMessage().contains("Unsupported backup version: 99"));
    }

    @Test
    @Order(7)
    @DisplayName("Test 7: Duplicate Handling in MERGE Mode")
    void testDuplicateHandlingInMergeMode() throws Exception {
        // Vault currently has 4 items from Test 2 (including "GitHub Work")
        assertEquals(4, VaultService.getItemsForUser(testUserId).size());

        // Inspect preview of the backup (which also contains those same 4 items)
        BackupService.BackupPreview preview = BackupService.inspectBackup(tempBackupFile, BACKUP_PASSWORD);

        // Perform restore in MERGE mode
        BackupService.RestoreResult mergeResult = BackupService.restoreVault(testUserId, preview, BackupService.RestoreMode.MERGE, false);
        assertTrue(mergeResult.isSuccess());

        // Because all 4 items already existed with identical name & type, all 4 must be skipped as duplicates!
        assertEquals(0, mergeResult.getImportedCount(), "Should import 0 new items");
        assertEquals(4, mergeResult.getSkippedCount(), "Should skip all 4 existing items to prevent duplicates");
        assertEquals(4, VaultService.getItemsForUser(testUserId).size(), "Total items must remain exactly 4 (no duplicates created)");
    }

    @Test
    @Order(8)
    @DisplayName("Test 8: Pre-Restore Safety Snapshot Creation on REPLACE Mode")
    void testPreRestoreSafetySnapshotOnReplace() throws Exception {
        // Vault currently has 4 items
        assertEquals(4, VaultService.getItemsForUser(testUserId).size());

        BackupService.BackupPreview preview = BackupService.inspectBackup(tempBackupFile, BACKUP_PASSWORD);
        BackupService.RestoreResult replaceResult = BackupService.restoreVault(testUserId, preview, BackupService.RestoreMode.REPLACE, false);

        assertTrue(replaceResult.isSuccess());
        assertEquals(4, replaceResult.getImportedCount());

        // Safety snapshot file must have been created
        File snapshot = replaceResult.getSafetySnapshotFile();
        assertNotNull(snapshot, "A pre-restore safety snapshot must be generated when replacing vault");
        assertTrue(snapshot.exists(), "Snapshot file must exist on disk");
        assertTrue(snapshot.length() > 0, "Snapshot file must have non-zero size");

        // Clean up temporary snapshot
        snapshot.delete();
    }

    @Test
    @Order(9)
    @DisplayName("Test 9: Preservation of Two-Factor Authentication Metadata in Backup & Restore")
    void testTwoFactorMetadataPreservation() throws Exception {
        // 1. Activate 2FA for test user
        String secret = TwoFactorService.generateNewSecret();
        List<String> recoveryCodes = TwoFactorService.generateRecoveryCodes();
        assertTrue(TwoFactorService.activateTwoFactor(testUserId, secret, recoveryCodes));
        assertTrue(TwoFactorService.is2FAEnabled(testUserId));

        // 2. Export backup with active 2FA
        File tfBackupFile = File.createTempFile("2fa_backup", ".svbackup");
        tfBackupFile.deleteOnExit();
        BackupService.BackupResult backupResult = BackupService.createBackup(testUserId, BACKUP_PASSWORD, tfBackupFile);
        assertTrue(backupResult.isSuccess());

        // 3. Inspect backup: 2FA metadata must be recognized
        BackupService.BackupPreview preview = BackupService.inspectBackup(tfBackupFile, BACKUP_PASSWORD);
        assertTrue(preview.has2FaData(), "Backup preview must detect 2FA protection metadata");

        // 4. Disable 2FA locally
        assertTrue(TwoFactorService.disableTwoFactor(testUserId));
        assertFalse(TwoFactorService.is2FAEnabled(testUserId));

        // 5. Restore backup with restore2Fa = true
        BackupService.RestoreResult restoreResult = BackupService.restoreVault(testUserId, preview, BackupService.RestoreMode.MERGE, true);
        assertTrue(restoreResult.isSuccess());

        // 6. Verify 2FA has been restored and is active again
        assertTrue(TwoFactorService.is2FAEnabled(testUserId), "2FA must be re-enabled after restoring 2FA metadata");
        assertEquals(8, TwoFactorService.getRemainingRecoveryCodesCount(testUserId), "All 8 recovery codes must be restored");

        // Clean up 2FA
        TwoFactorService.disableTwoFactor(testUserId);
    }

    @Test
    @Order(10)
    @DisplayName("Test 10: Existing Vault Remains Unchanged on Validation Failure")
    void testExistingVaultRemainsUnchangedOnFailure() {
        int countBefore = VaultService.getItemsForUser(testUserId).size();
        assertTrue(countBefore > 0);

        // Attempting to restore a null/invalid preview
        assertThrows(IllegalArgumentException.class, () -> {
            BackupService.restoreVault(testUserId, null, BackupService.RestoreMode.REPLACE, false);
        });

        assertEquals(countBefore, VaultService.getItemsForUser(testUserId).size(),
                "Existing vault must remain untouched when restore validation fails");
    }
}
