package com.passwordmanager;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.*;

/**
 * Enterprise Vault Backup and Disaster Recovery Service (Phase 5).
 * Implements authenticated-encrypted backups using PBKDF2WithHmacSHA256 and AES-256-GCM.
 * Provides atomic SQLite transactional restore with duplicate prevention (Merge)
 * and pre-restore emergency snapshots (Replace).
 */
public class BackupService {

    public static final String BACKUP_MAGIC = "SECUREVAULT_BACKUP";
    public static final String PAYLOAD_FORMAT = "SECUREVAULT_VAULT_PAYLOAD";
    public static final int BACKUP_VERSION = 1;

    private static final int PBKDF2_ITERATIONS = 100000;
    private static final int SALT_LENGTH_BYTES = 16;
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int KEY_LENGTH_BITS = 256;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public enum RestoreMode {
        MERGE,
        REPLACE
    }

    public static class BackupResult {
        private final boolean success;
        private final String message;
        private final File file;
        private final int itemCount;
        private final long fileSizeBytes;
        private final String timestamp;

        public BackupResult(boolean success, String message, File file, int itemCount, long fileSizeBytes, String timestamp) {
            this.success = success;
            this.message = message;
            this.file = file;
            this.itemCount = itemCount;
            this.fileSizeBytes = fileSizeBytes;
            this.timestamp = timestamp;
        }

        public boolean isSuccess() { return success; }
        public String getMessage() { return message; }
        public File getFile() { return file; }
        public int getItemCount() { return itemCount; }
        public long getFileSizeBytes() { return fileSizeBytes; }
        public String getTimestamp() { return timestamp; }
    }

    public static class BackupItemSummary {
        private final String type;
        private final String name;
        private final String username;
        private final boolean favorite;

        public BackupItemSummary(String type, String name, String username, boolean favorite) {
            this.type = type;
            this.name = name;
            this.username = username;
            this.favorite = favorite;
        }

        public String getType() { return type; }
        public String getName() { return name; }
        public String getUsername() { return username; }
        public boolean isFavorite() { return favorite; }
    }

    public static class BackupPreview {
        private final boolean valid;
        private final String vaultOwner;
        private final String exportedAt;
        private final int itemCount;
        private final boolean has2FaData;
        private final List<BackupItemSummary> itemsSummary;
        private final Map<String, Object> payloadMap;

        public BackupPreview(boolean valid, String vaultOwner, String exportedAt, int itemCount,
                             boolean has2FaData, List<BackupItemSummary> itemsSummary, Map<String, Object> payloadMap) {
            this.valid = valid;
            this.vaultOwner = vaultOwner;
            this.exportedAt = exportedAt;
            this.itemCount = itemCount;
            this.has2FaData = has2FaData;
            this.itemsSummary = itemsSummary != null ? itemsSummary : Collections.emptyList();
            this.payloadMap = payloadMap;
        }

        public boolean isValid() { return valid; }
        public String getVaultOwner() { return vaultOwner; }
        public String getExportedAt() { return exportedAt; }
        public int getItemCount() { return itemCount; }
        public boolean has2FaData() { return has2FaData; }
        public List<BackupItemSummary> getItemsSummary() { return itemsSummary; }
        public Map<String, Object> getPayloadMap() { return payloadMap; }
    }

    public static class RestoreResult {
        private final boolean success;
        private final String message;
        private final int importedCount;
        private final int skippedCount;
        private final RestoreMode mode;
        private final File safetySnapshotFile;

        public RestoreResult(boolean success, String message, int importedCount, int skippedCount, RestoreMode mode, File safetySnapshotFile) {
            this.success = success;
            this.message = message;
            this.importedCount = importedCount;
            this.skippedCount = skippedCount;
            this.mode = mode;
            this.safetySnapshotFile = safetySnapshotFile;
        }

        public boolean isSuccess() { return success; }
        public String getMessage() { return message; }
        public int getImportedCount() { return importedCount; }
        public int getSkippedCount() { return skippedCount; }
        public RestoreMode getMode() { return mode; }
        public File getSafetySnapshotFile() { return safetySnapshotFile; }
    }

    // =========================================================================
    // BACKUP CREATION
    // =========================================================================

    public static BackupResult createBackup(int userId, String backupPassword, File destinationFile) throws Exception {
        if (userId <= 0) {
            throw new IllegalArgumentException("Invalid user ID.");
        }
        if (backupPassword == null || backupPassword.length() < 6) {
            throw new IllegalArgumentException("Backup password must be at least 6 characters.");
        }
        if (destinationFile == null) {
            throw new IllegalArgumentException("Destination backup file must not be null.");
        }

        String username = VaultService.getUsername(userId);
        List<VaultItem> items = VaultService.getItemsForUser(userId);
        List<Map<String, Object>> serializedItems = new ArrayList<>();

        for (VaultItem item : items) {
            if (item != null) {
                serializedItems.add(serializeVaultItem(item));
            }
        }

        // Two-factor authentication metadata
        Map<String, Object> twoFactorData = new LinkedHashMap<>();
        boolean is2FaEnabled = TwoFactorService.is2FAEnabled(userId);
        twoFactorData.put("enabled", is2FaEnabled);

        if (is2FaEnabled) {
            String totpSecret = getRawTotpSecret(userId);
            twoFactorData.put("totpSecret", totpSecret != null ? totpSecret : "");
            List<Map<String, Object>> recoveryCodes = getRecoveryCodesMetadata(userId);
            twoFactorData.put("recoveryCodes", recoveryCodes);
        }

        String timestamp = Instant.now().toString();

        // Construct internal payload
        Map<String, Object> payloadMap = new LinkedHashMap<>();
        payloadMap.put("format", PAYLOAD_FORMAT);
        payloadMap.put("version", BACKUP_VERSION);
        payloadMap.put("exportedAt", timestamp);
        payloadMap.put("vaultOwner", username != null ? username : "User");
        payloadMap.put("itemCount", serializedItems.size());
        payloadMap.put("items", serializedItems);
        payloadMap.put("twoFactor", twoFactorData);

        String payloadJson = BackupJsonHelper.toJson(payloadMap);
        byte[] payloadBytes = payloadJson.getBytes(StandardCharsets.UTF_8);

        // Encrypt into documented authenticated envelope
        String encryptedEnvelopeJson = encryptPayloadToEnvelope(payloadBytes, backupPassword);

        // Ensure parent directory exists
        File parentDir = destinationFile.getParentFile();
        if (parentDir != null && !parentDir.exists()) {
            parentDir.mkdirs();
        }

        // Write encrypted envelope to disk
        Files.writeString(destinationFile.toPath(), encryptedEnvelopeJson, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);

        return new BackupResult(
                true,
                "Vault backup created successfully. AES-256-GCM authenticated encryption active.",
                destinationFile,
                serializedItems.size(),
                destinationFile.length(),
                timestamp
        );
    }

    // =========================================================================
    // BACKUP INSPECTION & VALIDATION
    // =========================================================================

    public static BackupPreview inspectBackup(File backupFile, String backupPassword) throws Exception {
        if (backupFile == null || !backupFile.exists() || !backupFile.isFile()) {
            throw new IllegalArgumentException("Backup file does not exist or is not readable.");
        }
        if (backupPassword == null || backupPassword.isEmpty()) {
            throw new IllegalArgumentException("Backup password cannot be empty.");
        }

        String envelopeJson = Files.readString(backupFile.toPath(), StandardCharsets.UTF_8);
        byte[] decryptedPayloadBytes = decryptEnvelopeToPayload(envelopeJson, backupPassword);

        String payloadJson = new String(decryptedPayloadBytes, StandardCharsets.UTF_8);
        Map<String, Object> payloadMap = BackupJsonHelper.parseObject(payloadJson);

        // Validate payload format
        String format = (String) payloadMap.get("format");
        if (!PAYLOAD_FORMAT.equals(format)) {
            throw new IllegalArgumentException("Invalid backup payload format. Expected " + PAYLOAD_FORMAT);
        }

        Number versionNum = (Number) payloadMap.get("version");
        int version = versionNum != null ? versionNum.intValue() : 0;
        if (version != BACKUP_VERSION) {
            throw new IllegalArgumentException("Unsupported backup version: " + version + " (supported: " + BACKUP_VERSION + ")");
        }

        String vaultOwner = (String) payloadMap.getOrDefault("vaultOwner", "Unknown");
        String exportedAt = (String) payloadMap.getOrDefault("exportedAt", "Unknown");

        @SuppressWarnings("unchecked")
        List<Object> rawItems = (List<Object>) payloadMap.get("items");
        List<BackupItemSummary> summaries = new ArrayList<>();

        if (rawItems != null) {
            for (Object obj : rawItems) {
                if (obj instanceof Map<?, ?> itemMap) {
                    String type = (String) itemMap.get("type");
                    String name = (String) itemMap.get("name");
                    String user = (String) itemMap.get("username");
                    Boolean fav = (Boolean) itemMap.get("favorite");
                    summaries.add(new BackupItemSummary(
                            type != null ? type : "login",
                            name != null ? name : "Untitled",
                            user != null ? user : "—",
                            Boolean.TRUE.equals(fav)
                    ));
                }
            }
        }

        boolean has2Fa = false;
        Object twoFactorObj = payloadMap.get("twoFactor");
        if (twoFactorObj instanceof Map<?, ?> tfMap) {
            has2Fa = Boolean.TRUE.equals(tfMap.get("enabled"));
        }

        return new BackupPreview(true, vaultOwner, exportedAt, summaries.size(), has2Fa, summaries, payloadMap);
    }

    // =========================================================================
    // RESTORE EXECUTION (TRANSACTIONAL & SAFE)
    // =========================================================================

    public static RestoreResult restoreVault(int userId, BackupPreview preview, RestoreMode mode, boolean restore2Fa) throws Exception {
        if (userId <= 0) {
            throw new IllegalArgumentException("Invalid user ID.");
        }
        if (preview == null || !preview.isValid() || preview.getPayloadMap() == null) {
            throw new IllegalArgumentException("Invalid or unverified backup preview.");
        }
        if (mode == null) {
            throw new IllegalArgumentException("Restore mode must be specified.");
        }

        File safetySnapshotFile = null;

        // If replacing, create an emergency pre-restore safety snapshot of current vault first!
        if (mode == RestoreMode.REPLACE) {
            safetySnapshotFile = createEmergencySafetySnapshot(userId);
        }

        @SuppressWarnings("unchecked")
        List<Object> rawItems = (List<Object>) preview.getPayloadMap().get("items");
        if (rawItems == null) {
            rawItems = Collections.emptyList();
        }

        int importedCount = 0;
        int skippedCount = 0;

        Connection conn = null;
        try {
            conn = DBConnection.getConnection();
            conn.setAutoCommit(false); // Atomic SQLite transaction

            // If replacing, clean existing items (FK cascade removes child rows)
            if (mode == RestoreMode.REPLACE) {
                try (PreparedStatement ps = conn.prepareStatement("DELETE FROM vault_items WHERE user_id = ?")) {
                    ps.setInt(1, userId);
                    ps.executeUpdate();
                }
            }

            // In MERGE mode: Query existing items to identify duplicates
            Set<String> existingKeys = new HashSet<>();
            if (mode == RestoreMode.MERGE) {
                try (PreparedStatement ps = conn.prepareStatement("SELECT type, name FROM vault_items WHERE user_id = ?")) {
                    ps.setInt(1, userId);
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            String t = rs.getString("type");
                            String n = rs.getString("name");
                            if (t != null && n != null) {
                                existingKeys.add(t.toLowerCase() + "::" + n.toLowerCase().trim());
                            }
                        }
                    }
                }
            }

            // Insert backup items
            for (Object obj : rawItems) {
                if (!(obj instanceof Map<?, ?> itemMap)) continue;

                @SuppressWarnings("unchecked")
                Map<String, Object> map = (Map<String, Object>) itemMap;

                String type = (String) map.getOrDefault("type", "login");
                String name = (String) map.getOrDefault("name", "Restored Item");
                Boolean favorite = (Boolean) map.getOrDefault("favorite", Boolean.FALSE);
                String notes = (String) map.getOrDefault("notes", "");

                // Duplicate prevention in MERGE mode
                if (mode == RestoreMode.MERGE) {
                    String key = type.toLowerCase() + "::" + name.toLowerCase().trim();
                    if (existingKeys.contains(key)) {
                        skippedCount++;
                        continue;
                    }
                    existingKeys.add(key);
                }

                // Insert into base vault_items
                int newItemId;
                String insertBaseSql = "INSERT INTO vault_items (user_id, type, name, favorite, notes, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)";
                try (PreparedStatement ps = conn.prepareStatement(insertBaseSql, PreparedStatement.RETURN_GENERATED_KEYS)) {
                    ps.setInt(1, userId);
                    ps.setString(2, type);
                    ps.setString(3, name);
                    ps.setInt(4, Boolean.TRUE.equals(favorite) ? 1 : 0);
                    ps.setString(5, notes != null && !notes.isEmpty() ? EncryptionService.encrypt(notes) : "");
                    ps.executeUpdate();

                    try (ResultSet rs = ps.getGeneratedKeys()) {
                        if (rs.next()) {
                            newItemId = rs.getInt(1);
                        } else {
                            throw new SQLException("Failed to retrieve generated key for vault item.");
                        }
                    }
                }

                // Insert into specific type table with freshly encrypted fields
                insertSpecificItemDetails(conn, newItemId, type, map);
                importedCount++;
            }

            // Restore Two-Factor Authentication if requested and present
            if (restore2Fa && preview.has2FaData()) {
                @SuppressWarnings("unchecked")
                Map<String, Object> tfMap = (Map<String, Object>) preview.getPayloadMap().get("twoFactor");
                if (tfMap != null && Boolean.TRUE.equals(tfMap.get("enabled"))) {
                    String totpSecret = (String) tfMap.get("totpSecret");
                    @SuppressWarnings("unchecked")
                    List<Object> rawCodes = (List<Object>) tfMap.get("recoveryCodes");

                    if (totpSecret != null && !totpSecret.isEmpty()) {
                        // Update user_2fa
                        String encryptedSecret = EncryptionService.encrypt(totpSecret);
                        try (PreparedStatement ps = conn.prepareStatement(
                                "INSERT INTO user_2fa (user_id, totp_secret, is_enabled, updated_at) VALUES (?, ?, 1, CURRENT_TIMESTAMP) "
                                        + "ON CONFLICT(user_id) DO UPDATE SET totp_secret = excluded.totp_secret, is_enabled = 1, updated_at = CURRENT_TIMESTAMP")) {
                            ps.setInt(1, userId);
                            ps.setString(2, encryptedSecret);
                            ps.executeUpdate();
                        }

                        // Restore recovery codes
                        if (rawCodes != null && !rawCodes.isEmpty()) {
                            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM user_recovery_codes WHERE user_id = ?")) {
                                ps.setInt(1, userId);
                                ps.executeUpdate();
                            }

                            try (PreparedStatement ps = conn.prepareStatement(
                                    "INSERT INTO user_recovery_codes (user_id, code_hash, used) VALUES (?, ?, ?)")) {
                                for (Object codeObj : rawCodes) {
                                    if (codeObj instanceof Map<?, ?> codeMap) {
                                        String hash = (String) codeMap.get("codeHash");
                                        Object usedVal = codeMap.get("used");
                                        boolean used = Boolean.TRUE.equals(usedVal);
                                        if (hash != null && !hash.isEmpty()) {
                                            ps.setInt(1, userId);
                                            ps.setString(2, hash);
                                            ps.setInt(3, used ? 1 : 0);
                                            ps.addBatch();
                                        }
                                    }
                                }
                                ps.executeBatch();
                            }
                        }
                    }
                }
            }

            // Commit atomic transaction
            conn.commit();

            String successMsg = String.format(
                    mode == RestoreMode.REPLACE
                            ? "Vault successfully restored. Replaced vault with %d items from backup."
                            : "Vault restore complete: %d items imported, %d duplicate items skipped.",
                    importedCount, skippedCount
            );

            return new RestoreResult(true, successMsg, importedCount, skippedCount, mode, safetySnapshotFile);

        } catch (Exception ex) {
            if (conn != null) {
                try {
                    conn.rollback();
                } catch (SQLException rollbackEx) {
                    System.err.println("Rollback failed: " + rollbackEx.getMessage());
                }
            }
            throw new RuntimeException("Restore failed. Transaction rolled back cleanly: " + ex.getMessage(), ex);
        } finally {
            if (conn != null) {
                try {
                    conn.setAutoCommit(true);
                    conn.close();
                } catch (SQLException ignored) {}
            }
        }
    }

    // =========================================================================
    // CRYPTOGRAPHIC ENVELOPE (PBKDF2 + AES-256-GCM)
    // =========================================================================

    public static String encryptPayloadToEnvelope(byte[] payloadBytes, String password) throws Exception {
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(salt);

        SecretKeySpec key = deriveKey(password, salt, PBKDF2_ITERATIONS);

        byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);

        byte[] cipherText = cipher.doFinal(payloadBytes);

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("magic", BACKUP_MAGIC);
        envelope.put("version", BACKUP_VERSION);
        envelope.put("kdfAlgorithm", "PBKDF2WithHmacSHA256");
        envelope.put("kdfIterations", PBKDF2_ITERATIONS);
        envelope.put("kdfSalt", Base64.getEncoder().encodeToString(salt));
        envelope.put("cipherAlgorithm", "AES/GCM/NoPadding");
        envelope.put("cipherIv", Base64.getEncoder().encodeToString(iv));
        envelope.put("cipherTagLength", GCM_TAG_LENGTH_BITS);
        envelope.put("payload", Base64.getEncoder().encodeToString(cipherText));

        return BackupJsonHelper.toJson(envelope);
    }

    public static byte[] decryptEnvelopeToPayload(String envelopeJson, String password) throws Exception {
        Map<String, Object> envelope = BackupJsonHelper.parseObject(envelopeJson);

        String magic = (String) envelope.get("magic");
        if (!BACKUP_MAGIC.equals(magic)) {
            throw new IllegalArgumentException("Unsupported file format: missing or invalid magic header.");
        }

        Number versionNum = (Number) envelope.get("version");
        int version = versionNum != null ? versionNum.intValue() : 0;
        if (version != BACKUP_VERSION) {
            throw new IllegalArgumentException("Unsupported backup version: " + version);
        }

        String saltB64 = (String) envelope.get("kdfSalt");
        String ivB64 = (String) envelope.get("cipherIv");
        String payloadB64 = (String) envelope.get("payload");
        Number iterNum = (Number) envelope.getOrDefault("kdfIterations", PBKDF2_ITERATIONS);

        if (saltB64 == null || ivB64 == null || payloadB64 == null) {
            throw new IllegalArgumentException("Corrupted backup envelope: missing cryptographic parameters.");
        }

        byte[] salt = Base64.getDecoder().decode(saltB64);
        byte[] iv = Base64.getDecoder().decode(ivB64);
        byte[] cipherText = Base64.getDecoder().decode(payloadB64);

        SecretKeySpec key = deriveKey(password, salt, iterNum.intValue());

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);
            return cipher.doFinal(cipherText);
        } catch (javax.crypto.AEADBadTagException e) {
            throw new SecurityException("Authentication failed: Incorrect backup password or corrupted backup file (AEAD tag mismatch).", e);
        }
    }

    private static SecretKeySpec deriveKey(String password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, KEY_LENGTH_BITS);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    // =========================================================================
    // ITEM SERIALIZATION & DATABASE HELPERS
    // =========================================================================

    private static Map<String, Object> serializeVaultItem(VaultItem item) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("type", item.getType());
        map.put("name", item.getName());
        map.put("favorite", item.isFavorite());
        map.put("notes", item.getNotes() != null ? item.getNotes() : "");

        if (item instanceof LoginItem li) {
            map.put("username", li.getUsername() != null ? li.getUsername() : "");
            map.put("password", li.getPassword() != null ? li.getPassword() : "");
            map.put("url", li.getUrl() != null ? li.getUrl() : "");
            map.put("totp", li.getTotp() != null ? li.getTotp() : "");
        } else if (item instanceof CardItem ci) {
            map.put("cardholderName", ci.getCardholderName() != null ? ci.getCardholderName() : "");
            map.put("brand", ci.getBrand() != null ? ci.getBrand() : "");
            map.put("cardNumber", ci.getCardNumber() != null ? ci.getCardNumber() : "");
            map.put("expiryMonth", ci.getExpiryMonth());
            map.put("expiryYear", ci.getExpiryYear());
            map.put("cvv", ci.getCvv() != null ? ci.getCvv() : "");
        } else if (item instanceof IdentityItem ii) {
            map.put("title", ii.getTitle() != null ? ii.getTitle() : "");
            map.put("firstName", ii.getFirstName() != null ? ii.getFirstName() : "");
            map.put("middleName", ii.getMiddleName() != null ? ii.getMiddleName() : "");
            map.put("lastName", ii.getLastName() != null ? ii.getLastName() : "");
            map.put("username", ii.getUsername() != null ? ii.getUsername() : "");
            map.put("company", ii.getCompany() != null ? ii.getCompany() : "");
            map.put("ssn", ii.getSsn() != null ? ii.getSsn() : "");
            map.put("passportNumber", ii.getPassportNumber() != null ? ii.getPassportNumber() : "");
            map.put("licenseNumber", ii.getLicenseNumber() != null ? ii.getLicenseNumber() : "");
            map.put("email", ii.getEmail() != null ? ii.getEmail() : "");
            map.put("phone", ii.getPhone() != null ? ii.getPhone() : "");
            map.put("address1", ii.getAddress1() != null ? ii.getAddress1() : "");
            map.put("address2", ii.getAddress2() != null ? ii.getAddress2() : "");
            map.put("city", ii.getCity() != null ? ii.getCity() : "");
            map.put("state", ii.getState() != null ? ii.getState() : "");
            map.put("postalCode", ii.getPostalCode() != null ? ii.getPostalCode() : "");
            map.put("country", ii.getCountry() != null ? ii.getCountry() : "");
        } else if (item instanceof NoteItem ni) {
            map.put("noteText", ni.getNoteText() != null ? ni.getNoteText() : "");
        } else if (item instanceof SSHKeyItem si) {
            map.put("privateKey", si.getPrivateKey() != null ? si.getPrivateKey() : "");
            map.put("publicKey", si.getPublicKey() != null ? si.getPublicKey() : "");
            map.put("host", si.getHost() != null ? si.getHost() : "");
        }
        return map;
    }

    private static void insertSpecificItemDetails(Connection conn, int itemId, String type, Map<String, Object> map) throws SQLException {
        String cleanType = type != null ? type.toLowerCase() : "";
        switch (cleanType) {
            case "login": {
                String sql = "INSERT INTO vault_logins (vault_item_id, username, password, url, totp) VALUES (?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    String u = (String) map.getOrDefault("username", "");
                    String p = (String) map.getOrDefault("password", "");
                    String url = (String) map.getOrDefault("url", "");
                    String t = (String) map.getOrDefault("totp", "");
                    ps.setInt(1, itemId);
                    ps.setString(2, u);
                    ps.setString(3, EncryptionService.encrypt(p));
                    ps.setString(4, url);
                    ps.setString(5, EncryptionService.encrypt(t));
                    ps.executeUpdate();
                }
                break;
            }
            case "card": {
                String sql = "INSERT INTO vault_cards (vault_item_id, cardholder_name, brand, card_number, expiry_month, expiry_year, cvv) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    String ch = (String) map.getOrDefault("cardholderName", "");
                    String br = (String) map.getOrDefault("brand", "");
                    String cn = (String) map.getOrDefault("cardNumber", "");
                    Number em = (Number) map.getOrDefault("expiryMonth", 1);
                    Number ey = (Number) map.getOrDefault("expiryYear", 2030);
                    String cvv = (String) map.getOrDefault("cvv", "");
                    ps.setInt(1, itemId);
                    ps.setString(2, ch);
                    ps.setString(3, br);
                    ps.setString(4, EncryptionService.encrypt(cn));
                    ps.setInt(5, em != null ? em.intValue() : 1);
                    ps.setInt(6, ey != null ? ey.intValue() : 2030);
                    ps.setString(7, EncryptionService.encrypt(cvv));
                    ps.executeUpdate();
                }
                break;
            }
            case "identity": {
                String sql = "INSERT INTO vault_identities (vault_item_id, title, first_name, middle_name, last_name, "
                        + "username, company, ssn, passport_number, license_number, email, phone, address1, address2, "
                        + "city, state, postal_code, country) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, (String) map.getOrDefault("title", ""));
                    ps.setString(3, (String) map.getOrDefault("firstName", ""));
                    ps.setString(4, (String) map.getOrDefault("middleName", ""));
                    ps.setString(5, (String) map.getOrDefault("lastName", ""));
                    ps.setString(6, (String) map.getOrDefault("username", ""));
                    ps.setString(7, (String) map.getOrDefault("company", ""));
                    ps.setString(8, EncryptionService.encrypt((String) map.getOrDefault("ssn", "")));
                    ps.setString(9, EncryptionService.encrypt((String) map.getOrDefault("passportNumber", "")));
                    ps.setString(10, EncryptionService.encrypt((String) map.getOrDefault("licenseNumber", "")));
                    ps.setString(11, (String) map.getOrDefault("email", ""));
                    ps.setString(12, (String) map.getOrDefault("phone", ""));
                    ps.setString(13, (String) map.getOrDefault("address1", ""));
                    ps.setString(14, (String) map.getOrDefault("address2", ""));
                    ps.setString(15, (String) map.getOrDefault("city", ""));
                    ps.setString(16, (String) map.getOrDefault("state", ""));
                    ps.setString(17, (String) map.getOrDefault("postalCode", ""));
                    ps.setString(18, (String) map.getOrDefault("country", ""));
                    ps.executeUpdate();
                }
                break;
            }
            case "note": {
                String sql = "INSERT INTO vault_notes (vault_item_id, note_text) VALUES (?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    String noteText = (String) map.getOrDefault("noteText", "");
                    ps.setInt(1, itemId);
                    ps.setString(2, EncryptionService.encrypt(noteText));
                    ps.executeUpdate();
                }
                break;
            }
            case "ssh_key":
            case "ssh": {
                String sql = "INSERT INTO vault_ssh_keys (vault_item_id, private_key, public_key, host) VALUES (?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    String priv = (String) map.getOrDefault("privateKey", "");
                    String pub = (String) map.getOrDefault("publicKey", "");
                    String host = (String) map.getOrDefault("host", "");
                    ps.setInt(1, itemId);
                    ps.setString(2, EncryptionService.encrypt(priv));
                    ps.setString(3, pub);
                    ps.setString(4, host);
                    ps.executeUpdate();
                }
                break;
            }
        }
    }

    private static String getRawTotpSecret(int userId) {
        String sql = "SELECT totp_secret FROM user_2fa WHERE user_id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String enc = rs.getString("totp_secret");
                    return EncryptionService.decrypt(enc);
                }
            }
        } catch (SQLException e) {
            System.err.println("Error reading TOTP secret for backup: " + e.getMessage());
        }
        return null;
    }

    private static List<Map<String, Object>> getRecoveryCodesMetadata(int userId) {
        List<Map<String, Object>> list = new ArrayList<>();
        String sql = "SELECT code_hash, used FROM user_recovery_codes WHERE user_id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> map = new LinkedHashMap<>();
                    map.put("codeHash", rs.getString("code_hash"));
                    map.put("used", rs.getInt("used") == 1);
                    list.add(map);
                }
            }
        } catch (SQLException e) {
            System.err.println("Error reading recovery codes for backup: " + e.getMessage());
        }
        return list;
    }

    private static File createEmergencySafetySnapshot(int userId) {
        try {
            File snapshotDir = new File(System.getProperty("user.home"), ".securevault_recovery");
            if (!snapshotDir.exists()) snapshotDir.mkdirs();
            File file = new File(snapshotDir, "safety_snapshot_user" + userId + "_" + System.currentTimeMillis() + ".svbackup");

            // Internal emergency key using SecureRandom
            byte[] rawKey = new byte[16];
            SECURE_RANDOM.nextBytes(rawKey);
            String emergencyPassword = Base64.getUrlEncoder().encodeToString(rawKey);

            createBackup(userId, emergencyPassword, file);
            return file;
        } catch (Exception e) {
            System.err.println("Notice: Failed to create local safety snapshot: " + e.getMessage());
            return null;
        }
    }
}
