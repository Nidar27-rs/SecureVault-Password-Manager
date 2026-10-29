package com.passwordmanager;

import java.sql.*;
import java.util.*;

public class VaultService {

    public static boolean saveItem(VaultItem item) {
        if (item == null || item.getUserId() <= 0) {
            return false;
        }

        Connection conn = null;
        try {
            conn = DBConnection.getConnection();
            conn.setAutoCommit(false);

            String baseSql = "INSERT INTO vault_items (user_id, type, name, favorite, notes, created_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)";
            try (PreparedStatement baseStmt = conn.prepareStatement(baseSql, Statement.RETURN_GENERATED_KEYS)) {
                baseStmt.setInt(1, item.getUserId());
                baseStmt.setString(2, item.getType());
                baseStmt.setString(3, item.getName() != null ? item.getName() : "Untitled");
                baseStmt.setInt(4, item.isFavorite() ? 1 : 0);
                baseStmt.setString(5, item.getNotes() != null ? EncryptionService.encrypt(item.getNotes()) : "");
                baseStmt.executeUpdate();

                try (ResultSet rs = baseStmt.getGeneratedKeys()) {
                    if (rs.next()) {
                        int generatedId = rs.getInt(1);
                        item.setId(generatedId);
                    } else {
                        conn.rollback();
                        return false;
                    }
                }
            }

            int itemId = item.getId();
            String itemType = item.getType() != null ? item.getType().toLowerCase() : "";

            if ("login".equals(itemType) && item instanceof LoginItem loginItem) {
                String sql = "INSERT INTO vault_logins (vault_item_id, username, password, url, totp) VALUES (?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, loginItem.getUsername());
                    ps.setString(3, EncryptionService.encrypt(loginItem.getPassword()));
                    ps.setString(4, loginItem.getUrl());
                    ps.setString(5, EncryptionService.encrypt(loginItem.getTotp()));
                    ps.executeUpdate();
                }
            } else if ("card".equals(itemType) && item instanceof CardItem cardItem) {
                String sql = "INSERT INTO vault_cards (vault_item_id, cardholder_name, brand, card_number, expiry_month, expiry_year, cvv) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, cardItem.getCardholderName());
                    ps.setString(3, cardItem.getBrand());
                    ps.setString(4, EncryptionService.encrypt(cardItem.getCardNumber()));
                    ps.setInt(5, cardItem.getExpiryMonth());
                    ps.setInt(6, cardItem.getExpiryYear());
                    ps.setString(7, EncryptionService.encrypt(cardItem.getCvv()));
                    ps.executeUpdate();
                }
            } else if ("identity".equals(itemType) && item instanceof IdentityItem idItem) {
                String sql = "INSERT INTO vault_identities (vault_item_id, title, first_name, middle_name, last_name, "
                        + "username, company, ssn, passport_number, license_number, email, phone, address1, address2, "
                        + "city, state, postal_code, country) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, idItem.getTitle());
                    ps.setString(3, idItem.getFirstName());
                    ps.setString(4, idItem.getMiddleName());
                    ps.setString(5, idItem.getLastName());
                    ps.setString(6, idItem.getUsername());
                    ps.setString(7, idItem.getCompany());
                    ps.setString(8, EncryptionService.encrypt(idItem.getSsn()));
                    ps.setString(9, EncryptionService.encrypt(idItem.getPassportNumber()));
                    ps.setString(10, EncryptionService.encrypt(idItem.getLicenseNumber()));
                    ps.setString(11, idItem.getEmail());
                    ps.setString(12, idItem.getPhone());
                    ps.setString(13, idItem.getAddress1());
                    ps.setString(14, idItem.getAddress2());
                    ps.setString(15, idItem.getCity());
                    ps.setString(16, idItem.getState());
                    ps.setString(17, idItem.getPostalCode());
                    ps.setString(18, idItem.getCountry());
                    ps.executeUpdate();
                }
            } else if ("note".equals(itemType) && item instanceof NoteItem noteItem) {
                String sql = "INSERT INTO vault_notes (vault_item_id, note_text) VALUES (?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, EncryptionService.encrypt(noteItem.getNoteText()));
                    ps.executeUpdate();
                }
            } else if (("ssh_key".equals(itemType) || "ssh".equals(itemType)) && item instanceof SSHKeyItem sshItem) {
                String sql = "INSERT INTO vault_ssh_keys (vault_item_id, private_key, public_key, host) VALUES (?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setInt(1, itemId);
                    ps.setString(2, EncryptionService.encrypt(sshItem.getPrivateKey()));
                    ps.setString(3, sshItem.getPublicKey());
                    ps.setString(4, sshItem.getHost());
                    ps.executeUpdate();
                }
            }

            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("Error saving vault item: " + e.getMessage());
            if (conn != null) {
                try {
                    conn.rollback();
                } catch (SQLException ex) {
                    ex.printStackTrace();
                }
            }
            return false;
        } finally {
            if (conn != null) {
                try {
                    conn.setAutoCommit(true);
                    conn.close();
                } catch (SQLException e) {
                    e.printStackTrace();
                }
            }
        }
    }

    public static boolean updateItem(VaultItem item) {
        if (item == null || item.getId() <= 0 || item.getUserId() <= 0) {
            return false;
        }

        Connection conn = null;
        try {
            conn = DBConnection.getConnection();
            conn.setAutoCommit(false);

            String baseSql = "UPDATE vault_items SET name = ?, favorite = ?, notes = ?, updated_at = CURRENT_TIMESTAMP "
                    + "WHERE id = ? AND user_id = ?";
            try (PreparedStatement baseStmt = conn.prepareStatement(baseSql)) {
                baseStmt.setString(1, item.getName());
                baseStmt.setInt(2, item.isFavorite() ? 1 : 0);
                baseStmt.setString(3, item.getNotes() != null ? EncryptionService.encrypt(item.getNotes()) : "");
                baseStmt.setInt(4, item.getId());
                baseStmt.setInt(5, item.getUserId());
                int rows = baseStmt.executeUpdate();
                if (rows == 0) {
                    conn.rollback();
                    return false;
                }
            }

            int itemId = item.getId();
            String itemType = item.getType() != null ? item.getType().toLowerCase() : "";

            if ("login".equals(itemType) && item instanceof LoginItem loginItem) {
                String sql = "UPDATE vault_logins SET username = ?, password = ?, url = ?, totp = ? WHERE vault_item_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, loginItem.getUsername());
                    ps.setString(2, EncryptionService.encrypt(loginItem.getPassword()));
                    ps.setString(3, loginItem.getUrl());
                    ps.setString(4, EncryptionService.encrypt(loginItem.getTotp()));
                    ps.setInt(5, itemId);
                    ps.executeUpdate();
                }
            } else if ("card".equals(itemType) && item instanceof CardItem cardItem) {
                String sql = "UPDATE vault_cards SET cardholder_name = ?, brand = ?, card_number = ?, expiry_month = ?, expiry_year = ?, cvv = ? "
                        + "WHERE vault_item_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, cardItem.getCardholderName());
                    ps.setString(2, cardItem.getBrand());
                    ps.setString(3, EncryptionService.encrypt(cardItem.getCardNumber()));
                    ps.setInt(4, cardItem.getExpiryMonth());
                    ps.setInt(5, cardItem.getExpiryYear());
                    ps.setString(6, EncryptionService.encrypt(cardItem.getCvv()));
                    ps.setInt(7, itemId);
                    ps.executeUpdate();
                }
            } else if ("identity".equals(itemType) && item instanceof IdentityItem idItem) {
                String sql = "UPDATE vault_identities SET title = ?, first_name = ?, middle_name = ?, last_name = ?, "
                        + "username = ?, company = ?, ssn = ?, passport_number = ?, license_number = ?, email = ?, phone = ?, "
                        + "address1 = ?, address2 = ?, city = ?, state = ?, postal_code = ?, country = ? WHERE vault_item_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, idItem.getTitle());
                    ps.setString(2, idItem.getFirstName());
                    ps.setString(3, idItem.getMiddleName());
                    ps.setString(4, idItem.getLastName());
                    ps.setString(5, idItem.getUsername());
                    ps.setString(6, idItem.getCompany());
                    ps.setString(7, EncryptionService.encrypt(idItem.getSsn()));
                    ps.setString(8, EncryptionService.encrypt(idItem.getPassportNumber()));
                    ps.setString(9, EncryptionService.encrypt(idItem.getLicenseNumber()));
                    ps.setString(10, idItem.getEmail());
                    ps.setString(11, idItem.getPhone());
                    ps.setString(12, idItem.getAddress1());
                    ps.setString(13, idItem.getAddress2());
                    ps.setString(14, idItem.getCity());
                    ps.setString(15, idItem.getState());
                    ps.setString(16, idItem.getPostalCode());
                    ps.setString(17, idItem.getCountry());
                    ps.setInt(18, itemId);
                    ps.executeUpdate();
                }
            } else if ("note".equals(itemType) && item instanceof NoteItem noteItem) {
                String sql = "UPDATE vault_notes SET note_text = ? WHERE vault_item_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, EncryptionService.encrypt(noteItem.getNoteText()));
                    ps.setInt(2, itemId);
                    ps.executeUpdate();
                }
            } else if (("ssh_key".equals(itemType) || "ssh".equals(itemType)) && item instanceof SSHKeyItem sshItem) {
                String sql = "UPDATE vault_ssh_keys SET private_key = ?, public_key = ?, host = ? WHERE vault_item_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    ps.setString(1, EncryptionService.encrypt(sshItem.getPrivateKey()));
                    ps.setString(2, sshItem.getPublicKey());
                    ps.setString(3, sshItem.getHost());
                    ps.setInt(4, itemId);
                    ps.executeUpdate();
                }
            }

            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("Error updating vault item: " + e.getMessage());
            if (conn != null) {
                try {
                    conn.rollback();
                } catch (SQLException ex) {
                    ex.printStackTrace();
                }
            }
            return false;
        } finally {
            if (conn != null) {
                try {
                    conn.setAutoCommit(true);
                    conn.close();
                } catch (SQLException e) {
                    e.printStackTrace();
                }
            }
        }
    }

    public static boolean deleteItem(int itemId, int userId) {
        String sql = "DELETE FROM vault_items WHERE id = ? AND user_id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, itemId);
            ps.setInt(2, userId);
            int rows = ps.executeUpdate();
            return rows > 0;
        } catch (SQLException e) {
            System.err.println("Error deleting vault item: " + e.getMessage());
            return false;
        }
    }

    public static boolean toggleFavorite(int itemId, int userId, boolean favorite) {
        String sql = "UPDATE vault_items SET favorite = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, favorite ? 1 : 0);
            ps.setInt(2, itemId);
            ps.setInt(3, userId);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            System.err.println("Error toggling favorite: " + e.getMessage());
            return false;
        }
    }

    public static List<VaultItem> getItemsForUser(int userId) {
        List<VaultItem> items = new ArrayList<>();
        String sql = "SELECT * FROM vault_items WHERE user_id = ? ORDER BY favorite DESC, updated_at DESC, id DESC";

        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    int id = rs.getInt("id");
                    String type = rs.getString("type");
                    String name = rs.getString("name");
                    boolean favorite = rs.getInt("favorite") == 1;
                    String notes = EncryptionService.decrypt(rs.getString("notes"));
                    String createdAt = rs.getString("created_at");
                    String updatedAt = rs.getString("updated_at");

                    VaultItem item = loadCategoryDetails(conn, id, userId, type, name, favorite, notes);
                    if (item != null) {
                        item.setId(id);
                        item.setCreatedAt(createdAt);
                        item.setUpdatedAt(updatedAt);
                        items.add(item);
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("Error loading vault items: " + e.getMessage());
        }
        return items;
    }

    private static VaultItem loadCategoryDetails(Connection conn, int itemId, int userId, String type, String name, boolean favorite, String notes) {
        if (type == null) type = "login";
        type = type.toLowerCase();

        try {
            switch (type) {
                case "login": {
                    String sql = "SELECT * FROM vault_logins WHERE vault_item_id = ?";
                    try (PreparedStatement ps = conn.prepareStatement(sql)) {
                        ps.setInt(1, itemId);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                String username = rs.getString("username");
                                String password = EncryptionService.decrypt(rs.getString("password"));
                                String url = rs.getString("url");
                                String totp = EncryptionService.decrypt(rs.getString("totp"));
                                return new LoginItem(userId, name, username, password, url, totp, favorite, notes);
                            }
                        }
                    }
                    return new LoginItem(userId, name, "", "", "", "", favorite, notes);
                }
                case "card": {
                    String sql = "SELECT * FROM vault_cards WHERE vault_item_id = ?";
                    try (PreparedStatement ps = conn.prepareStatement(sql)) {
                        ps.setInt(1, itemId);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                String cardholderName = rs.getString("cardholder_name");
                                String brand = rs.getString("brand");
                                String cardNumber = EncryptionService.decrypt(rs.getString("card_number"));
                                int expiryMonth = rs.getInt("expiry_month");
                                int expiryYear = rs.getInt("expiry_year");
                                String cvv = EncryptionService.decrypt(rs.getString("cvv"));
                                return new CardItem(userId, name, cardholderName, brand, cardNumber, expiryMonth, expiryYear, cvv, favorite, notes);
                            }
                        }
                    }
                    return new CardItem(userId, name, "", "", "", 0, 0, "", favorite, notes);
                }
                case "identity": {
                    String sql = "SELECT * FROM vault_identities WHERE vault_item_id = ?";
                    try (PreparedStatement ps = conn.prepareStatement(sql)) {
                        ps.setInt(1, itemId);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                String title = rs.getString("title");
                                String firstName = rs.getString("first_name");
                                String middleName = rs.getString("middle_name");
                                String lastName = rs.getString("last_name");
                                String username = rs.getString("username");
                                String company = rs.getString("company");
                                String ssn = EncryptionService.decrypt(rs.getString("ssn"));
                                String passportNumber = EncryptionService.decrypt(rs.getString("passport_number"));
                                String licenseNumber = EncryptionService.decrypt(rs.getString("license_number"));
                                String email = rs.getString("email");
                                String phone = rs.getString("phone");
                                String address1 = rs.getString("address1");
                                String address2 = rs.getString("address2");
                                String city = rs.getString("city");
                                String state = rs.getString("state");
                                String postalCode = rs.getString("postal_code");
                                String country = rs.getString("country");
                                return new IdentityItem(userId, name, title, firstName, middleName, lastName, username,
                                        company, ssn, passportNumber, licenseNumber, email, phone, address1, address2,
                                        city, state, postalCode, country, favorite, notes);
                            }
                        }
                    }
                    return new IdentityItem(userId, name, "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", favorite, notes);
                }
                case "note": {
                    String sql = "SELECT * FROM vault_notes WHERE vault_item_id = ?";
                    try (PreparedStatement ps = conn.prepareStatement(sql)) {
                        ps.setInt(1, itemId);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                String noteText = EncryptionService.decrypt(rs.getString("note_text"));
                                return new NoteItem(userId, name, noteText, favorite, notes);
                            }
                        }
                    }
                    return new NoteItem(userId, name, "", favorite, notes);
                }
                case "ssh_key":
                case "ssh": {
                    String sql = "SELECT * FROM vault_ssh_keys WHERE vault_item_id = ?";
                    try (PreparedStatement ps = conn.prepareStatement(sql)) {
                        ps.setInt(1, itemId);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next()) {
                                String privateKey = EncryptionService.decrypt(rs.getString("private_key"));
                                String publicKey = rs.getString("public_key");
                                String host = rs.getString("host");
                                return new SSHKeyItem(userId, name, privateKey, publicKey, host, favorite, notes);
                            }
                        }
                    }
                    return new SSHKeyItem(userId, name, "", "", "", favorite, notes);
                }
                default:
                    return new LoginItem(userId, name, "", "", "", "", favorite, notes);
            }
        } catch (SQLException e) {
            System.err.println("Error loading details for item " + itemId + ": " + e.getMessage());
            return null;
        }
    }

    public static String getUsername(int userId) {
        String sql = "SELECT username FROM users WHERE id = ?";
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("username");
                }
            }
        } catch (SQLException e) {
            System.err.println("Error getting username: " + e.getMessage());
        }
        return "User";
    }

    public static void upgradeUserPasswordIfLegacy(int userId, String plainPassword) {
        try (Connection conn = DBConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT password FROM users WHERE id = ?")) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String currentHash = rs.getString("password");
                    if (EncryptionService.isLegacyPlaintextPassword(currentHash)) {
                        String newHashed = EncryptionService.hashPassword(plainPassword);
                        try (PreparedStatement updatePs = conn.prepareStatement("UPDATE users SET password = ? WHERE id = ?")) {
                            updatePs.setString(1, newHashed);
                            updatePs.setInt(2, userId);
                            updatePs.executeUpdate();
                        }
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("Error during legacy password migration: " + e.getMessage());
        }
    }

    public static SecurityReport getSecurityReport(int userId) {
        List<VaultItem> items = getItemsForUser(userId);
        List<LoginItem> logins = new ArrayList<>();
        int favoritesCount = 0;

        for (VaultItem item : items) {
            if (item.isFavorite()) favoritesCount++;
            if (item instanceof LoginItem li) {
                logins.add(li);
            }
        }

        int weakCount = 0;
        int reusedCount = 0;
        int strongCount = 0;
        Map<String, Integer> passwordCounts = new HashMap<>();

        for (LoginItem login : logins) {
            String pwd = login.getPassword();
            if (pwd != null && !pwd.isEmpty()) {
                passwordCounts.put(pwd, passwordCounts.getOrDefault(pwd, 0) + 1);
                EncryptionService.PasswordStrengthInfo strength = EncryptionService.evaluatePasswordStrength(pwd);
                if (strength.getScore() < 40) {
                    weakCount++;
                } else if (strength.getScore() >= 70) {
                    strongCount++;
                }
            } else {
                weakCount++;
            }
        }

        for (Map.Entry<String, Integer> entry : passwordCounts.entrySet()) {
            if (entry.getValue() > 1) {
                reusedCount += entry.getValue();
            }
        }

        int healthScore = 100;
        if (!logins.isEmpty()) {
            int penalty = (weakCount * 25) + (reusedCount * 15);
            healthScore = Math.max(10, Math.min(100, 100 - (penalty / logins.size())));
        } else {
            healthScore = 100;
        }

        return new SecurityReport(items.size(), logins.size(), favoritesCount, weakCount, reusedCount, strongCount, healthScore, logins);
    }

    public static PasswordHealthReport getPasswordHealthReport(int userId) {
        List<VaultItem> items = getItemsForUser(userId);
        List<LoginItem> logins = new ArrayList<>();
        for (VaultItem item : items) {
            if (item instanceof LoginItem li) {
                logins.add(li);
            }
        }

        if (logins.isEmpty()) {
            return new PasswordHealthReport(
                    0, 0, 0, 0, 0, 100,
                    "No login accounts stored yet. Add accounts to evaluate password health.",
                    Collections.emptyList()
            );
        }

        // In-memory grouping for reused password detection (never persisted or logged)
        Map<String, List<LoginItem>> passwordGroups = new HashMap<>();
        for (LoginItem login : logins) {
            String pwd = login.getPassword() != null ? login.getPassword() : "";
            passwordGroups.computeIfAbsent(pwd, k -> new ArrayList<>()).add(login);
        }

        int weakCount = 0;
        int reusedAccountsCount = 0;
        int needsAttentionCount = 0;
        int strongCount = 0;
        List<PasswordHealthReport.HealthItem> healthItems = new ArrayList<>();

        for (LoginItem login : logins) {
            String pwd = login.getPassword() != null ? login.getPassword() : "";
            EncryptionService.PasswordStrengthInfo strength = EncryptionService.evaluatePasswordStrength(pwd);

            boolean isWeak = strength.getScore() < 50; // Very Weak or Weak
            if (isWeak) weakCount++;

            List<LoginItem> sharedAccounts = passwordGroups.get(pwd);
            boolean isReused = !pwd.isEmpty() && sharedAccounts != null && sharedAccounts.size() > 1;
            if (isReused) reusedAccountsCount++;

            if (strength.getScore() >= 70) strongCount++;

            boolean needsAttention = isWeak || isReused;
            if (needsAttention) needsAttentionCount++;

            // Build reuse summary without exposing the plaintext password
            String reuseDetails = "";
            if (isReused) {
                List<String> names = new ArrayList<>();
                for (LoginItem other : sharedAccounts) {
                    if (other.getId() != login.getId()) {
                        names.add(other.getName() != null ? other.getName() : "Untitled");
                    }
                }
                reuseDetails = "Shared with " + names.size() + " other account(s): " + String.join(", ", names);
            }

            // Determine primary reason/suggestion
            String reason;
            if (isWeak && isReused) {
                reason = "Weak password and reused across " + sharedAccounts.size() + " accounts. " + strength.getSuggestion();
            } else if (isWeak) {
                reason = strength.getSuggestion();
            } else if (isReused) {
                reason = "Identical password used across " + sharedAccounts.size() + " accounts (" + reuseDetails + "). Change to a unique password.";
            } else {
                reason = strength.getSuggestion();
            }

            healthItems.add(new PasswordHealthReport.HealthItem(
                    login,
                    login.getName() != null ? login.getName() : "Untitled",
                    login.getUsername() != null ? login.getUsername() : "—",
                    strength.getLabel(),
                    strength.getScore(),
                    isWeak,
                    isReused,
                    sharedAccounts != null ? sharedAccounts.size() : 1,
                    reuseDetails,
                    needsAttention,
                    reason
            ));
        }

        // Transparent calculation formula:
        // Base 100% minus deductions per login account:
        // - 40 points per weak account (pro-rated across totalLogins)
        // - 35 points per reused account (pro-rated across totalLogins)
        double deduction = ((weakCount * 40.0) + (reusedAccountsCount * 35.0)) / logins.size();
        int healthScore = (int) Math.max(0, Math.min(100, Math.round(100.0 - deduction)));

        String explanation = String.format(
                "Health Score is %d%% based on %d total accounts: %d weak (-40 pts each), %d reused (-35 pts each), and %d strong.",
                healthScore, logins.size(), weakCount, reusedAccountsCount, strongCount
        );

        // Clear temporary sensitive map
        passwordGroups.clear();

        return new PasswordHealthReport(
                logins.size(), weakCount, reusedAccountsCount, needsAttentionCount,
                strongCount, healthScore, explanation, healthItems
        );
    }

    public static class SecurityReport {
        private final int totalItems;
        private final int loginCount;
        private final int favoriteCount;
        private final int weakCount;
        private final int reusedCount;
        private final int strongCount;
        private final int healthScore;
        private final List<LoginItem> logins;

        public SecurityReport(int totalItems, int loginCount, int favoriteCount, int weakCount, int reusedCount, int strongCount, int healthScore, List<LoginItem> logins) {
            this.totalItems = totalItems;
            this.loginCount = loginCount;
            this.favoriteCount = favoriteCount;
            this.weakCount = weakCount;
            this.reusedCount = reusedCount;
            this.strongCount = strongCount;
            this.healthScore = healthScore;
            this.logins = logins;
        }

        public int getTotalItems() { return totalItems; }
        public int getLoginCount() { return loginCount; }
        public int getFavoriteCount() { return favoriteCount; }
        public int getWeakCount() { return weakCount; }
        public int getReusedCount() { return reusedCount; }
        public int getStrongCount() { return strongCount; }
        public int getHealthScore() { return healthScore; }
        public List<LoginItem> getLogins() { return logins; }
    }
}
