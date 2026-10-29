package com.passwordmanager;

import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import org.junit.jupiter.api.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class SecurityCommandCenterTest {

    private static int testUserId;
    private static final String TEST_USERNAME = "test_sec_center_user";
    private static final String TEST_PASSWORD = "MasterSecurityPassword123!";

    @BeforeAll
    static void initSuite() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
            // JavaFX Platform already initialized
        }

        DBConnection.initDatabase();

        // Create a clean dedicated test user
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

    @Test
    @Order(1)
    @DisplayName("Test 1: Empty Vault Security Score and Baseline Handling")
    void testEmptyVaultSecurityScore() {
        // Test user currently has 0 items
        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);

        assertNotNull(report, "Health report must not be null");
        assertEquals(0, report.getTotalAccounts(), "Total accounts must be 0 for empty vault");
        assertEquals(0, report.getWeakCount(), "Weak count must be 0 for empty vault");
        assertEquals(0, report.getReusedCount(), "Reused count must be 0 for empty vault");
        assertEquals(0, report.getNeedsAttentionCount(), "Needs attention count must be 0");
        assertEquals(0, report.getStrongCount(), "Strong count must be 0");
        assertEquals(100, report.getHealthScore(), "Empty vault baseline score must be 100%");
        assertTrue(report.getItems().isEmpty(), "Health items list must be empty");
        assertTrue(report.getScoreExplanation().contains("No login accounts stored yet"),
                "Explanation must clearly state vault is empty");
    }

    @Test
    @Order(2)
    @DisplayName("Test 2: Password Strength Classification Rules")
    void testPasswordStrengthClassification() {
        // Weak passwords (score < 50)
        EncryptionService.PasswordStrengthInfo weak1 = EncryptionService.evaluatePasswordStrength("12345");
        assertTrue(weak1.getScore() < 50, "Short numeric password must be weak");
        assertEquals("Very Weak", weak1.getLabel());

        EncryptionService.PasswordStrengthInfo weak2 = EncryptionService.evaluatePasswordStrength("password");
        assertTrue(weak2.getScore() < 50, "Common dictionary word 'password' must be weak");

        EncryptionService.PasswordStrengthInfo weak3 = EncryptionService.evaluatePasswordStrength("abcdefg");
        assertTrue(weak3.getScore() < 50, "Sequential lowercase characters must be weak");

        // Medium passwords (50 <= score < 70)
        EncryptionService.PasswordStrengthInfo medium = EncryptionService.evaluatePasswordStrength("BlueSky2024");
        assertTrue(medium.getScore() >= 50 && medium.getScore() < 70, "Mixed password should be Medium (score=" + medium.getScore() + ")");
        assertEquals("Medium", medium.getLabel());

        // Strong / Very Strong passwords (score >= 70)
        EncryptionService.PasswordStrengthInfo strong = EncryptionService.evaluatePasswordStrength("K9#mQ!zP2$vL7wR@");
        assertTrue(strong.getScore() >= 70, "16-char high entropy password must be Strong or Very Strong");
        assertEquals("Very Strong", strong.getLabel());
        assertTrue(strong.getScore() >= 80, "Score should be high for 16-char diverse password");
    }

    @Test
    @Order(3)
    @DisplayName("Test 3: Deterministic Security Score Calculation with Mixed Logins")
    void testDeterministicSecurityScoreCalculation() {
        // Insert 4 logins for test user:
        // Item 1: Weak password ("123")
        // Item 2: Reused password ("SharedP@ssword999!") on Account A (strong & reused)
        // Item 3: Reused password ("SharedP@ssword999!") on Account B (strong & reused)
        // Item 4: Strong unique password ("X#9kP$2mQ!zL5wR@") on Account C (strong & unique)
        LoginItem item1 = new LoginItem(testUserId, "Legacy Portal", "user1", "123", "https://portal.com", "", false, "");
        LoginItem item2 = new LoginItem(testUserId, "Account A", "userA", "SharedP@ssword999!", "https://siteA.com", "", false, "");
        LoginItem item3 = new LoginItem(testUserId, "Account B", "userB", "SharedP@ssword999!", "https://siteB.com", "", false, "");
        LoginItem item4 = new LoginItem(testUserId, "Account C", "userC", "X#9kP$2mQ!zL5wR@", "https://siteC.com", "", false, "");

        assertTrue(VaultService.saveItem(item1), "Item 1 must save");
        assertTrue(VaultService.saveItem(item2), "Item 2 must save");
        assertTrue(VaultService.saveItem(item3), "Item 3 must save");
        assertTrue(VaultService.saveItem(item4), "Item 4 must save");

        // Audit the vault
        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);
        assertNotNull(report);
        assertEquals(4, report.getTotalAccounts(), "Total accounts must equal 4");
        assertEquals(1, report.getWeakCount(), "Weak count must equal 1 (item 1)");
        assertEquals(2, report.getReusedCount(), "Reused count must equal 2 (items 2 and 3)");
        assertEquals(3, report.getNeedsAttentionCount(), "Needs attention must equal 3 (items 1, 2, 3)");
        assertEquals(3, report.getStrongCount(), "Strong count must equal 3 (items 2, 3, 4)");

        // Deterministic scoring formula check:
        // deduction = ((1 * 40.0) + (2 * 35.0)) / 4.0 = (40.0 + 70.0) / 4.0 = 110.0 / 4.0 = 27.5
        // healthScore = Math.round(100.0 - 27.5) = Math.round(72.5) = 73
        assertEquals(73, report.getHealthScore(), "Health score must be deterministically calculated as 73%");
        assertTrue(report.getScoreExplanation().contains("Health Score is 73%"), "Explanation must state 73%");
    }

    @Test
    @Order(4)
    @DisplayName("Test 4: Reused Password Detection Context and Reason")
    void testReusedPasswordDetails() {
        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);
        List<PasswordHealthReport.HealthItem> items = report.getItems();
        assertEquals(4, items.size());

        PasswordHealthReport.HealthItem reusedItemA = items.stream()
                .filter(i -> "Account A".equals(i.getAccountName()))
                .findFirst()
                .orElse(null);

        assertNotNull(reusedItemA, "Account A must be present in report");
        assertTrue(reusedItemA.isReused(), "Account A must be marked as reused");
        assertFalse(reusedItemA.isWeak(), "Account A password is strong, not weak");
        assertEquals(2, reusedItemA.getReuseCount(), "Should indicate shared across 2 accounts");
        assertTrue(reusedItemA.getReuseDetails().contains("Account B"), "Reuse details must mention Account B");
        assertTrue(reusedItemA.getPrimaryReason().contains("Identical password used across 2 accounts"),
                "Primary reason must explain identical password usage");
    }

    @Test
    @Order(5)
    @DisplayName("Test 5: Live 2FA Status Reflection in Security Center")
    void testLiveTwoFactorStatusReflection() {
        // By default, 2FA is disabled for test user
        assertFalse(TwoFactorService.is2FAEnabled(testUserId), "2FA should initially be disabled");

        // Enable 2FA
        String secret = TwoFactorService.generateNewSecret();
        List<String> codes = TwoFactorService.generateRecoveryCodes();
        assertTrue(TwoFactorService.activateTwoFactor(testUserId, secret, codes), "2FA activation should succeed");

        // Now 2FA is enabled
        assertTrue(TwoFactorService.is2FAEnabled(testUserId), "2FA status must reflect enabled in live settings");
        assertEquals(8, TwoFactorService.getRemainingRecoveryCodesCount(testUserId), "Should have 8 recovery codes");

        // Disable 2FA
        assertTrue(TwoFactorService.disableTwoFactor(testUserId), "2FA disabling should succeed");
        assertFalse(TwoFactorService.is2FAEnabled(testUserId), "2FA status must reflect disabled after deactivation");
    }

    @Test
    @Order(6)
    @DisplayName("Test 6: Deduplication of Weak and Reused Accounts in Needs Attention")
    void testDeduplicationOfWeakAndReusedAccounts() {
        // Add an account that is BOTH weak AND reused (e.g. "123" shared with Item 1)
        LoginItem duplicateWeak = new LoginItem(testUserId, "Legacy Portal Clone", "userClone", "123", "https://clone.com", "", false, "");
        assertTrue(VaultService.saveItem(duplicateWeak));

        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);
        assertEquals(5, report.getTotalAccounts());
        // Weak accounts: Item 1 ("123") and duplicateWeak ("123") -> 2 weak
        assertEquals(2, report.getWeakCount());
        // Reused accounts: Item 2 & 3 ("SharedP@ssword999!") + Item 1 & duplicateWeak ("123") -> 4 reused
        assertEquals(4, report.getReusedCount());
        // Needs attention: Item 1 (weak & reused), duplicateWeak (weak & reused), Item 2 (reused), Item 3 (reused) -> 4 accounts
        // (Account C is strong & unique, so total needs attention = 4, not 6 from double-counting!)
        assertEquals(4, report.getNeedsAttentionCount(), "Accounts that are both weak and reused must NOT be double-counted");
    }

    @Test
    @Order(7)
    @DisplayName("Test 7: Phase 4 Visual Analytics - Strength Distribution Counts & Percentages (Graph A)")
    void testVisualAnalyticsStrengthDistribution() {
        // Add a Medium password item to verify all 3 categories (Strong, Medium, Weak)
        LoginItem mediumItem = new LoginItem(testUserId, "Account D (Medium)", "userD", "BlueSky2024", "https://medium.com", "", false, "");
        assertTrue(VaultService.saveItem(mediumItem));

        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);
        assertEquals(6, report.getTotalAccounts(), "Total accounts should now be 6");

        // Verify counts
        int strong = report.getStrongCount();
        int medium = report.getMediumCount();
        int weak = report.getWeakCount();

        assertEquals(3, strong, "Strong accounts count must be 3 (Items 2, 3, 4)");
        assertEquals(1, medium, "Medium accounts count must be 1 (Item D)");
        assertEquals(2, weak, "Weak accounts count must be 2 (Item 1, Clone)");

        // Category count invariant: Strong + Medium + Weak MUST equal Total Accounts
        assertEquals(report.getTotalAccounts(), strong + medium + weak,
                "Sum of strong, medium, and weak must exactly equal total accounts (no leakage or missing classification)");

        // Verify percentages
        double strongPct = report.getStrongPercentage();
        double mediumPct = report.getMediumPercentage();
        double weakPct = report.getWeakPercentage();

        assertEquals(50.0, strongPct, 0.01, "Strong percentage must be 50.0% (3/6)");
        assertEquals(16.67, mediumPct, 0.05, "Medium percentage must be ~16.67% (1/6)");
        assertEquals(33.33, weakPct, 0.05, "Weak percentage must be ~33.33% (2/6)");

        // Percentage invariant: Sum of percentages MUST equal 100%
        assertEquals(100.0, strongPct + mediumPct + weakPct, 0.1,
                "Sum of category percentages must equal 100%");
    }

    @Test
    @Order(8)
    @DisplayName("Test 8: Phase 4 Visual Analytics - Password Reuse Statistics & Non-Duplication (Graph C)")
    void testVisualAnalyticsPasswordReuseAnalysis() {
        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);
        assertEquals(6, report.getTotalAccounts());

        int unique = report.getUniqueCount();
        int reused = report.getReusedCount();

        // Unique: Item 4 ("Un1queP@ssword#2026!Sec") and Item D ("BlueSky2024") -> 2 unique
        assertEquals(2, unique, "Unique accounts count must be 2");
        // Reused: Item 1 & Clone ("123") + Item 2 & 3 ("SharedP@ssword999!") -> 4 reused
        assertEquals(4, reused, "Reused accounts count must be 4");

        // Mathematical invariant: Unique Accounts + Reused Accounts MUST equal Total Accounts
        assertEquals(report.getTotalAccounts(), unique + reused,
                "Unique + Reused accounts must strictly equal total accounts, preventing double-counting");

        // Verify percentages
        double uniquePct = report.getUniquePercentage();
        double reusedPct = report.getReusedPercentage();

        assertEquals(33.33, uniquePct, 0.05, "Unique percentage must be ~33.33% (2/6)");
        assertEquals(66.67, reusedPct, 0.05, "Reused percentage must be ~66.67% (4/6)");
        assertEquals(100.0, uniquePct + reusedPct, 0.1, "Unique and reused percentages must sum to 100%");
    }

    @Test
    @Order(9)
    @DisplayName("Test 9: Phase 4 Visual Analytics - Score Consistency Between Center and Graphs (Graph B)")
    void testSecurityScoreConsistency() {
        PasswordHealthReport report = VaultService.getPasswordHealthReport(testUserId);

        // Deductions with 6 accounts:
        // Weak: 2 * 40 = 80
        // Reused: 4 * 35 = 140
        // Total deduction = (80 + 140) / 6.0 = 220 / 6 = 36.6667
        // Score = 100 - 37 = 63%
        int expectedScore = (int) Math.round(100.0 - ((2 * 40.0 + 4 * 35.0) / 6.0));
        assertEquals(expectedScore, report.getHealthScore(),
                "Report score must match deterministic formula");
        assertTrue(report.getHealthScore() >= 0 && report.getHealthScore() <= 100,
                "Score must always be bounded in 0..100 range");
    }

    @Test
    @Order(10)
    @DisplayName("Test 10: Phase 4 Visual Analytics - Empty Vault Zero Handling & Division Safety")
    void testEmptyVaultVisualAnalyticsSafety() {
        // Evaluate an empty vault report directly
        PasswordHealthReport emptyReport = new PasswordHealthReport(
                0, 0, 0, 0, 0, 100, "Empty vault baseline", Collections.emptyList()
        );

        assertEquals(0, emptyReport.getTotalAccounts());
        assertEquals(0, emptyReport.getStrongCount());
        assertEquals(0, emptyReport.getMediumCount());
        assertEquals(0, emptyReport.getWeakCount());
        assertEquals(0, emptyReport.getUniqueCount());
        assertEquals(0, emptyReport.getReusedCount());
        assertEquals(100, emptyReport.getHealthScore(), "Baseline score for empty vault must be 100%");

        // Verify all percentages return 0.0 instead of NaN or throwing ArithmeticException
        assertEquals(0.0, emptyReport.getStrongPercentage(), "Strong percentage on empty vault must be 0.0");
        assertEquals(0.0, emptyReport.getMediumPercentage(), "Medium percentage on empty vault must be 0.0");
        assertEquals(0.0, emptyReport.getWeakPercentage(), "Weak percentage on empty vault must be 0.0");
        assertEquals(0.0, emptyReport.getUniquePercentage(), "Unique percentage on empty vault must be 0.0");
        assertEquals(0.0, emptyReport.getReusedPercentage(), "Reused percentage on empty vault must be 0.0");
        assertFalse(Double.isNaN(emptyReport.getStrongPercentage()));
        assertFalse(Double.isInfinite(emptyReport.getStrongPercentage()));
    }

    @Test
    @Order(11)
    @DisplayName("Test 11: FXML Layout & Visual Analytics Component Wiring Verification")
    void testDashboardFxmlAndAnalyticsWiring() throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Throwable> err = new AtomicReference<>();
        Platform.runLater(() -> {
            try {
                FXMLLoader loader = new FXMLLoader(getClass().getResource("/dashboard.fxml"));
                Parent root = loader.load();
                assertNotNull(root, "Root layout must load cleanly from dashboard.fxml");
                DashboardController controller = loader.getController();
                assertNotNull(controller, "DashboardController must be initialized by FXMLLoader");
                controller.setUserId(testUserId);
                latch.countDown();
            } catch (Throwable t) {
                err.set(t);
                latch.countDown();
            }
        });

        assertTrue(latch.await(10, TimeUnit.SECONDS), "FXML loading timed out");
        if (err.get() != null) {
            fail("dashboard.fxml failed to load: " + err.get().getMessage(), err.get());
        }
    }
}
