package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class LockScreenController {

    @FXML private Label userBadgeLabel;
    @FXML private PasswordField passwordField;
    @FXML private TextField plainPasswordField;
    @FXML private Button togglePasswordBtn;
    @FXML private Label errorLabel;
    @FXML private Button unlockButton;
    @FXML private Button logoutButton;

    private int userId;
    private String username;
    private Stage stage;
    private Runnable onUnlockSuccess;
    private Runnable onLogout;
    private boolean isPasswordVisible = false;

    public void init(int userId, String username, Stage stage, Runnable onUnlockSuccess, Runnable onLogout) {
        this.userId = userId;
        this.username = username;
        this.stage = stage;
        this.onUnlockSuccess = onUnlockSuccess;
        this.onLogout = onLogout;

        if (userBadgeLabel != null) {
            userBadgeLabel.setText(username != null ? username : "User");
        }
    }

    @FXML
    public void initialize() {
        if (passwordField != null) {
            passwordField.setOnAction(e -> handleUnlock());
            passwordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (!isPasswordVisible && plainPasswordField != null) {
                    plainPasswordField.setText(newVal);
                }
                clearError();
            });
        }
        if (plainPasswordField != null) {
            plainPasswordField.setOnAction(e -> handleUnlock());
            plainPasswordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (isPasswordVisible && passwordField != null) {
                    passwordField.setText(newVal);
                }
                clearError();
            });
        }
    }

    @FXML
    private void togglePasswordVisibility() {
        isPasswordVisible = !isPasswordVisible;
        if (isPasswordVisible) {
            if (plainPasswordField != null && passwordField != null) {
                plainPasswordField.setText(passwordField.getText());
                plainPasswordField.setVisible(true);
                plainPasswordField.setManaged(true);
                passwordField.setVisible(false);
                passwordField.setManaged(false);
                plainPasswordField.requestFocus();
                plainPasswordField.positionCaret(plainPasswordField.getText().length());
            }
            if (togglePasswordBtn != null) togglePasswordBtn.setText("🙈");
        } else {
            if (passwordField != null && plainPasswordField != null) {
                passwordField.setText(plainPasswordField.getText());
                passwordField.setVisible(true);
                passwordField.setManaged(true);
                plainPasswordField.setVisible(false);
                plainPasswordField.setManaged(false);
                passwordField.requestFocus();
                passwordField.positionCaret(passwordField.getText().length());
            }
            if (togglePasswordBtn != null) togglePasswordBtn.setText("👁");
        }
    }

    @FXML
    private void handleUnlock() {
        String enteredPassword = isPasswordVisible
                ? (plainPasswordField != null ? plainPasswordField.getText() : "")
                : (passwordField != null ? passwordField.getText() : "");

        if (enteredPassword == null || enteredPassword.isEmpty()) {
            showError("Please enter your master password.");
            return;
        }

        try (Connection conn = DBConnection.getConnection()) {
            String sql = "SELECT password FROM users WHERE id = ?";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setInt(1, userId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        String storedHash = rs.getString("password");
                        boolean match = EncryptionService.verifyPassword(enteredPassword, storedHash);
                        if (match) {
                            // Check if Two-Factor Authentication is enabled
                            if (TwoFactorService.is2FAEnabled(userId)) {
                                try {
                                    FXMLLoader verifyLoader = new FXMLLoader(getClass().getResource("/two_factor_verify.fxml"));
                                    Parent verifyRoot = verifyLoader.load();
                                    Stage verifyStage = new Stage();
                                    verifyStage.initModality(Modality.APPLICATION_MODAL);
                                    verifyStage.initOwner(stage);
                                    verifyStage.setTitle("SecureVault - 2FA Challenge");
                                    verifyStage.setScene(new Scene(verifyRoot, 420, 460));
                                    verifyStage.setResizable(false);

                                    TwoFactorVerifyController verifyController = verifyLoader.getController();
                                    final boolean[] isVerified = new boolean[]{false};

                                    verifyController.init(userId, userBadgeLabel != null ? userBadgeLabel.getText() : "User", verifyStage, () -> {
                                        isVerified[0] = true;
                                    }, () -> {
                                        isVerified[0] = false;
                                    });

                                    verifyStage.showAndWait();

                                    if (!isVerified[0]) {
                                        showError("Two-Factor Authentication verification required to unlock vault.");
                                        return;
                                    }
                                } catch (Exception ex) {
                                    showError("2FA error: " + ex.getMessage());
                                    return;
                                }
                            }

                            if (stage != null) {
                                stage.close();
                            }
                            if (onUnlockSuccess != null) {
                                onUnlockSuccess.run();
                            }
                        } else {
                            showError("Incorrect master password. Please try again.");
                            if (passwordField != null) passwordField.selectAll();
                            if (plainPasswordField != null) plainPasswordField.selectAll();
                        }
                    } else {
                        showError("User record not found. Please log in again.");
                    }
                }
            }
        } catch (SQLException e) {
            showError("Database verification failed: " + e.getMessage());
        }
    }

    @FXML
    private void handleLogout() {
        if (stage != null) {
            stage.close();
        }
        if (onLogout != null) {
            onLogout.run();
        }
    }

    private void showError(String msg) {
        if (errorLabel != null) {
            errorLabel.setText(msg);
            errorLabel.setVisible(true);
            errorLabel.setManaged(true);
        }
    }

    private void clearError() {
        if (errorLabel != null && errorLabel.isVisible()) {
            errorLabel.setText("");
            errorLabel.setVisible(false);
            errorLabel.setManaged(false);
        }
    }
}
