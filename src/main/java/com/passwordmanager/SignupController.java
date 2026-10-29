package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;
import java.sql.*;

public class SignupController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private TextField plainPasswordField;
    @FXML private Button togglePasswordBtn;
    @FXML private Button signupButton;

    private boolean isPasswordVisible = false;

    @FXML
    public void initialize() {
        if (passwordField != null) {
            passwordField.setOnAction(event -> handleSignup());
            passwordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (!isPasswordVisible && plainPasswordField != null) {
                    plainPasswordField.setText(newVal);
                }
            });
        }
        if (plainPasswordField != null) {
            plainPasswordField.setOnAction(event -> handleSignup());
            plainPasswordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (isPasswordVisible && passwordField != null) {
                    passwordField.setText(newVal);
                }
            });
        }
        if (usernameField != null) {
            usernameField.setOnAction(event -> {
                if (isPasswordVisible && plainPasswordField != null) {
                    plainPasswordField.requestFocus();
                } else if (passwordField != null) {
                    passwordField.requestFocus();
                }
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
    private void handleSignup() {
        String username = usernameField.getText() != null ? usernameField.getText().trim() : "";
        String password = isPasswordVisible
                ? (plainPasswordField != null && plainPasswordField.getText() != null ? plainPasswordField.getText().trim() : "")
                : (passwordField != null && passwordField.getText() != null ? passwordField.getText().trim() : "");

        if (username.isEmpty() || password.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Validation Error", "Please enter both a username and a password.");
            return;
        }

        if (password.length() < 4) {
            showAlert(Alert.AlertType.WARNING, "Weak Password", "Master password must be at least 4 characters long.");
            return;
        }

        try (Connection conn = DBConnection.getConnection()) {
            DBConnection.initDatabase();

            // Check for duplicate username (case-insensitive)
            String checkSql = "SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?)";
            try (PreparedStatement checkPs = conn.prepareStatement(checkSql)) {
                checkPs.setString(1, username);
                try (ResultSet rs = checkPs.executeQuery()) {
                    if (rs.next() && rs.getInt(1) > 0) {
                        showAlert(Alert.AlertType.ERROR, "Registration Error", "Username '" + username + "' is already taken. Please choose a different username.");
                        return;
                    }
                }
            }

            // Hash password with BCrypt
            String hashedPassword = EncryptionService.hashPassword(password);

            String insertSql = "INSERT INTO users (username, password) VALUES (?, ?)";
            try (PreparedStatement insertPs = conn.prepareStatement(insertSql)) {
                insertPs.setString(1, username);
                insertPs.setString(2, hashedPassword);
                insertPs.executeUpdate();
            }

            showAlert(Alert.AlertType.INFORMATION, "Success", "Account created successfully for " + username + "! You can now log in.");

            if (signupButton != null && signupButton.getScene() != null) {
                Stage stage = (Stage) signupButton.getScene().getWindow();
                stage.close();
            }

        } catch (SQLException e) {
            System.err.println("Database error during registration: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Registration Error", "Database error: " + e.getMessage());
        }
    }

    @FXML
    private void cancelSignup() {
        if (signupButton != null && signupButton.getScene() != null) {
            Stage stage = (Stage) signupButton.getScene().getWindow();
            stage.close();
        }
    }

    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
