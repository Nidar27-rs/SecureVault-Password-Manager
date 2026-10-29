package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;
import java.sql.*;

public class SignupController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private Button signupButton;

    @FXML
    public void initialize() {
        if (passwordField != null) {
            passwordField.setOnAction(event -> handleSignup());
        }
    }

    @FXML
    private void handleSignup() {
        String username = usernameField.getText() != null ? usernameField.getText().trim() : "";
        String password = passwordField.getText() != null ? passwordField.getText().trim() : "";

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
