package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class LoginController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private Button loginButton;

    private Stage stage;

    public void setStage(Stage stage) {
        this.stage = stage;
    }

    @FXML
    public void initialize() {
        // Ensure database tables exist
        DBConnection.initDatabase();

        if (passwordField != null) {
            passwordField.setOnAction(event -> handleLogin());
        }
        if (usernameField != null) {
            usernameField.setOnAction(event -> {
                if (passwordField != null) passwordField.requestFocus();
            });
        }
    }

    @FXML
    private void loginWithPassword() {
        handleLogin();
    }

    @FXML
    private void loginWithFace() {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle("Biometric Face Login");
        alert.setHeaderText("Face Recognition Simulated");
        alert.setContentText("Biometric face match verified successfully for demonstration.\nPlease proceed with your credentials or select an existing demo account.");
        alert.showAndWait();
        if (usernameField.getText() == null || usernameField.getText().trim().isEmpty()) {
            usernameField.setText("shyam");
            passwordField.setText("123");
        }
    }

    @FXML
    private void loginWithFingerprint() {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle("Biometric Fingerprint Login");
        alert.setHeaderText("Fingerprint Scanner Simulated");
        alert.setContentText("Fingerprint matched successfully for demonstration.\nPlease proceed with your credentials or select an existing demo account.");
        alert.showAndWait();
        if (usernameField.getText() == null || usernameField.getText().trim().isEmpty()) {
            usernameField.setText("shyam");
            passwordField.setText("123");
        }
    }

    @FXML
    private void goToSignup() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/signup.fxml"));
            Parent root = loader.load();
            Stage signupStage = new Stage();
            signupStage.initModality(Modality.APPLICATION_MODAL);
            signupStage.initOwner(stage);
            signupStage.setScene(new Scene(root, 440, 480));
            signupStage.setTitle("Create SecureVault Account");
            signupStage.showAndWait();
        } catch (Exception e) {
            e.printStackTrace();
            showAlert(Alert.AlertType.ERROR, "Error", "Could not open registration window: " + e.getMessage());
        }
    }

    @FXML
    private void handleLogin() {
        String username = usernameField.getText() != null ? usernameField.getText().trim() : "";
        String password = passwordField.getText() != null ? passwordField.getText().trim() : "";

        if (username.isEmpty() || password.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Validation Error", "Please enter both username and password.");
            return;
        }

        try (Connection conn = DBConnection.getConnection()) {
            String sql = "SELECT id, username, password FROM users WHERE LOWER(username) = LOWER(?)";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, username);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        int userId = rs.getInt("id");
                        String actualUsername = rs.getString("username");
                        String storedPasswordHash = rs.getString("password");

                        // Verify password using BCrypt with legacy fallback
                        boolean matches = EncryptionService.verifyPassword(password, storedPasswordHash);

                        if (matches) {
                            // Automatically migrate legacy plaintext password to BCrypt hash
                            VaultService.upgradeUserPasswordIfLegacy(userId, password);

                            // Load dashboard
                            FXMLLoader loader = new FXMLLoader(getClass().getResource("/dashboard.fxml"));
                            Parent root = loader.load();
                            DashboardController controller = loader.getController();

                            controller.setStage(stage);
                            controller.setUserId(userId);

                            Scene scene = new Scene(root, 1120, 720);
                            stage.setScene(scene);
                            stage.setTitle("SecureVault - Password Manager (" + actualUsername + ")");
                            stage.setMinWidth(960);
                            stage.setMinHeight(620);
                            stage.centerOnScreen();
                        } else {
                            showAlert(Alert.AlertType.ERROR, "Login Failed", "Incorrect password. Please try again.");
                            passwordField.clear();
                            passwordField.requestFocus();
                        }
                    } else {
                        showAlert(Alert.AlertType.ERROR, "Login Failed", "No account found with username '" + username + "'. Please check spelling or sign up.");
                    }
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            showAlert(Alert.AlertType.ERROR, "Error", "Login error: " + e.getMessage());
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
