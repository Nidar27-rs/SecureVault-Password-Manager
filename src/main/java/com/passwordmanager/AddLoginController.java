package com.passwordmanager;

import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

public class AddLoginController {

    @FXML private Label formTitleLabel;
    @FXML private TextField nameField;
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private TextField plainPasswordField;
    @FXML private Button togglePasswordBtn;
    @FXML private TextField urlField;
    @FXML private TextField totpField;
    @FXML private TextArea notesField;
    @FXML private CheckBox favoriteCheck;

    // Generator & Strength Controls
    @FXML private VBox generatorBox;
    @FXML private Slider lengthSlider;
    @FXML private Label lengthLabel;
    @FXML private CheckBox upperCheck;
    @FXML private CheckBox lowerCheck;
    @FXML private CheckBox numbersCheck;
    @FXML private CheckBox symbolsCheck;
    @FXML private ProgressBar strengthBar;
    @FXML private Label strengthLabel;
    @FXML private Label suggestionLabel;

    @FXML private Button saveButton;
    @FXML private Button cancelButton;

    private int userId;
    private Stage stage;
    private LoginItem editItem = null;
    private boolean isPasswordVisible = false;

    public void setUserId(int userId) { this.userId = userId; }
    public void setStage(Stage stage) { this.stage = stage; }

    public void setEditItem(LoginItem item) {
        this.editItem = item;
        if (item != null) {
            if (formTitleLabel != null) formTitleLabel.setText("Edit Login Credential");
            if (nameField != null) nameField.setText(item.getName());
            if (usernameField != null) usernameField.setText(item.getUsername());
            if (passwordField != null) passwordField.setText(item.getPassword());
            if (plainPasswordField != null) plainPasswordField.setText(item.getPassword());
            if (urlField != null) urlField.setText(item.getUrl());
            if (totpField != null) totpField.setText(item.getTotp());
            if (notesField != null) notesField.setText(item.getNotes());
            if (favoriteCheck != null) favoriteCheck.setSelected(item.isFavorite());
            updatePasswordStrength(item.getPassword());
        }
    }

    @FXML
    public void initialize() {
        if (lengthSlider != null && lengthLabel != null) {
            lengthSlider.setMin(6);
            lengthSlider.setMax(32);
            lengthSlider.setValue(16);
            lengthLabel.setText("16");
            lengthSlider.valueProperty().addListener((obs, oldVal, newVal) -> {
                int len = newVal.intValue();
                lengthLabel.setText(String.valueOf(len));
            });
        }

        // Live strength evaluation
        if (passwordField != null) {
            passwordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (!isPasswordVisible && plainPasswordField != null) {
                    plainPasswordField.setText(newVal);
                }
                updatePasswordStrength(newVal);
            });
        }
        if (plainPasswordField != null) {
            plainPasswordField.textProperty().addListener((obs, oldVal, newVal) -> {
                if (isPasswordVisible && passwordField != null) {
                    passwordField.setText(newVal);
                }
                updatePasswordStrength(newVal);
            });
        }
    }

    private void updatePasswordStrength(String pwd) {
        if (strengthBar != null && strengthLabel != null) {
            if (pwd == null || pwd.trim().isEmpty()) {
                strengthBar.setProgress(0.0);
                strengthLabel.setText("Empty");
                strengthLabel.setStyle("-fx-text-fill: #64748b; -fx-font-weight: bold;");
                if (suggestionLabel != null) {
                    suggestionLabel.setText("");
                    suggestionLabel.setVisible(false);
                    suggestionLabel.setManaged(false);
                }
                return;
            }

            EncryptionService.PasswordStrengthInfo info = EncryptionService.evaluatePasswordStrength(pwd);
            strengthBar.setProgress(info.getScore() / 100.0);
            strengthLabel.setText(info.getLabel() + " (" + info.getScore() + "%)");
            strengthLabel.setStyle("-fx-text-fill: " + info.getColor() + "; -fx-font-weight: bold;");

            if (suggestionLabel != null) {
                suggestionLabel.setText(info.getSuggestion());
                suggestionLabel.setStyle("-fx-text-fill: " + (info.getScore() >= 70 ? "#10b981" : "#94a3b8") + "; -fx-font-size: 11px;");
                suggestionLabel.setVisible(true);
                suggestionLabel.setManaged(true);
            }
        }
    }

    @FXML
    private void togglePasswordVisibility() {
        isPasswordVisible = !isPasswordVisible;
        if (isPasswordVisible) {
            plainPasswordField.setText(passwordField.getText());
            plainPasswordField.setVisible(true);
            plainPasswordField.setManaged(true);
            passwordField.setVisible(false);
            passwordField.setManaged(false);
            togglePasswordBtn.setText("🙈");
        } else {
            passwordField.setText(plainPasswordField.getText());
            passwordField.setVisible(true);
            passwordField.setManaged(true);
            plainPasswordField.setVisible(false);
            plainPasswordField.setManaged(false);
            togglePasswordBtn.setText("👁️");
        }
    }

    @FXML
    private void toggleGenerator() {
        if (generatorBox != null) {
            boolean visible = !generatorBox.isVisible();
            generatorBox.setVisible(visible);
            generatorBox.setManaged(visible);
        }
    }

    @FXML
    private void generatePassword(ActionEvent event) {
        int length = lengthSlider != null ? (int) lengthSlider.getValue() : 16;
        boolean upper = upperCheck != null && upperCheck.isSelected();
        boolean lower = lowerCheck != null && lowerCheck.isSelected();
        boolean numbers = numbersCheck != null && numbersCheck.isSelected();
        boolean symbols = symbolsCheck != null && symbolsCheck.isSelected();

        if (!upper && !lower && !numbers && !symbols) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Generator Validation");
            alert.setHeaderText(null);
            alert.setContentText("Please select at least one character category (Uppercase, Lowercase, Numbers, or Symbols) to generate a password.");
            alert.showAndWait();
            return;
        }

        try {
            String generated = EncryptionService.generatePassword(length, upper, lower, numbers, symbols);
            if (passwordField != null) passwordField.setText(generated);
            if (plainPasswordField != null) plainPasswordField.setText(generated);
            updatePasswordStrength(generated);
        } catch (IllegalArgumentException e) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Generator Validation");
            alert.setHeaderText(null);
            alert.setContentText(e.getMessage());
            alert.showAndWait();
        }
    }

    @FXML
    private void copyPassword() {
        String pwd = isPasswordVisible ? plainPasswordField.getText() : passwordField.getText();
        if (pwd != null && !pwd.isEmpty()) {
            ClipboardContent content = new ClipboardContent();
            content.putString(pwd);
            Clipboard.getSystemClipboard().setContent(content);

            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.setTitle("Copied");
            alert.setHeaderText(null);
            alert.setContentText("Password copied to clipboard.");
            alert.showAndWait();
        }
    }

    @FXML
    private void handleSave(ActionEvent event) {
        String name = nameField.getText() != null ? nameField.getText().trim() : "";
        if (name.isEmpty()) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Validation Warning");
            alert.setHeaderText(null);
            alert.setContentText("Please provide an item name (e.g. Google, GitHub, Netflix).");
            alert.showAndWait();
            return;
        }

        String pwd = isPasswordVisible ? plainPasswordField.getText() : passwordField.getText();

        if (editItem != null) {
            editItem.setName(name);
            editItem.setUsername(usernameField.getText() != null ? usernameField.getText().trim() : "");
            editItem.setPassword(pwd != null ? pwd : "");
            editItem.setUrl(urlField.getText() != null ? urlField.getText().trim() : "");
            editItem.setTotp(totpField.getText() != null ? totpField.getText().trim() : "");
            editItem.setFavorite(favoriteCheck.isSelected());
            editItem.setNotes(notesField.getText() != null ? notesField.getText().trim() : "");

            boolean success = VaultService.updateItem(editItem);
            if (!success) {
                showError("Failed to update login credential in database.");
                return;
            }
        } else {
            LoginItem item = new LoginItem(
                    userId,
                    name,
                    usernameField.getText() != null ? usernameField.getText().trim() : "",
                    pwd != null ? pwd : "",
                    urlField.getText() != null ? urlField.getText().trim() : "",
                    totpField.getText() != null ? totpField.getText().trim() : "",
                    favoriteCheck.isSelected(),
                    notesField.getText() != null ? notesField.getText().trim() : ""
            );
            boolean success = VaultService.saveItem(item);
            if (!success) {
                showError("Failed to save login credential to database.");
                return;
            }
        }

        if (stage != null) stage.close();
    }

    @FXML
    private void handleCancel(ActionEvent event) {
        if (stage != null) stage.close();
    }

    private void showError(String msg) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Database Error");
        alert.setHeaderText(null);
        alert.setContentText(msg);
        alert.showAndWait();
    }
}
