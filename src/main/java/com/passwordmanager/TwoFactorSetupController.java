package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.image.ImageView;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.util.ArrayList;
import java.util.List;

public class TwoFactorSetupController {

    @FXML private VBox step1Box;
    @FXML private ImageView qrCodeImageView;
    @FXML private TextField secretKeyField;

    @FXML private VBox step2Box;
    @FXML private TextField verificationCodeField;
    @FXML private Button verifyButton;
    @FXML private Label setupErrorLabel;

    @FXML private VBox step3Box;
    @FXML private GridPane recoveryCodesGrid;
    @FXML private CheckBox savedCodesCheckbox;

    @FXML private Button finishButton;
    @FXML private Button cancelButton;

    private int userId;
    private String username;
    private Stage stage;
    private Runnable onActivationComplete;

    private String generatedSecret;
    private List<String> generatedRecoveryCodes = new ArrayList<>();
    private boolean codeVerified = false;

    public void init(int userId, String username, Stage stage, Runnable onActivationComplete) {
        this.userId = userId;
        this.username = username != null ? username : "User";
        this.stage = stage;
        this.onActivationComplete = onActivationComplete;

        // 1. Generate new secret
        this.generatedSecret = TwoFactorService.generateNewSecret();
        if (secretKeyField != null) {
            secretKeyField.setText(TwoFactorService.formatSecretKeyForDisplay(generatedSecret));
        }

        // 2. Generate and display QR Code (240x240 for crisp high-DPI display)
        String uri = TwoFactorService.getOtpAuthUri(this.username, generatedSecret);
        WritableImage qr = TwoFactorService.generateQrCodeImage(uri, 240, 240);
        if (qrCodeImageView != null && qr != null) {
            qrCodeImageView.setImage(qr);
        }

        // 3. Generate initial recovery codes
        this.generatedRecoveryCodes = TwoFactorService.generateRecoveryCodes();
        populateRecoveryCodesGrid();

        // 4. Wire checkbox listener
        if (savedCodesCheckbox != null) {
            savedCodesCheckbox.selectedProperty().addListener((obs, oldV, newV) -> {
                if (finishButton != null) {
                    finishButton.setDisable(!codeVerified || !newV);
                }
            });
        }

        // 5. Enter key on verification field
        if (verificationCodeField != null) {
            verificationCodeField.setOnAction(e -> handleVerifyCode());
        }
    }

    private void populateRecoveryCodesGrid() {
        if (recoveryCodesGrid == null || generatedRecoveryCodes == null) return;
        recoveryCodesGrid.getChildren().clear();

        int col = 0;
        int row = 0;
        for (String code : generatedRecoveryCodes) {
            Label lbl = new Label(TwoFactorService.formatRecoveryCode(code));
            lbl.getStyleClass().add("recovery-code-badge");
            lbl.setAlignment(Pos.CENTER);
            lbl.setPrefWidth(180);
            recoveryCodesGrid.add(lbl, col, row);

            col++;
            if (col >= 2) {
                col = 0;
                row++;
            }
        }
    }

    @FXML
    private void handleCopySecret() {
        if (generatedSecret != null) {
            SecureClipboardManager.copy("2FA Secret Key", generatedSecret, stage);
        }
    }

    @FXML
    private void handleVerifyCode() {
        if (verificationCodeField == null) return;
        String code = verificationCodeField.getText();

        if (code == null || code.trim().isEmpty()) {
            showError("Please enter the 6-digit code from your authenticator app.");
            return;
        }

        boolean valid = TwoFactorService.verifyTotpCode(generatedSecret, code);
        if (valid) {
            codeVerified = true;
            hideError();

            verificationCodeField.setDisable(true);
            verifyButton.setDisable(true);
            verifyButton.setText("✓ Verified");

            // Reveal Step 3 (Save Recovery Codes)
            if (step3Box != null) {
                step3Box.setVisible(true);
                step3Box.setManaged(true);
            }

            if (finishButton != null && savedCodesCheckbox != null) {
                finishButton.setDisable(!savedCodesCheckbox.isSelected());
            }

            SecureClipboardManager.showToast(stage, "Authenticator code verified successfully!", true);
        } else {
            showError("Invalid 6-digit code. Please verify the time on your phone matches your computer and try again.");
            verificationCodeField.selectAll();
            verificationCodeField.requestFocus();
        }
    }

    @FXML
    private void handleCopyAllRecoveryCodes() {
        if (generatedRecoveryCodes == null || generatedRecoveryCodes.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        sb.append("SecureVault Two-Factor Authentication Recovery Codes\n");
        sb.append("Account: ").append(username).append("\n");
        sb.append("--------------------------------------------------\n");
        for (String code : generatedRecoveryCodes) {
            sb.append(TwoFactorService.formatRecoveryCode(code)).append("\n");
        }
        sb.append("--------------------------------------------------\n");
        sb.append("Keep these codes secure. Each code can only be used once.\n");

        SecureClipboardManager.copy("Recovery Codes", sb.toString(), stage);
    }

    @FXML
    private void handleFinishActivation() {
        if (!codeVerified) {
            showError("You must verify a code from your authenticator app first.");
            return;
        }
        if (savedCodesCheckbox != null && !savedCodesCheckbox.isSelected()) {
            showError("Please confirm that you have saved your recovery codes.");
            return;
        }

        boolean ok = TwoFactorService.activateTwoFactor(userId, generatedSecret, generatedRecoveryCodes);
        if (ok) {
            if (stage != null) {
                stage.close();
            }
            if (onActivationComplete != null) {
                onActivationComplete.run();
            }
        } else {
            showError("Failed to save 2FA configuration to database.");
        }
    }

    @FXML
    private void handleCancel() {
        if (stage != null) {
            stage.close();
        }
    }

    private void showError(String msg) {
        if (setupErrorLabel != null) {
            setupErrorLabel.setText(msg);
            setupErrorLabel.setVisible(true);
            setupErrorLabel.setManaged(true);
        }
    }

    private void hideError() {
        if (setupErrorLabel != null) {
            setupErrorLabel.setText("");
            setupErrorLabel.setVisible(false);
            setupErrorLabel.setManaged(false);
        }
    }
}
