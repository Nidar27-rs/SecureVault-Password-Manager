package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;

public class AddSSHKeyController {
    @FXML private Label formTitleLabel;
    @FXML private TextField nameField;
    @FXML private TextField hostField;
    @FXML private TextArea privateKeyArea;
    @FXML private TextArea publicKeyArea;
    @FXML private TextArea notesField;
    @FXML private CheckBox favoriteCheck;
    @FXML private Button saveButton;
    @FXML private Button cancelButton;

    private int userId;
    private Stage stage;
    private SSHKeyItem editItem = null;

    public void setUserId(int userId) { this.userId = userId; }
    public void setStage(Stage stage) { this.stage = stage; }

    public void setEditItem(SSHKeyItem item) {
        this.editItem = item;
        if (item != null) {
            if (formTitleLabel != null) formTitleLabel.setText("Edit SSH Key");
            if (nameField != null) nameField.setText(item.getName());
            if (hostField != null) hostField.setText(item.getHost());
            if (privateKeyArea != null) privateKeyArea.setText(item.getPrivateKey());
            if (publicKeyArea != null) publicKeyArea.setText(item.getPublicKey());
            if (notesField != null) notesField.setText(item.getNotes());
            if (favoriteCheck != null) favoriteCheck.setSelected(item.isFavorite());
        }
    }

    @FXML
    private void handleSave() {
        String name = nameField.getText() != null ? nameField.getText().trim() : "";
        if (name.isEmpty()) {
            showAlert("Validation Warning", "Please enter a key name (e.g. GitHub Deploy Key, AWS Production).");
            return;
        }

        if (editItem != null) {
            editItem.setName(name);
            editItem.setHost(hostField.getText() != null ? hostField.getText().trim() : "");
            editItem.setPrivateKey(privateKeyArea != null ? privateKeyArea.getText() : "");
            editItem.setPublicKey(publicKeyArea != null ? publicKeyArea.getText() : "");
            editItem.setNotes(notesField != null ? notesField.getText() : "");
            editItem.setFavorite(favoriteCheck != null && favoriteCheck.isSelected());

            boolean success = VaultService.updateItem(editItem);
            if (!success) {
                showAlert("Error", "Failed to update SSH key in database.");
                return;
            }
        } else {
            SSHKeyItem item = new SSHKeyItem(
                    userId,
                    name,
                    privateKeyArea != null ? privateKeyArea.getText() : "",
                    publicKeyArea != null ? publicKeyArea.getText() : "",
                    hostField.getText() != null ? hostField.getText().trim() : "",
                    favoriteCheck != null && favoriteCheck.isSelected(),
                    notesField != null ? notesField.getText() : ""
            );
            boolean success = VaultService.saveItem(item);
            if (!success) {
                showAlert("Error", "Failed to save SSH key to database.");
                return;
            }
        }

        if (stage != null) stage.close();
    }

    @FXML
    private void handleCancel() {
        if (stage != null) stage.close();
    }

    private void showAlert(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.WARNING);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
