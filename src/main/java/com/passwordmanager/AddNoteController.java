package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;

public class AddNoteController {
    @FXML private Label formTitleLabel;
    @FXML private TextField nameField;
    @FXML private TextArea noteTextField;
    @FXML private TextArea notesField;
    @FXML private CheckBox favoriteCheck;
    @FXML private Button saveButton;
    @FXML private Button cancelButton;

    private int userId;
    private Stage stage;
    private NoteItem editItem = null;

    public void setUserId(int userId) { this.userId = userId; }
    public void setStage(Stage stage) { this.stage = stage; }

    public void setEditItem(NoteItem item) {
        this.editItem = item;
        if (item != null) {
            if (formTitleLabel != null) formTitleLabel.setText("Edit Secure Note");
            if (nameField != null) nameField.setText(item.getName());
            if (noteTextField != null) noteTextField.setText(item.getNoteText());
            if (notesField != null) notesField.setText(item.getNotes());
            if (favoriteCheck != null) favoriteCheck.setSelected(item.isFavorite());
        }
    }

    @FXML
    private void handleSave() {
        String name = nameField.getText() != null ? nameField.getText().trim() : "";
        if (name.isEmpty()) {
            showAlert("Validation Warning", "Please enter a note title (e.g. WiFi Passwords, Safe Combo).");
            return;
        }

        if (editItem != null) {
            editItem.setName(name);
            editItem.setNoteText(noteTextField != null ? noteTextField.getText() : "");
            editItem.setNotes(notesField != null ? notesField.getText() : "");
            editItem.setFavorite(favoriteCheck != null && favoriteCheck.isSelected());

            boolean success = VaultService.updateItem(editItem);
            if (!success) {
                showAlert("Error", "Failed to update note in database.");
                return;
            }
        } else {
            NoteItem item = new NoteItem(
                    userId,
                    name,
                    noteTextField != null ? noteTextField.getText() : "",
                    favoriteCheck != null && favoriteCheck.isSelected(),
                    notesField != null ? notesField.getText() : ""
            );
            boolean success = VaultService.saveItem(item);
            if (!success) {
                showAlert("Error", "Failed to save note to database.");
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
