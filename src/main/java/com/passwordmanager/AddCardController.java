package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;

import java.time.Year;

public class AddCardController {
    @FXML private Label formTitleLabel;
    @FXML private TextField nameField;
    @FXML private TextField cardholderField;
    @FXML private TextField brandField;
    @FXML private TextField numberField;
    @FXML private ComboBox<Integer> monthCombo;
    @FXML private ComboBox<Integer> yearCombo;
    @FXML private TextField cvvField;
    @FXML private TextArea notesField;
    @FXML private CheckBox favoriteCheck;
    @FXML private Button saveButton;
    @FXML private Button cancelButton;

    private int userId;
    private Stage stage;
    private CardItem editItem = null;

    public void setUserId(int userId) { this.userId = userId; }
    public void setStage(Stage stage) { this.stage = stage; }

    public void setEditItem(CardItem item) {
        this.editItem = item;
        if (item != null) {
            if (formTitleLabel != null) formTitleLabel.setText("Edit Payment Card");
            if (nameField != null) nameField.setText(item.getName());
            if (cardholderField != null) cardholderField.setText(item.getCardholderName());
            if (brandField != null) brandField.setText(item.getBrand());
            if (numberField != null) numberField.setText(item.getCardNumber());
            if (monthCombo != null && item.getExpiryMonth() > 0) monthCombo.setValue(item.getExpiryMonth());
            if (yearCombo != null && item.getExpiryYear() > 0) yearCombo.setValue(item.getExpiryYear());
            if (cvvField != null) cvvField.setText(item.getCvv());
            if (notesField != null) notesField.setText(item.getNotes());
            if (favoriteCheck != null) favoriteCheck.setSelected(item.isFavorite());
        }
    }

    @FXML
    public void initialize() {
        if (monthCombo != null) {
            for (int m = 1; m <= 12; m++) {
                monthCombo.getItems().add(m);
            }
            monthCombo.setValue(1);
        }
        if (yearCombo != null) {
            int currentYear = Year.now().getValue();
            for (int y = currentYear; y <= currentYear + 15; y++) {
                yearCombo.getItems().add(y);
            }
            yearCombo.setValue(currentYear);
        }
    }

    @FXML
    private void handleSave() {
        String name = nameField.getText() != null ? nameField.getText().trim() : "";
        if (name.isEmpty()) {
            showAlert("Validation Warning", "Please enter a card name (e.g. Chase Sapphire, Work Visa).");
            return;
        }

        int month = (monthCombo != null && monthCombo.getValue() != null) ? monthCombo.getValue() : 1;
        int year = (yearCombo != null && yearCombo.getValue() != null) ? yearCombo.getValue() : Year.now().getValue();

        if (editItem != null) {
            editItem.setName(name);
            editItem.setCardholderName(cardholderField.getText() != null ? cardholderField.getText().trim() : "");
            editItem.setBrand(brandField.getText() != null ? brandField.getText().trim() : "");
            editItem.setCardNumber(numberField.getText() != null ? numberField.getText().trim() : "");
            editItem.setExpiryMonth(month);
            editItem.setExpiryYear(year);
            editItem.setCvv(cvvField.getText() != null ? cvvField.getText().trim() : "");
            editItem.setNotes(notesField != null ? notesField.getText() : "");
            editItem.setFavorite(favoriteCheck != null && favoriteCheck.isSelected());

            boolean success = VaultService.updateItem(editItem);
            if (!success) {
                showAlert("Error", "Failed to update card in database.");
                return;
            }
        } else {
            CardItem item = new CardItem(
                    userId,
                    name,
                    cardholderField.getText() != null ? cardholderField.getText().trim() : "",
                    brandField.getText() != null ? brandField.getText().trim() : "",
                    numberField.getText() != null ? numberField.getText().trim() : "",
                    month,
                    year,
                    cvvField.getText() != null ? cvvField.getText().trim() : "",
                    favoriteCheck != null && favoriteCheck.isSelected(),
                    notesField != null ? notesField.getText() : ""
            );
            boolean success = VaultService.saveItem(item);
            if (!success) {
                showAlert("Error", "Failed to save card to database.");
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
