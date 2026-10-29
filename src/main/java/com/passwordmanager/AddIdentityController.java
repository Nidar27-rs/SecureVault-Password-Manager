package com.passwordmanager;

import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.Stage;

public class AddIdentityController {
    @FXML private Label formTitleLabel;
    @FXML private TextField nameField;
    @FXML private TextField titleField;
    @FXML private TextField firstNameField;
    @FXML private TextField middleNameField;
    @FXML private TextField lastNameField;
    @FXML private TextField usernameField;
    @FXML private TextField companyField;
    @FXML private TextField ssnField;
    @FXML private TextField passportNumberField;
    @FXML private TextField licenseNumberField;
    @FXML private TextField emailField;
    @FXML private TextField phoneField;
    @FXML private TextField address1Field;
    @FXML private TextField address2Field;
    @FXML private TextField cityField;
    @FXML private TextField stateField;
    @FXML private TextField postalCodeField;
    @FXML private TextField countryField;
    @FXML private TextArea notesField;
    @FXML private CheckBox favoriteCheck;
    @FXML private Button saveButton;
    @FXML private Button cancelButton;

    private int userId;
    private Stage stage;
    private IdentityItem editItem = null;

    public void setUserId(int userId) { this.userId = userId; }
    public void setStage(Stage stage) { this.stage = stage; }

    public void setEditItem(IdentityItem item) {
        this.editItem = item;
        if (item != null) {
            if (formTitleLabel != null) formTitleLabel.setText("Edit Identity");
            if (nameField != null) nameField.setText(item.getName());
            if (titleField != null) titleField.setText(item.getTitle());
            if (firstNameField != null) firstNameField.setText(item.getFirstName());
            if (middleNameField != null) middleNameField.setText(item.getMiddleName());
            if (lastNameField != null) lastNameField.setText(item.getLastName());
            if (usernameField != null) usernameField.setText(item.getUsername());
            if (companyField != null) companyField.setText(item.getCompany());
            if (ssnField != null) ssnField.setText(item.getSsn());
            if (passportNumberField != null) passportNumberField.setText(item.getPassportNumber());
            if (licenseNumberField != null) licenseNumberField.setText(item.getLicenseNumber());
            if (emailField != null) emailField.setText(item.getEmail());
            if (phoneField != null) phoneField.setText(item.getPhone());
            if (address1Field != null) address1Field.setText(item.getAddress1());
            if (address2Field != null) address2Field.setText(item.getAddress2());
            if (cityField != null) cityField.setText(item.getCity());
            if (stateField != null) stateField.setText(item.getState());
            if (postalCodeField != null) postalCodeField.setText(item.getPostalCode());
            if (countryField != null) countryField.setText(item.getCountry());
            if (notesField != null) notesField.setText(item.getNotes());
            if (favoriteCheck != null) favoriteCheck.setSelected(item.isFavorite());
        }
    }

    @FXML
    private void handleSave() {
        String name = nameField.getText() != null ? nameField.getText().trim() : "";
        if (name.isEmpty()) {
            showAlert("Validation Warning", "Please enter an identity profile name (e.g. Personal ID, Work Profile).");
            return;
        }

        if (editItem != null) {
            editItem.setName(name);
            editItem.setTitle(getText(titleField));
            editItem.setFirstName(getText(firstNameField));
            editItem.setMiddleName(getText(middleNameField));
            editItem.setLastName(getText(lastNameField));
            editItem.setUsername(getText(usernameField));
            editItem.setCompany(getText(companyField));
            editItem.setSsn(getText(ssnField));
            editItem.setPassportNumber(getText(passportNumberField));
            editItem.setLicenseNumber(getText(licenseNumberField));
            editItem.setEmail(getText(emailField));
            editItem.setPhone(getText(phoneField));
            editItem.setAddress1(getText(address1Field));
            editItem.setAddress2(getText(address2Field));
            editItem.setCity(getText(cityField));
            editItem.setState(getText(stateField));
            editItem.setPostalCode(getText(postalCodeField));
            editItem.setCountry(getText(countryField));
            editItem.setNotes(notesField != null ? notesField.getText() : "");
            editItem.setFavorite(favoriteCheck != null && favoriteCheck.isSelected());

            boolean success = VaultService.updateItem(editItem);
            if (!success) {
                showAlert("Error", "Failed to update identity in database.");
                return;
            }
        } else {
            IdentityItem item = new IdentityItem(
                    userId,
                    name,
                    getText(titleField),
                    getText(firstNameField),
                    getText(middleNameField),
                    getText(lastNameField),
                    getText(usernameField),
                    getText(companyField),
                    getText(ssnField),
                    getText(passportNumberField),
                    getText(licenseNumberField),
                    getText(emailField),
                    getText(phoneField),
                    getText(address1Field),
                    getText(address2Field),
                    getText(cityField),
                    getText(stateField),
                    getText(postalCodeField),
                    getText(countryField),
                    favoriteCheck != null && favoriteCheck.isSelected(),
                    notesField != null ? notesField.getText() : ""
            );
            boolean success = VaultService.saveItem(item);
            if (!success) {
                showAlert("Error", "Failed to save identity to database.");
                return;
            }
        }

        if (stage != null) stage.close();
    }

    @FXML
    private void handleCancel() {
        if (stage != null) stage.close();
    }

    private String getText(TextField tf) {
        return tf != null && tf.getText() != null ? tf.getText().trim() : "";
    }

    private void showAlert(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.WARNING);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
