package com.passwordmanager;

import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.*;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class DashboardController {

    // Top Bar
    @FXML private Label welcomeLabel;
    @FXML private Label userBadgeLabel;
    @FXML private TextField searchField;

    // Sidebar navigation buttons
    @FXML private Button navDashboard;
    @FXML private Button navAll;
    @FXML private Button navLogins;
    @FXML private Button navCards;
    @FXML private Button navIdentities;
    @FXML private Button navNotes;
    @FXML private Button navSSH;
    @FXML private Button navFavorites;
    @FXML private Button navSecurity;
    @FXML private Button navSettings;
    @FXML private Button navLogout;

    // View Containers
    @FXML private VBox mainContentArea;
    @FXML private VBox summaryCardsContainer;
    @FXML private VBox tableContainer;
    @FXML private VBox emptyStateContainer;
    @FXML private VBox securityCenterView;
    @FXML private VBox settingsView;

    // Section Titles
    @FXML private Label currentViewTitle;
    @FXML private Label currentViewSubtitle;

    // Summary Card Labels
    @FXML private Label statTotalItems;
    @FXML private Label statLogins;
    @FXML private Label statFavorites;
    @FXML private Label statSecurityScore;

    // Table View & Columns
    @FXML private TableView<VaultItem> vaultTable;
    @FXML private TableColumn<VaultItem, Void> colFavorite;
    @FXML private TableColumn<VaultItem, String> colType;
    @FXML private TableColumn<VaultItem, String> colName;
    @FXML private TableColumn<VaultItem, String> colDetail;
    @FXML private TableColumn<VaultItem, String> colDate;
    @FXML private TableColumn<VaultItem, Void> colActions;

    // Security Center Controls
    @FXML private Label secOverallScore;
    @FXML private Label secLoginsAnalyzed;
    @FXML private Label secWeakCount;
    @FXML private Label secReusedCount;
    @FXML private Label secStrongCount;
    @FXML private TableView<LoginItem> secWeakTable;
    @FXML private TableColumn<LoginItem, String> secColName;
    @FXML private TableColumn<LoginItem, String> secColUsername;
    @FXML private TableColumn<LoginItem, String> secColStrength;
    @FXML private TableColumn<LoginItem, Void> secColAction;

    // Security Center Generator
    @FXML private Slider secGenLengthSlider;
    @FXML private Label secGenLengthLabel;
    @FXML private CheckBox secGenUpper;
    @FXML private CheckBox secGenLower;
    @FXML private CheckBox secGenDigits;
    @FXML private CheckBox secGenSymbols;
    @FXML private TextField secGenResultField;

    // Settings Controls
    @FXML private Label settingsUsername;
    @FXML private Label settingsUserId;
    @FXML private Label settingsDbStatus;

    private int userId;
    private Stage stage;
    private String currentCategoryFilter = "all"; // all, login, card, identity, note, ssh_key, favorites
    private List<VaultItem> allLoadedItems = new ArrayList<>();
    private final ObservableList<VaultItem> displayedItems = FXCollections.observableArrayList();

    public void setUserId(int userId) {
        this.userId = userId;
        String username = VaultService.getUsername(userId);
        if (welcomeLabel != null) welcomeLabel.setText("Welcome back, " + username);
        if (userBadgeLabel != null) userBadgeLabel.setText(username);
        if (settingsUsername != null) settingsUsername.setText(username);
        if (settingsUserId != null) settingsUserId.setText(String.valueOf(userId));
        refreshDashboard();
    }

    public void setStage(Stage stage) {
        this.stage = stage;
    }

    @FXML
    public void initialize() {
        setupTableColumns();
        setupSearchFilter();
        setupSecurityGenerator();
        showView("dashboard");
    }

    private void setupTableColumns() {
        // Favorite Column
        colFavorite.setCellFactory(param -> new TableCell<>() {
            private final Button starBtn = new Button();
            {
                starBtn.getStyleClass().add("btn-star");
                starBtn.setOnAction(event -> {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    boolean newFav = !item.isFavorite();
                    VaultService.toggleFavorite(item.getId(), userId, newFav);
                    item.setFavorite(newFav);
                    refreshDashboard();
                });
            }

            @Override
            protected void updateItem(Void val, boolean empty) {
                super.updateItem(val, empty);
                if (empty || getIndex() >= getTableView().getItems().size()) {
                    setGraphic(null);
                } else {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    starBtn.setText(item.isFavorite() ? "⭐" : "☆");
                    starBtn.setStyle(item.isFavorite() ? "-fx-text-fill: #f59e0b;" : "-fx-text-fill: #64748b;");
                    setGraphic(starBtn);
                }
            }
        });

        // Type Column
        colType.setCellValueFactory(data -> new SimpleStringProperty(data.getValue().getTypeIcon() + " " + data.getValue().getFormattedType()));

        // Name Column
        colName.setCellValueFactory(new PropertyValueFactory<>("name"));

        // Detail Column (Username, masked card, host, etc. - NEVER sensitive plain password!)
        colDetail.setCellValueFactory(data -> new SimpleStringProperty(data.getValue().getDisplayDetail()));

        // Date Column
        colDate.setCellValueFactory(data -> {
            String date = data.getValue().getUpdatedAt();
            if (date == null || date.isEmpty()) date = data.getValue().getCreatedAt();
            if (date == null) date = "—";
            return new SimpleStringProperty(date);
        });

        // Actions Column
        colActions.setCellFactory(param -> new TableCell<>() {
            private final Button viewBtn = new Button("👁️");
            private final Button editBtn = new Button("✏️");
            private final Button copyBtn = new Button("📋");
            private final Button delBtn = new Button("🗑️");
            private final HBox box = new HBox(5, viewBtn, copyBtn, editBtn, delBtn);

            {
                box.setAlignment(Pos.CENTER);
                viewBtn.getStyleClass().add("btn-table-action");
                viewBtn.setTooltip(new Tooltip("View Details"));
                copyBtn.getStyleClass().add("btn-table-action");
                copyBtn.setTooltip(new Tooltip("Copy Main Secret"));
                editBtn.getStyleClass().add("btn-table-action");
                editBtn.setTooltip(new Tooltip("Edit Item"));
                delBtn.getStyleClass().add("btn-table-danger");
                delBtn.setTooltip(new Tooltip("Delete Item"));

                viewBtn.setOnAction(e -> {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    showViewDetailsDialog(item);
                });

                copyBtn.setOnAction(e -> {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    copyItemSecret(item);
                });

                editBtn.setOnAction(e -> {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    openEditDialog(item);
                });

                delBtn.setOnAction(e -> {
                    VaultItem item = getTableView().getItems().get(getIndex());
                    confirmAndDeleteItem(item);
                });
            }

            @Override
            protected void updateItem(Void val, boolean empty) {
                super.updateItem(val, empty);
                if (empty || getIndex() >= getTableView().getItems().size()) {
                    setGraphic(null);
                } else {
                    setGraphic(box);
                }
            }
        });

        vaultTable.setItems(displayedItems);
    }

    private void setupSearchFilter() {
        if (searchField != null) {
            searchField.textProperty().addListener((obs, oldVal, newVal) -> applyFilter());
        }
    }

    private void setupSecurityGenerator() {
        if (secGenLengthSlider != null && secGenLengthLabel != null) {
            secGenLengthSlider.setValue(16);
            secGenLengthLabel.setText("16");
            secGenLengthSlider.valueProperty().addListener((obs, o, n) -> secGenLengthLabel.setText(String.valueOf(n.intValue())));
        }
    }

    public void refreshDashboard() {
        if (userId <= 0) return;

        allLoadedItems = VaultService.getItemsForUser(userId);

        // Update statistics cards
        VaultService.SecurityReport report = VaultService.getSecurityReport(userId);
        if (statTotalItems != null) statTotalItems.setText(String.valueOf(report.getTotalItems()));
        if (statLogins != null) statLogins.setText(String.valueOf(report.getLoginCount()));
        if (statFavorites != null) statFavorites.setText(String.valueOf(report.getFavoriteCount()));
        if (statSecurityScore != null) {
            statSecurityScore.setText(report.getHealthScore() + "%");
            if (report.getHealthScore() >= 80) {
                statSecurityScore.setStyle("-fx-text-fill: #10b981;");
            } else if (report.getHealthScore() >= 50) {
                statSecurityScore.setStyle("-fx-text-fill: #f59e0b;");
            } else {
                statSecurityScore.setStyle("-fx-text-fill: #ef4444;");
            }
        }

        applyFilter();
    }

    private void applyFilter() {
        String query = searchField != null && searchField.getText() != null ? searchField.getText().trim().toLowerCase() : "";

        List<VaultItem> filtered = new ArrayList<>();
        for (VaultItem item : allLoadedItems) {
            // Category filter
            if ("favorites".equalsIgnoreCase(currentCategoryFilter)) {
                if (!item.isFavorite()) continue;
            } else if (!"all".equalsIgnoreCase(currentCategoryFilter) && !"dashboard".equalsIgnoreCase(currentCategoryFilter)) {
                if (!currentCategoryFilter.equalsIgnoreCase(item.getType())) continue;
            }

            // Search query filter (non-sensitive fields only)
            if (!query.isEmpty()) {
                boolean matchName = item.getName() != null && item.getName().toLowerCase().contains(query);
                boolean matchType = item.getFormattedType().toLowerCase().contains(query);
                boolean matchDetail = item.getDisplayDetail().toLowerCase().contains(query);
                boolean matchNotes = item.getNotes() != null && item.getNotes().toLowerCase().contains(query);
                if (!matchName && !matchType && !matchDetail && !matchNotes) {
                    continue;
                }
            }

            filtered.add(item);
        }

        displayedItems.setAll(filtered);

        // Toggle table vs empty state
        boolean hasItems = !displayedItems.isEmpty();
        if (vaultTable != null) {
            vaultTable.setVisible(hasItems);
            vaultTable.setManaged(hasItems);
        }
        if (emptyStateContainer != null) {
            emptyStateContainer.setVisible(!hasItems);
            emptyStateContainer.setManaged(!hasItems);
        }
    }

    // --- NAVIGATION HANDLERS ---

    @FXML
    private void showDashboardView() {
        currentCategoryFilter = "all";
        updateViewHeader("Dashboard Overview", "Overview of your secure vault credentials and activity");
        showView("dashboard");
        highlightNav(navDashboard);
        applyFilter();
    }

    @FXML
    private void showAllItemsView() {
        currentCategoryFilter = "all";
        updateViewHeader("All Vault Items", "Browsing all passwords, payment cards, identities, notes, and SSH keys");
        showView("table");
        highlightNav(navAll);
        applyFilter();
    }

    @FXML
    private void showLoginsView() {
        currentCategoryFilter = "login";
        updateViewHeader("Login Credentials", "Website, application, and portal accounts");
        showView("table");
        highlightNav(navLogins);
        applyFilter();
    }

    @FXML
    private void showCardsView() {
        currentCategoryFilter = "card";
        updateViewHeader("Payment Cards", "Encrypted credit cards, debit cards, and virtual cards");
        showView("table");
        highlightNav(navCards);
        applyFilter();
    }

    @FXML
    private void showIdentitiesView() {
        currentCategoryFilter = "identity";
        updateViewHeader("Identities", "Personal profiles, addresses, national IDs, and contact info");
        showView("table");
        highlightNav(navIdentities);
        applyFilter();
    }

    @FXML
    private void showNotesView() {
        currentCategoryFilter = "note";
        updateViewHeader("Secure Notes", "Encrypted confidential memos, backup codes, and PINs");
        showView("table");
        highlightNav(navNotes);
        applyFilter();
    }

    @FXML
    private void showSSHKeysView() {
        currentCategoryFilter = "ssh_key";
        updateViewHeader("SSH Keys", "Public and private SSH keys for servers and repositories");
        showView("table");
        highlightNav(navSSH);
        applyFilter();
    }

    @FXML
    private void showFavoritesView() {
        currentCategoryFilter = "favorites";
        updateViewHeader("Favorites", "Quick access to your starred vault items");
        showView("table");
        highlightNav(navFavorites);
        applyFilter();
    }

    @FXML
    private void showSecurityCenterView() {
        updateViewHeader("Security Center", "Evaluate password health, detect weak credentials, and generate keys");
        showView("security");
        highlightNav(navSecurity);
        loadSecurityReport();
    }

    @FXML
    private void showSettingsView() {
        updateViewHeader("Application Settings", "Vault configuration, database metrics, and system security info");
        showView("settings");
        highlightNav(navSettings);
    }

    private void showView(String viewName) {
        boolean isDash = "dashboard".equals(viewName);
        boolean isTable = "table".equals(viewName) || isDash;
        boolean isSec = "security".equals(viewName);
        boolean isSet = "settings".equals(viewName);

        if (summaryCardsContainer != null) {
            summaryCardsContainer.setVisible(isDash);
            summaryCardsContainer.setManaged(isDash);
        }
        if (tableContainer != null) {
            tableContainer.setVisible(isTable);
            tableContainer.setManaged(isTable);
        }
        if (securityCenterView != null) {
            securityCenterView.setVisible(isSec);
            securityCenterView.setManaged(isSec);
        }
        if (settingsView != null) {
            settingsView.setVisible(isSet);
            settingsView.setManaged(isSet);
        }
    }

    private void updateViewHeader(String title, String subtitle) {
        if (currentViewTitle != null) currentViewTitle.setText(title);
        if (currentViewSubtitle != null) currentViewSubtitle.setText(subtitle);
    }

    private void highlightNav(Button activeBtn) {
        Button[] buttons = {navDashboard, navAll, navLogins, navCards, navIdentities, navNotes, navSSH, navFavorites, navSecurity, navSettings};
        for (Button b : buttons) {
            if (b != null) {
                b.getStyleClass().remove("nav-button-active");
            }
        }
        if (activeBtn != null) {
            activeBtn.getStyleClass().add("nav-button-active");
        }
    }

    // --- ITEM ACTIONS ---

    private void copyItemSecret(VaultItem item) {
        String toCopy = "";
        String label = "Secret";
        if (item instanceof LoginItem li) {
            toCopy = li.getPassword();
            label = "Password";
        } else if (item instanceof CardItem ci) {
            toCopy = ci.getCardNumber();
            label = "Card Number";
        } else if (item instanceof NoteItem ni) {
            toCopy = ni.getNoteText();
            label = "Note Content";
        } else if (item instanceof SSHKeyItem si) {
            toCopy = si.getPrivateKey();
            label = "SSH Private Key";
        } else if (item instanceof IdentityItem ii) {
            toCopy = ii.getSsn();
            label = "National ID / SSN";
        }

        if (toCopy != null && !toCopy.isEmpty()) {
            ClipboardContent content = new ClipboardContent();
            content.putString(toCopy);
            Clipboard.getSystemClipboard().setContent(content);

            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.setTitle("Copied");
            alert.setHeaderText(null);
            alert.setContentText(label + " copied to clipboard securely.");
            alert.showAndWait();
        } else {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Empty Value");
            alert.setHeaderText(null);
            alert.setContentText("No secret value available to copy.");
            alert.showAndWait();
        }
    }

    private void showViewDetailsDialog(VaultItem item) {
        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Vault Item Details - " + item.getName());
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(stage);

        DialogPane pane = dialog.getDialogPane();
        pane.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        pane.getStyleClass().add("dialog-pane-custom");

        VBox content = new VBox(12);
        content.setPadding(new Insets(20));
        content.setPrefWidth(460);

        Label title = new Label(item.getTypeIcon() + " " + item.getName());
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #f8fafc;");

        Label typeBadge = new Label(item.getFormattedType() + (item.isFavorite() ? "  ⭐ Favorite" : ""));
        typeBadge.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 13px;");

        content.getChildren().addAll(title, typeBadge, new Separator());

        if (item instanceof LoginItem li) {
            content.getChildren().add(createFieldRow("Username", li.getUsername(), true));
            content.getChildren().add(createSecretRow("Password", li.getPassword()));
            content.getChildren().add(createFieldRow("URL", li.getUrl(), false));
            content.getChildren().add(createSecretRow("TOTP Key", li.getTotp()));
        } else if (item instanceof CardItem ci) {
            content.getChildren().add(createFieldRow("Cardholder", ci.getCardholderName(), false));
            content.getChildren().add(createFieldRow("Brand", ci.getBrand(), false));
            content.getChildren().add(createSecretRow("Card Number", ci.getCardNumber()));
            content.getChildren().add(createFieldRow("Expiry Date", ci.getExpiryFormatted(), false));
            content.getChildren().add(createSecretRow("CVV", ci.getCvv()));
        } else if (item instanceof IdentityItem ii) {
            content.getChildren().add(createFieldRow("Full Name", ii.getFullName(), false));
            content.getChildren().add(createFieldRow("Email", ii.getEmail(), true));
            content.getChildren().add(createFieldRow("Phone", ii.getPhone(), false));
            content.getChildren().add(createSecretRow("National ID / SSN", ii.getSsn()));
            content.getChildren().add(createSecretRow("Passport No.", ii.getPassportNumber()));
            content.getChildren().add(createSecretRow("License No.", ii.getLicenseNumber()));
            content.getChildren().add(createFieldRow("Address", ii.getAddress1() + " " + ii.getCity() + ", " + ii.getCountry(), false));
        } else if (item instanceof NoteItem ni) {
            content.getChildren().add(createSecretRow("Note Content", ni.getNoteText()));
        } else if (item instanceof SSHKeyItem si) {
            content.getChildren().add(createFieldRow("Host", si.getHost(), false));
            content.getChildren().add(createSecretRow("Private Key", si.getPrivateKey()));
            content.getChildren().add(createFieldRow("Public Key", si.getPublicKey(), true));
        }

        if (item.getNotes() != null && !item.getNotes().isEmpty()) {
            content.getChildren().add(createFieldRow("Notes", item.getNotes(), false));
        }

        String dates = "Created: " + (item.getCreatedAt() != null ? item.getCreatedAt() : "—")
                + " | Updated: " + (item.getUpdatedAt() != null ? item.getUpdatedAt() : "—");
        Label dateLbl = new Label(dates);
        dateLbl.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748b;");
        content.getChildren().addAll(new Separator(), dateLbl);

        pane.setContent(content);
        pane.getButtonTypes().add(ButtonType.CLOSE);

        dialog.showAndWait();
    }

    private HBox createFieldRow(String label, String value, boolean allowCopy) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);

        Label lbl = new Label(label + ":");
        lbl.setPrefWidth(120);
        lbl.setStyle("-fx-font-weight: bold; -fx-text-fill: #94a3b8;");

        Label val = new Label(value != null && !value.isEmpty() ? value : "—");
        val.setStyle("-fx-text-fill: #f8fafc;");
        val.setWrapText(true);
        HBox.setHgrow(val, Priority.ALWAYS);

        row.getChildren().addAll(lbl, val);

        if (allowCopy && value != null && !value.isEmpty()) {
            Button copyBtn = new Button("📋");
            copyBtn.getStyleClass().add("btn-table-action");
            copyBtn.setOnAction(e -> {
                ClipboardContent content = new ClipboardContent();
                content.putString(value);
                Clipboard.getSystemClipboard().setContent(content);
            });
            row.getChildren().add(copyBtn);
        }
        return row;
    }

    private HBox createSecretRow(String label, String secretValue) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);

        Label lbl = new Label(label + ":");
        lbl.setPrefWidth(120);
        lbl.setStyle("-fx-font-weight: bold; -fx-text-fill: #94a3b8;");

        String displayMasked = "••••••••••••";
        Label val = new Label(secretValue != null && !secretValue.isEmpty() ? displayMasked : "—");
        val.setStyle("-fx-text-fill: #f8fafc; -fx-font-family: monospace;");
        val.setWrapText(true);
        HBox.setHgrow(val, Priority.ALWAYS);

        Button toggleBtn = new Button("👁️");
        toggleBtn.getStyleClass().add("btn-table-action");
        final boolean[] revealed = {false};
        toggleBtn.setOnAction(e -> {
            revealed[0] = !revealed[0];
            if (revealed[0]) {
                val.setText(secretValue != null ? secretValue : "—");
                toggleBtn.setText("🙈");
            } else {
                val.setText(secretValue != null && !secretValue.isEmpty() ? displayMasked : "—");
                toggleBtn.setText("👁️");
            }
        });

        Button copyBtn = new Button("📋");
        copyBtn.getStyleClass().add("btn-table-action");
        copyBtn.setOnAction(e -> {
            if (secretValue != null && !secretValue.isEmpty()) {
                ClipboardContent content = new ClipboardContent();
                content.putString(secretValue);
                Clipboard.getSystemClipboard().setContent(content);
            }
        });

        row.getChildren().addAll(lbl, val, toggleBtn, copyBtn);
        return row;
    }

    private void openEditDialog(VaultItem item) {
        try {
            String fxml;
            String title;
            if (item instanceof LoginItem) {
                fxml = "/add_login.fxml";
                title = "Edit Login Credential";
            } else if (item instanceof CardItem) {
                fxml = "/add_card.fxml";
                title = "Edit Payment Card";
            } else if (item instanceof IdentityItem) {
                fxml = "/add_identity.fxml";
                title = "Edit Identity";
            } else if (item instanceof NoteItem) {
                fxml = "/add_note.fxml";
                title = "Edit Secure Note";
            } else {
                fxml = "/add_ssh_key.fxml";
                title = "Edit SSH Key";
            }

            FXMLLoader loader = new FXMLLoader(getClass().getResource(fxml));
            Parent root = loader.load();

            Stage dialog = new Stage();
            dialog.initModality(Modality.APPLICATION_MODAL);
            dialog.initOwner(stage);
            dialog.setScene(new Scene(root));
            dialog.setTitle(title);

            if (item instanceof LoginItem li) {
                AddLoginController c = loader.getController();
                c.setUserId(userId);
                c.setStage(dialog);
                c.setEditItem(li);
            } else if (item instanceof CardItem ci) {
                AddCardController c = loader.getController();
                c.setUserId(userId);
                c.setStage(dialog);
                c.setEditItem(ci);
            } else if (item instanceof IdentityItem ii) {
                AddIdentityController c = loader.getController();
                c.setUserId(userId);
                c.setStage(dialog);
                c.setEditItem(ii);
            } else if (item instanceof NoteItem ni) {
                AddNoteController c = loader.getController();
                c.setUserId(userId);
                c.setStage(dialog);
                c.setEditItem(ni);
            } else if (item instanceof SSHKeyItem si) {
                AddSSHKeyController c = loader.getController();
                c.setUserId(userId);
                c.setStage(dialog);
                c.setEditItem(si);
            }

            dialog.showAndWait();
            refreshDashboard();

        } catch (IOException e) {
            e.printStackTrace();
            showErrorAlert("Error opening edit dialog: " + e.getMessage());
        }
    }

    private void confirmAndDeleteItem(VaultItem item) {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.setTitle("Delete Confirmation");
        confirm.setHeaderText("Delete '" + item.getName() + "'?");
        confirm.setContentText("Are you sure you want to delete this item? This action cannot be undone.");

        Optional<ButtonType> res = confirm.showAndWait();
        if (res.isPresent() && res.get() == ButtonType.OK) {
            boolean ok = VaultService.deleteItem(item.getId(), userId);
            if (ok) {
                refreshDashboard();
            } else {
                showErrorAlert("Failed to delete item from database.");
            }
        }
    }

    // --- ADD NEW HANDLERS ---

    @FXML
    private void handleAddLogin() throws IOException {
        showAddDialog("/add_login.fxml", "Add Login Credential");
    }

    @FXML
    private void handleAddCard() throws IOException {
        showAddDialog("/add_card.fxml", "Add Payment Card");
    }

    @FXML
    private void handleAddIdentity() throws IOException {
        showAddDialog("/add_identity.fxml", "Add Identity Profile");
    }

    @FXML
    private void handleAddNote() throws IOException {
        showAddDialog("/add_note.fxml", "Add Secure Note");
    }

    @FXML
    private void handleAddSSH() throws IOException {
        showAddDialog("/add_ssh_key.fxml", "Add SSH Key");
    }

    private void showAddDialog(String fxml, String title) throws IOException {
        FXMLLoader loader = new FXMLLoader(getClass().getResource(fxml));
        Parent root = loader.load();
        Stage dialog = new Stage();
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(stage);
        dialog.setScene(new Scene(root));
        dialog.setTitle(title);

        if (fxml.contains("login")) {
            AddLoginController controller = loader.getController();
            controller.setUserId(userId);
            controller.setStage(dialog);
        } else if (fxml.contains("card")) {
            AddCardController controller = loader.getController();
            controller.setUserId(userId);
            controller.setStage(dialog);
        } else if (fxml.contains("identity")) {
            AddIdentityController controller = loader.getController();
            controller.setUserId(userId);
            controller.setStage(dialog);
        } else if (fxml.contains("note")) {
            AddNoteController controller = loader.getController();
            controller.setUserId(userId);
            controller.setStage(dialog);
        } else if (fxml.contains("ssh")) {
            AddSSHKeyController controller = loader.getController();
            controller.setUserId(userId);
            controller.setStage(dialog);
        }

        dialog.showAndWait();
        refreshDashboard();
    }

    // --- SECURITY CENTER ---

    private void loadSecurityReport() {
        VaultService.SecurityReport report = VaultService.getSecurityReport(userId);
        if (secOverallScore != null) secOverallScore.setText(report.getHealthScore() + "%");
        if (secLoginsAnalyzed != null) secLoginsAnalyzed.setText(String.valueOf(report.getLoginCount()));
        if (secWeakCount != null) secWeakCount.setText(String.valueOf(report.getWeakCount()));
        if (secReusedCount != null) secReusedCount.setText(String.valueOf(report.getReusedCount()));
        if (secStrongCount != null) secStrongCount.setText(String.valueOf(report.getStrongCount()));

        // Populate vulnerable logins table
        List<LoginItem> weakItems = new ArrayList<>();
        for (LoginItem li : report.getLogins()) {
            EncryptionService.PasswordStrengthInfo st = EncryptionService.evaluatePasswordStrength(li.getPassword());
            if (st.getScore() < 70) {
                weakItems.add(li);
            }
        }

        if (secWeakTable != null) {
            secColName.setCellValueFactory(new PropertyValueFactory<>("name"));
            secColUsername.setCellValueFactory(new PropertyValueFactory<>("username"));
            secColStrength.setCellValueFactory(data -> {
                EncryptionService.PasswordStrengthInfo st = EncryptionService.evaluatePasswordStrength(data.getValue().getPassword());
                return new SimpleStringProperty(st.getLabel() + " (" + st.getScore() + "%)");
            });

            secColAction.setCellFactory(p -> new TableCell<>() {
                private final Button btn = new Button("Update Password");
                {
                    btn.getStyleClass().add("btn-accent-sm");
                    btn.setOnAction(e -> {
                        LoginItem item = getTableView().getItems().get(getIndex());
                        openEditDialog(item);
                        loadSecurityReport();
                    });
                }
                @Override
                protected void updateItem(Void val, boolean empty) {
                    super.updateItem(val, empty);
                    if (empty || getIndex() >= getTableView().getItems().size()) {
                        setGraphic(null);
                    } else {
                        setGraphic(btn);
                    }
                }
            });

            secWeakTable.setItems(FXCollections.observableArrayList(weakItems));
        }
    }

    @FXML
    private void generateSecurityPassword() {
        int len = secGenLengthSlider != null ? (int) secGenLengthSlider.getValue() : 16;
        boolean u = secGenUpper != null && secGenUpper.isSelected();
        boolean l = secGenLower != null && secGenLower.isSelected();
        boolean d = secGenDigits != null && secGenDigits.isSelected();
        boolean s = secGenSymbols != null && secGenSymbols.isSelected();

        if (!u && !l && !d && !s) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Generator Validation");
            alert.setHeaderText(null);
            alert.setContentText("Please select at least one character category (Uppercase, Lowercase, Numbers, or Symbols) to generate a password.");
            alert.showAndWait();
            return;
        }

        try {
            String pwd = EncryptionService.generatePassword(len, u, l, d, s);
            if (secGenResultField != null) {
                secGenResultField.setText(pwd);
            }
        } catch (IllegalArgumentException e) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Generator Validation");
            alert.setHeaderText(null);
            alert.setContentText(e.getMessage());
            alert.showAndWait();
        }
    }

    @FXML
    private void copySecurityPassword() {
        if (secGenResultField != null && secGenResultField.getText() != null && !secGenResultField.getText().isEmpty()) {
            ClipboardContent content = new ClipboardContent();
            content.putString(secGenResultField.getText());
            Clipboard.getSystemClipboard().setContent(content);

            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.setTitle("Copied");
            alert.setHeaderText(null);
            alert.setContentText("Generated password copied to clipboard.");
            alert.showAndWait();
        }
    }

    // --- LOCK & LOGOUT ---

    @FXML
    private void handleLogout() {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Logout / Lock");
        alert.setHeaderText("Lock application and log out?");
        alert.setContentText("Your vault session will be closed securely.");

        Optional<ButtonType> res = alert.showAndWait();
        if (res.isPresent() && res.get() == ButtonType.OK) {
            try {
                FXMLLoader loader = new FXMLLoader(getClass().getResource("/login.fxml"));
                Parent root = loader.load();
                LoginController controller = loader.getController();
                controller.setStage(stage);

                stage.setScene(new Scene(root, 440, 520));
                stage.setTitle("SecureVault - Login");
                stage.centerOnScreen();
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }

    private void showErrorAlert(String msg) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(msg);
        alert.showAndWait();
    }
}
