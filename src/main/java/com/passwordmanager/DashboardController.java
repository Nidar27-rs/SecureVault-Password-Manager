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
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.layout.*;
import javafx.concurrent.Task;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.io.File;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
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
    @FXML private Button navHealth;
    @FXML private Button navSettings;
    @FXML private Button navLogout;

    // View Containers
    @FXML private VBox mainContentArea;
    @FXML private VBox summaryCardsContainer;
    @FXML private VBox tableContainer;
    @FXML private VBox emptyStateContainer;
    @FXML private VBox passwordHealthView;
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

    // Password Health Dashboard Controls
    @FXML private Label healthScoreLabel;
    @FXML private Label healthScoreDescLabel;
    @FXML private Label healthTotalLabel;
    @FXML private Label healthAttentionLabel;
    @FXML private Label healthWeakLabel;
    @FXML private Label healthReusedLabel;
    @FXML private Label healthStrongLabel;

    @FXML private Button btnHealthAll;
    @FXML private Button btnHealthAttention;
    @FXML private Button btnHealthWeak;
    @FXML private Button btnHealthReused;

    @FXML private TableView<PasswordHealthReport.HealthItem> healthTable;
    @FXML private TableColumn<PasswordHealthReport.HealthItem, String> colHealthAccount;
    @FXML private TableColumn<PasswordHealthReport.HealthItem, String> colHealthUser;
    @FXML private TableColumn<PasswordHealthReport.HealthItem, Void> colHealthStatus;
    @FXML private TableColumn<PasswordHealthReport.HealthItem, String> colHealthRecommendation;
    @FXML private TableColumn<PasswordHealthReport.HealthItem, Void> colHealthAction;
    @FXML private VBox healthEmptyBox;

    // Security Command Center Dynamic Elements
    @FXML private Label secCenter2FaBadge;
    @FXML private Button secCenter2FaBtn;
    @FXML private VBox recommendationsContainer;

    // Phase 4: Security Graphs & Visual Analytics
    @FXML private VBox analyticsSection;
    @FXML private HBox analyticsChartsContainer;
    @FXML private Label analyticsRefreshTimestamp;

    // Graph A: Password Health Distribution
    @FXML private PieChart chartHealthDistribution;
    @FXML private VBox chartHealthEmptyBox;
    @FXML private Label chartHealthSummaryLabel;

    // Graph B: Security Score Overview
    @FXML private ProgressIndicator secScoreProgress;
    @FXML private Label secScoreGaugeLabel;
    @FXML private Label secScoreRatingBadge;
    @FXML private Label secScoreBreakdownLabel;

    // Graph C: Password Reuse Analysis
    @FXML private BarChart<String, Number> chartPasswordReuse;
    @FXML private CategoryAxis reuseXAxis;
    @FXML private NumberAxis reuseYAxis;
    @FXML private VBox chartReuseEmptyBox;
    @FXML private Label chartReuseSummaryLabel;

    // Embedded Generator in Health Section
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
    @FXML private ComboBox<String> inactivityTimeoutCombo;

    // Two-Factor Authentication Controls (2FA)
    @FXML private Label twoFactorStatusBadge;
    @FXML private VBox twoFactorDisabledBox;
    @FXML private VBox twoFactorEnabledBox;
    @FXML private Label remainingRecoveryCodesLabel;
    @FXML private Button enable2FaBtn;

    // Phase 5: Secure Backup & Restore Controls
    @FXML private Button btnBackupVault;
    @FXML private Button btnRestoreVault;
    @FXML private Label backupStatusLabel;

    private int userId;
    private String currentUsername = "User";
    private Stage stage;
    private String currentCategoryFilter = "all";
    private String currentHealthFilter = "ALL"; // ALL, ATTENTION, WEAK, REUSED
    private List<VaultItem> allLoadedItems = new ArrayList<>();
    private final ObservableList<VaultItem> displayedItems = FXCollections.observableArrayList();
    private PasswordHealthReport currentHealthReport;

    private final InactivityManager inactivityManager = new InactivityManager();

    public void setUserId(int userId) {
        this.userId = userId;
        this.currentUsername = VaultService.getUsername(userId);
        if (welcomeLabel != null) welcomeLabel.setText("Welcome back, " + currentUsername);
        if (userBadgeLabel != null) userBadgeLabel.setText(currentUsername);
        if (settingsUsername != null) settingsUsername.setText(currentUsername);
        if (settingsUserId != null) settingsUserId.setText(String.valueOf(userId));
        refreshDashboard();
    }

    public void setStage(Stage stage) {
        this.stage = stage;
        if (stage != null) {
            if (stage.getScene() != null) {
                inactivityManager.attachToScene(stage.getScene());
            }
            stage.sceneProperty().addListener((obs, oldScene, newScene) -> {
                if (newScene != null) {
                    inactivityManager.attachToScene(newScene);
                }
            });
            stage.setOnCloseRequest(e -> {
                inactivityManager.stop();
                SecureClipboardManager.cancelPendingClear();
            });
        }
    }

    @FXML
    public void initialize() {
        inactivityManager.setOnTimeout(this::lockVault);

        setupTableColumns();
        setupHealthTableColumns();
        setupSearchFilter();
        setupSecurityGenerator();
        setupSettingsControls();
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
                    starBtn.setText(item.isFavorite() ? "★" : "☆");
                    starBtn.setStyle(item.isFavorite() ? "-fx-text-fill: #f59e0b;" : "-fx-text-fill: #64748b;");
                    setGraphic(starBtn);
                }
            }
        });

        // Type Column
        colType.setCellValueFactory(data -> new SimpleStringProperty(data.getValue().getFormattedType()));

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
            private final Button viewBtn = new Button("View");
            private final Button copyBtn = new Button("Copy");
            private final Button editBtn = new Button("Edit");
            private final Button delBtn = new Button("Delete");
            private final HBox box = new HBox(6, viewBtn, copyBtn, editBtn, delBtn);

            {
                box.setAlignment(Pos.CENTER);
                viewBtn.getStyleClass().add("btn-table-action");
                viewBtn.setTooltip(new Tooltip("View Item Details"));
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

    private void setupHealthTableColumns() {
        if (healthTable == null) return;

        colHealthAccount.setCellValueFactory(new PropertyValueFactory<>("accountName"));
        colHealthUser.setCellValueFactory(new PropertyValueFactory<>("username"));

        // Status badge column
        colHealthStatus.setCellFactory(param -> new TableCell<>() {
            private final Label badge = new Label();
            {
                badge.setAlignment(Pos.CENTER);
            }
            @Override
            protected void updateItem(Void val, boolean empty) {
                super.updateItem(val, empty);
                if (empty || getIndex() >= getTableView().getItems().size()) {
                    setGraphic(null);
                } else {
                    PasswordHealthReport.HealthItem item = getTableView().getItems().get(getIndex());
                    badge.setText(item.getStatusBadgeText());
                    badge.getStyleClass().setAll("health-badge", item.getStatusBadgeStyleClass());
                    setGraphic(badge);
                }
            }
        });

        colHealthRecommendation.setCellValueFactory(new PropertyValueFactory<>("primaryReason"));

        // Action column: Fix Password
        colHealthAction.setCellFactory(param -> new TableCell<>() {
            private final Button fixBtn = new Button("Update Password");
            {
                fixBtn.getStyleClass().add("btn-accent-sm");
                fixBtn.setOnAction(e -> {
                    PasswordHealthReport.HealthItem item = getTableView().getItems().get(getIndex());
                    if (item != null && item.getLoginItem() != null) {
                        openEditDialog(item.getLoginItem());
                        loadPasswordHealthReport();
                    }
                });
            }
            @Override
            protected void updateItem(Void val, boolean empty) {
                super.updateItem(val, empty);
                if (empty || getIndex() >= getTableView().getItems().size()) {
                    setGraphic(null);
                } else {
                    setGraphic(fixBtn);
                }
            }
        });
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

    private void setupSettingsControls() {
        if (inactivityTimeoutCombo != null) {
            inactivityTimeoutCombo.getItems().setAll(
                    "1 Minute",
                    "5 Minutes (Default)",
                    "10 Minutes",
                    "15 Minutes",
                    "30 Minutes"
            );
            inactivityTimeoutCombo.setValue("5 Minutes (Default)");
            inactivityTimeoutCombo.setOnAction(e -> {
                String selected = inactivityTimeoutCombo.getValue();
                int minutes = 5;
                if (selected != null) {
                    if (selected.startsWith("1 ")) minutes = 1;
                    else if (selected.startsWith("5 ")) minutes = 5;
                    else if (selected.startsWith("10 ")) minutes = 10;
                    else if (selected.startsWith("15 ")) minutes = 15;
                    else if (selected.startsWith("30 ")) minutes = 30;
                }
                inactivityManager.setTimeoutMinutes(minutes);
                SecureClipboardManager.showToast(stage, "Auto-lock timeout updated to " + minutes + " minutes", true);
            });
        }
    }

    public void refreshDashboard() {
        if (userId <= 0) return;

        allLoadedItems = VaultService.getItemsForUser(userId);

        // Update statistics cards
        currentHealthReport = VaultService.getPasswordHealthReport(userId);
        if (statTotalItems != null) statTotalItems.setText(String.valueOf(allLoadedItems.size()));
        if (statLogins != null) statLogins.setText(String.valueOf(currentHealthReport.getTotalAccounts()));

        int favCount = 0;
        for (VaultItem it : allLoadedItems) {
            if (it.isFavorite()) favCount++;
        }
        if (statFavorites != null) statFavorites.setText(String.valueOf(favCount));

        if (statSecurityScore != null) {
            int score = currentHealthReport.getHealthScore();
            statSecurityScore.setText(score + "%");
            if (score >= 80) {
                statSecurityScore.setStyle("-fx-text-fill: #10b981;");
            } else if (score >= 50) {
                statSecurityScore.setStyle("-fx-text-fill: #f59e0b;");
            } else {
                statSecurityScore.setStyle("-fx-text-fill: #ef4444;");
            }
        }

        applyFilter();
        updateTwoFactorUi();
        if (passwordHealthView != null && passwordHealthView.isVisible()) {
            loadPasswordHealthReport();
        }
    }

    private void applyFilter() {
        String query = searchField != null && searchField.getText() != null ? searchField.getText().trim().toLowerCase() : "";

        List<VaultItem> filtered = new ArrayList<>();
        for (VaultItem item : allLoadedItems) {
            if ("favorites".equalsIgnoreCase(currentCategoryFilter)) {
                if (!item.isFavorite()) continue;
            } else if (!"all".equalsIgnoreCase(currentCategoryFilter) && !"dashboard".equalsIgnoreCase(currentCategoryFilter)) {
                if (!currentCategoryFilter.equalsIgnoreCase(item.getType())) continue;
            }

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
        updateViewHeader("Dashboard Overview", "Overview of your encrypted credentials, security metrics, and vault activity");
        showView("dashboard");
        highlightNav(navDashboard);
        applyFilter();
    }

    @FXML
    private void showAllItemsView() {
        currentCategoryFilter = "all";
        updateViewHeader("All Vault Items", "Browsing all stored passwords, cards, identities, secure notes, and SSH keys");
        showView("table");
        highlightNav(navAll);
        applyFilter();
    }

    @FXML
    private void showLoginsView() {
        currentCategoryFilter = "login";
        updateViewHeader("Login Credentials", "Website, application, and portal credentials");
        showView("table");
        highlightNav(navLogins);
        applyFilter();
    }

    @FXML
    private void showCardsView() {
        currentCategoryFilter = "card";
        updateViewHeader("Payment Cards", "Encrypted debit cards, credit cards, and banking cards");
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
        updateViewHeader("Secure Notes", "Confidential memos, backup codes, recovery keys, and safe combinations");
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
        updateViewHeader("Starred Favorites", "Quick access to your frequently used credentials");
        showView("table");
        highlightNav(navFavorites);
        applyFilter();
    }

    @FXML
    public void showPasswordHealthView() {
        updateViewHeader("Security Command Center", "Real-time cryptographic audit, password health, 2FA defense status, and actionable recommendations");
        showView("health");
        highlightNav(navHealth);
        loadPasswordHealthReport();
    }

    @FXML
    private void showSettingsView() {
        updateViewHeader("Application Settings", "Vault configuration, two-factor authentication, auto-lock timeout, and cryptographic standards");
        showView("settings");
        highlightNav(navSettings);
        updateTwoFactorUi();
    }

    private void showView(String viewName) {
        boolean isDash = "dashboard".equals(viewName);
        boolean isTable = "table".equals(viewName) || isDash;
        boolean isHealth = "health".equals(viewName);
        boolean isSet = "settings".equals(viewName);

        if (summaryCardsContainer != null) {
            summaryCardsContainer.setVisible(isDash);
            summaryCardsContainer.setManaged(isDash);
        }
        if (tableContainer != null) {
            tableContainer.setVisible(isTable);
            tableContainer.setManaged(isTable);
        }
        if (passwordHealthView != null) {
            passwordHealthView.setVisible(isHealth);
            passwordHealthView.setManaged(isHealth);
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
        Button[] buttons = {navDashboard, navAll, navLogins, navCards, navIdentities, navNotes, navSSH, navFavorites, navHealth, navSettings};
        for (Button b : buttons) {
            if (b != null) {
                b.getStyleClass().remove("nav-button-active");
            }
        }
        if (activeBtn != null) {
            activeBtn.getStyleClass().add("nav-button-active");
        }
    }

    // --- SECURE CLIPBOARD COPYING (FEATURE B) ---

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

        SecureClipboardManager.copy(label, toCopy, stage);
    }

    private void showViewDetailsDialog(VaultItem item) {
        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Item Details - " + item.getName());
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.initOwner(stage);

        DialogPane pane = dialog.getDialogPane();
        pane.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        pane.getStyleClass().add("dialog-pane-custom");

        VBox content = new VBox(12);
        content.setPadding(new Insets(20));
        content.setPrefWidth(480);

        Label title = new Label(item.getName());
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #f8fafc;");

        Label typeBadge = new Label(item.getFormattedType() + (item.isFavorite() ? "  • Starred Favorite" : ""));
        typeBadge.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 13px;");

        content.getChildren().addAll(title, typeBadge, new Separator());

        if (item instanceof LoginItem li) {
            content.getChildren().add(createFieldRow("Username", li.getUsername(), true, pane));
            content.getChildren().add(createSecretRow("Password", li.getPassword(), pane));
            content.getChildren().add(createFieldRow("Website URL", li.getUrl(), true, pane));
            content.getChildren().add(createSecretRow("TOTP Key", li.getTotp(), pane));
        } else if (item instanceof CardItem ci) {
            content.getChildren().add(createFieldRow("Cardholder", ci.getCardholderName(), false, pane));
            content.getChildren().add(createFieldRow("Brand", ci.getBrand(), false, pane));
            content.getChildren().add(createSecretRow("Card Number", ci.getCardNumber(), pane));
            content.getChildren().add(createFieldRow("Expiry Date", ci.getExpiryFormatted(), false, pane));
            content.getChildren().add(createSecretRow("CVV", ci.getCvv(), pane));
        } else if (item instanceof IdentityItem ii) {
            content.getChildren().add(createFieldRow("Full Name", ii.getFullName(), false, pane));
            content.getChildren().add(createFieldRow("Email", ii.getEmail(), true, pane));
            content.getChildren().add(createFieldRow("Phone", ii.getPhone(), true, pane));
            content.getChildren().add(createSecretRow("National ID / SSN", ii.getSsn(), pane));
            content.getChildren().add(createSecretRow("Passport No.", ii.getPassportNumber(), pane));
            content.getChildren().add(createSecretRow("License No.", ii.getLicenseNumber(), pane));
            content.getChildren().add(createFieldRow("Address", ii.getAddress1() + " " + ii.getCity() + ", " + ii.getCountry(), false, pane));
        } else if (item instanceof NoteItem ni) {
            content.getChildren().add(createSecretRow("Note Content", ni.getNoteText(), pane));
        } else if (item instanceof SSHKeyItem si) {
            content.getChildren().add(createFieldRow("Host", si.getHost(), true, pane));
            content.getChildren().add(createSecretRow("Private Key", si.getPrivateKey(), pane));
            content.getChildren().add(createFieldRow("Public Key", si.getPublicKey(), true, pane));
        }

        if (item.getNotes() != null && !item.getNotes().isEmpty()) {
            content.getChildren().add(createFieldRow("Notes", item.getNotes(), false, pane));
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

    private HBox createFieldRow(String label, String value, boolean allowCopy, DialogPane pane) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);

        Label lbl = new Label(label + ":");
        lbl.setPrefWidth(130);
        lbl.setStyle("-fx-font-weight: 700; -fx-text-fill: #94a3b8;");

        Label val = new Label(value != null && !value.isEmpty() ? value : "—");
        val.setStyle("-fx-text-fill: #f8fafc;");
        val.setWrapText(true);
        HBox.setHgrow(val, Priority.ALWAYS);

        row.getChildren().addAll(lbl, val);

        if (allowCopy && value != null && !value.isEmpty()) {
            Button copyBtn = new Button("Copy");
            copyBtn.getStyleClass().add("btn-table-action");
            copyBtn.setOnAction(e -> {
                SecureClipboardManager.copy(label, value, pane.getScene().getWindow());
            });
            row.getChildren().add(copyBtn);
        }
        return row;
    }

    private HBox createSecretRow(String label, String secretValue, DialogPane pane) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);

        Label lbl = new Label(label + ":");
        lbl.setPrefWidth(130);
        lbl.setStyle("-fx-font-weight: 700; -fx-text-fill: #94a3b8;");

        String displayMasked = "••••••••••••";
        Label val = new Label(secretValue != null && !secretValue.isEmpty() ? displayMasked : "—");
        val.setStyle("-fx-text-fill: #f8fafc; -fx-font-family: monospace;");
        val.setWrapText(true);
        HBox.setHgrow(val, Priority.ALWAYS);

        Button toggleBtn = new Button("👁");
        toggleBtn.getStyleClass().add("btn-table-action");
        final boolean[] revealed = {false};
        toggleBtn.setOnAction(e -> {
            revealed[0] = !revealed[0];
            if (revealed[0]) {
                val.setText(secretValue != null ? secretValue : "—");
                toggleBtn.setText("🙈");
            } else {
                val.setText(secretValue != null && !secretValue.isEmpty() ? displayMasked : "—");
                toggleBtn.setText("👁");
            }
        });

        Button copyBtn = new Button("Copy");
        copyBtn.getStyleClass().add("btn-table-action");
        copyBtn.setOnAction(e -> {
            SecureClipboardManager.copy(label, secretValue, pane.getScene().getWindow());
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
                title = "Edit Identity Profile";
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
        confirm.setTitle("Confirm Deletion");
        confirm.setHeaderText("Delete '" + item.getName() + "'?");
        confirm.setContentText("Are you sure you want to permanently delete this vault item? This action cannot be undone.");

        Optional<ButtonType> res = confirm.showAndWait();
        if (res.isPresent() && res.get() == ButtonType.OK) {
            boolean ok = VaultService.deleteItem(item.getId(), userId);
            if (ok) {
                SecureClipboardManager.showToast(stage, "'" + item.getName() + "' deleted", true);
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

    // --- PASSWORD HEALTH DASHBOARD (FEATURE C) ---

    @FXML
    private void handleRefreshHealth() {
        loadPasswordHealthReport();
        SecureClipboardManager.showToast(stage, "Password health audit refreshed", true);
    }

    @FXML
    private void filterHealthAll() {
        currentHealthFilter = "ALL";
        updateHealthFilterButtons();
        applyHealthFilter();
    }

    @FXML
    private void filterHealthAttention() {
        currentHealthFilter = "ATTENTION";
        updateHealthFilterButtons();
        applyHealthFilter();
    }

    @FXML
    private void filterHealthWeak() {
        currentHealthFilter = "WEAK";
        updateHealthFilterButtons();
        applyHealthFilter();
    }

    @FXML
    private void filterHealthReused() {
        currentHealthFilter = "REUSED";
        updateHealthFilterButtons();
        applyHealthFilter();
    }

    private void updateHealthFilterButtons() {
        Button[] buttons = {btnHealthAll, btnHealthAttention, btnHealthWeak, btnHealthReused};
        for (Button b : buttons) {
            if (b != null) b.getStyleClass().remove("filter-tab-btn-active");
        }
        if ("ALL".equals(currentHealthFilter) && btnHealthAll != null) btnHealthAll.getStyleClass().add("filter-tab-btn-active");
        else if ("ATTENTION".equals(currentHealthFilter) && btnHealthAttention != null) btnHealthAttention.getStyleClass().add("filter-tab-btn-active");
        else if ("WEAK".equals(currentHealthFilter) && btnHealthWeak != null) btnHealthWeak.getStyleClass().add("filter-tab-btn-active");
        else if ("REUSED".equals(currentHealthFilter) && btnHealthReused != null) btnHealthReused.getStyleClass().add("filter-tab-btn-active");
    }

    private void loadPasswordHealthReport() {
        currentHealthReport = VaultService.getPasswordHealthReport(userId);

        if (healthScoreLabel != null) {
            int score = currentHealthReport.getHealthScore();
            healthScoreLabel.setText(score + "%");
            if (score >= 80) healthScoreLabel.setStyle("-fx-text-fill: #10b981; -fx-font-weight: 800; -fx-font-size: 32px;");
            else if (score >= 50) healthScoreLabel.setStyle("-fx-text-fill: #f59e0b; -fx-font-weight: 800; -fx-font-size: 32px;");
            else healthScoreLabel.setStyle("-fx-text-fill: #ef4444; -fx-font-weight: 800; -fx-font-size: 32px;");
        }

        if (healthScoreDescLabel != null) {
            healthScoreDescLabel.setText(currentHealthReport.getScoreExplanation());
        }

        if (healthTotalLabel != null) healthTotalLabel.setText(String.valueOf(currentHealthReport.getTotalAccounts()));
        if (healthAttentionLabel != null) healthAttentionLabel.setText(String.valueOf(currentHealthReport.getNeedsAttentionCount()));
        if (healthWeakLabel != null) healthWeakLabel.setText(String.valueOf(currentHealthReport.getWeakCount()));
        if (healthReusedLabel != null) healthReusedLabel.setText(String.valueOf(currentHealthReport.getReusedCount()));
        if (healthStrongLabel != null) healthStrongLabel.setText(String.valueOf(currentHealthReport.getStrongCount()));

        // Update button badge counts
        if (btnHealthAll != null) btnHealthAll.setText("All Accounts (" + currentHealthReport.getTotalAccounts() + ")");
        if (btnHealthAttention != null) btnHealthAttention.setText("Needs Attention (" + currentHealthReport.getNeedsAttentionCount() + ")");
        if (btnHealthWeak != null) btnHealthWeak.setText("Weak (" + currentHealthReport.getWeakCount() + ")");
        if (btnHealthReused != null) btnHealthReused.setText("Reused (" + currentHealthReport.getReusedCount() + ")");

        // Update 2FA status card in Security Command Center
        boolean is2FaEnabled = TwoFactorService.is2FAEnabled(userId);
        if (secCenter2FaBadge != null) {
            if (is2FaEnabled) {
                secCenter2FaBadge.setText("Active & Enforced");
                secCenter2FaBadge.getStyleClass().setAll("health-badge", "badge-success");
            } else {
                secCenter2FaBadge.setText("Disabled");
                secCenter2FaBadge.getStyleClass().setAll("health-badge", "badge-amber");
            }
        }
        if (secCenter2FaBtn != null) {
            if (is2FaEnabled) {
                secCenter2FaBtn.setText("Manage 2FA");
                secCenter2FaBtn.setOnAction(e -> showSettingsView());
            } else {
                secCenter2FaBtn.setText("Configure 2FA");
                secCenter2FaBtn.setOnAction(e -> handleEnable2FA());
            }
        }

        // Build actionable recommendations based on real findings
        populateRecommendations(currentHealthReport, is2FaEnabled);

        // Update Phase 4 visual analytics (graphs & charts)
        updateVisualAnalytics(currentHealthReport);

        applyHealthFilter();
    }

    private void populateRecommendations(PasswordHealthReport report, boolean is2FaEnabled) {
        if (recommendationsContainer == null) return;
        recommendationsContainer.getChildren().clear();

        boolean hasRecommendations = false;

        // 1. Weak passwords recommendation
        if (report.getWeakCount() > 0) {
            hasRecommendations = true;
            HBox card = createRecommendationCard(
                    "🚨",
                    "Replace " + report.getWeakCount() + " Weak Password" + (report.getWeakCount() > 1 ? "s" : ""),
                    "Weak passwords do not meet minimum complexity standards and are vulnerable to brute-force attacks.",
                    "Review Weak Passwords",
                    "btn-secondary-sm",
                    "recommendation-card-critical",
                    this::filterHealthWeak
            );
            recommendationsContainer.getChildren().add(card);
        }

        // 2. Reused passwords recommendation
        if (report.getReusedCount() > 0) {
            hasRecommendations = true;
            HBox card = createRecommendationCard(
                    "⚠️",
                    "Resolve " + report.getReusedCount() + " Reused Password" + (report.getReusedCount() > 1 ? "s" : ""),
                    "Using identical passwords across multiple services enables credential stuffing attacks if one service is breached.",
                    "Review Reused Passwords",
                    "btn-secondary-sm",
                    "recommendation-card-warning",
                    this::filterHealthReused
            );
            recommendationsContainer.getChildren().add(card);
        }

        // 3. Two-factor authentication recommendation
        if (!is2FaEnabled) {
            hasRecommendations = true;
            HBox card = createRecommendationCard(
                    "🛡️",
                    "Enable Two-Factor Authentication (2FA)",
                    "Protect your master vault with time-based one-time passwords (RFC 6238 TOTP) using an authenticator app.",
                    "Set Up 2FA Now",
                    "btn-accent-sm",
                    "recommendation-card-info",
                    this::handleEnable2FA
            );
            recommendationsContainer.getChildren().add(card);
        }

        // 4. All Clear card if no vulnerabilities
        if (!hasRecommendations) {
            HBox card = createRecommendationCard(
                    "✅",
                    "All Security Checks Passed",
                    "Every analyzed credential has high entropy, no passwords are shared across accounts, and 2FA defense is actively enforced.",
                    null,
                    null,
                    "recommendation-card-success",
                    null
            );
            recommendationsContainer.getChildren().add(card);
        }
    }

    private HBox createRecommendationCard(String icon, String title, String description,
                                          String buttonText, String buttonStyle, String cardStyle, Runnable action) {
        HBox box = new HBox(14);
        box.setAlignment(Pos.CENTER_LEFT);
        box.getStyleClass().addAll("recommendation-card", cardStyle);

        Label iconLbl = new Label(icon);
        iconLbl.setStyle("-fx-font-size: 20px;");

        VBox textCol = new VBox(2);
        HBox.setHgrow(textCol, Priority.ALWAYS);
        Label titleLbl = new Label(title);
        titleLbl.setStyle("-fx-font-weight: bold; -fx-font-size: 13px; -fx-text-fill: #f8fafc;");
        Label descLbl = new Label(description);
        descLbl.setStyle("-fx-font-size: 11px; -fx-text-fill: #94a3b8;");
        descLbl.setWrapText(true);
        textCol.getChildren().addAll(titleLbl, descLbl);

        box.getChildren().addAll(iconLbl, textCol);

        if (buttonText != null && action != null) {
            Button btn = new Button(buttonText);
            if (buttonStyle != null) btn.getStyleClass().add(buttonStyle);
            btn.setOnAction(e -> action.run());
            box.getChildren().add(btn);
        }

        return box;
    }

    private void updateVisualAnalytics(PasswordHealthReport report) {
        if (analyticsSection == null) return;

        if (analyticsRefreshTimestamp != null) {
            java.time.LocalTime now = java.time.LocalTime.now();
            analyticsRefreshTimestamp.setText(String.format("Live %02d:%02d:%02d", now.getHour(), now.getMinute(), now.getSecond()));
        }

        // Case 1: Empty vault handling
        if (report == null || report.getTotalAccounts() == 0) {
            // Graph A: Empty State
            if (chartHealthDistribution != null) {
                chartHealthDistribution.getData().clear();
                chartHealthDistribution.setVisible(false);
                chartHealthDistribution.setManaged(false);
            }
            if (chartHealthEmptyBox != null) {
                chartHealthEmptyBox.setVisible(true);
                chartHealthEmptyBox.setManaged(true);
            }
            if (chartHealthSummaryLabel != null) {
                chartHealthSummaryLabel.setText("No passwords saved yet (0 accounts)");
            }

            // Graph B: Empty State (Baseline 100%)
            if (secScoreProgress != null) {
                secScoreProgress.setProgress(1.0);
                secScoreProgress.setStyle("-fx-progress-color: #10b981;");
            }
            if (secScoreGaugeLabel != null) {
                secScoreGaugeLabel.setText("100%");
                secScoreGaugeLabel.setStyle("-fx-text-fill: #10b981; -fx-font-weight: 800; -fx-font-size: 24px;");
            }
            if (secScoreRatingBadge != null) {
                secScoreRatingBadge.setText("Baseline: 100%");
                secScoreRatingBadge.getStyleClass().setAll("health-badge", "badge-success");
            }
            if (secScoreBreakdownLabel != null) {
                secScoreBreakdownLabel.setText("Empty vault baseline. Add accounts to evaluate.");
            }

            // Graph C: Empty State
            if (chartPasswordReuse != null) {
                chartPasswordReuse.getData().clear();
                chartPasswordReuse.setVisible(false);
                chartPasswordReuse.setManaged(false);
            }
            if (chartReuseEmptyBox != null) {
                chartReuseEmptyBox.setVisible(true);
                chartReuseEmptyBox.setManaged(true);
            }
            if (chartReuseSummaryLabel != null) {
                chartReuseSummaryLabel.setText("No accounts stored (0 unique, 0 reused)");
            }
            return;
        }

        // Case 2: Non-empty vault with real credential audit data
        int total = report.getTotalAccounts();
        int strong = report.getStrongCount();
        int weak = report.getWeakCount();
        int medium = report.getMediumCount();
        int reused = report.getReusedCount();
        int unique = report.getUniqueCount();
        int score = report.getHealthScore();

        // --- GRAPH A: Password Health Distribution (PieChart) ---
        if (chartHealthDistribution != null) {
            chartHealthDistribution.setVisible(true);
            chartHealthDistribution.setManaged(true);
            if (chartHealthEmptyBox != null) {
                chartHealthEmptyBox.setVisible(false);
                chartHealthEmptyBox.setManaged(false);
            }

            ObservableList<PieChart.Data> pieSlices = FXCollections.observableArrayList();
            if (strong > 0) {
                PieChart.Data sData = new PieChart.Data(String.format("Strong: %d (%.0f%%)", strong, report.getStrongPercentage()), strong);
                pieSlices.add(sData);
                bindPieSliceNode(sData, "#10b981", String.format("Strong Passwords: %d of %d (%.1f%%)", strong, total, report.getStrongPercentage()));
            }
            if (medium > 0) {
                PieChart.Data mData = new PieChart.Data(String.format("Medium: %d (%.0f%%)", medium, report.getMediumPercentage()), medium);
                pieSlices.add(mData);
                bindPieSliceNode(mData, "#f59e0b", String.format("Medium Passwords: %d of %d (%.1f%%)", medium, total, report.getMediumPercentage()));
            }
            if (weak > 0) {
                PieChart.Data wData = new PieChart.Data(String.format("Weak: %d (%.0f%%)", weak, report.getWeakPercentage()), weak);
                pieSlices.add(wData);
                bindPieSliceNode(wData, "#ef4444", String.format("Weak Passwords: %d of %d (%.1f%%)", weak, total, report.getWeakPercentage()));
            }

            chartHealthDistribution.setData(pieSlices);
        }
        if (chartHealthSummaryLabel != null) {
            chartHealthSummaryLabel.setText(String.format("%d Strong (%.0f%%) · %d Medium (%.0f%%) · %d Weak (%.0f%%)",
                    strong, report.getStrongPercentage(), medium, report.getMediumPercentage(), weak, report.getWeakPercentage()));
        }

        // --- GRAPH B: Security Score Overview (Gauge & Breakdown) ---
        if (secScoreProgress != null) {
            secScoreProgress.setProgress(score / 100.0);
            if (score >= 80) {
                secScoreProgress.setStyle("-fx-progress-color: #10b981;");
            } else if (score >= 50) {
                secScoreProgress.setStyle("-fx-progress-color: #f59e0b;");
            } else {
                secScoreProgress.setStyle("-fx-progress-color: #ef4444;");
            }
        }
        if (secScoreGaugeLabel != null) {
            secScoreGaugeLabel.setText(score + "%");
            if (score >= 80) {
                secScoreGaugeLabel.setStyle("-fx-text-fill: #10b981; -fx-font-weight: 800; -fx-font-size: 24px;");
            } else if (score >= 50) {
                secScoreGaugeLabel.setStyle("-fx-text-fill: #f59e0b; -fx-font-weight: 800; -fx-font-size: 24px;");
            } else {
                secScoreGaugeLabel.setStyle("-fx-text-fill: #ef4444; -fx-font-weight: 800; -fx-font-size: 24px;");
            }
        }
        if (secScoreRatingBadge != null) {
            if (score >= 80) {
                secScoreRatingBadge.setText("Excellent Security");
                secScoreRatingBadge.getStyleClass().setAll("health-badge", "badge-success");
            } else if (score >= 50) {
                secScoreRatingBadge.setText("Needs Improvement");
                secScoreRatingBadge.getStyleClass().setAll("health-badge", "badge-amber");
            } else {
                secScoreRatingBadge.setText("Critical Vulnerabilities");
                secScoreRatingBadge.getStyleClass().setAll("health-badge", "badge-danger");
            }
        }
        if (secScoreBreakdownLabel != null) {
            secScoreBreakdownLabel.setText(String.format("%d saved logins audited. Deductions: -%d pts (weak), -%d pts (reused).",
                    total, (weak * 40) / total, (reused * 35) / total));
        }

        // --- GRAPH C: Password Reuse Analysis (BarChart) ---
        if (chartPasswordReuse != null) {
            chartPasswordReuse.setVisible(true);
            chartPasswordReuse.setManaged(true);
            if (chartReuseEmptyBox != null) {
                chartReuseEmptyBox.setVisible(false);
                chartReuseEmptyBox.setManaged(false);
            }

            XYChart.Series<String, Number> series = new XYChart.Series<>();
            series.setName("Accounts");

            XYChart.Data<String, Number> uBar = new XYChart.Data<>("Unique", unique);
            XYChart.Data<String, Number> rBar = new XYChart.Data<>("Reused", reused);
            series.getData().addAll(uBar, rBar);

            bindBarNode(uBar, "#10b981", String.format("Unique Passwords: %d accounts (%.1f%%) - never reused", unique, report.getUniquePercentage()));
            bindBarNode(rBar, "#ef4444", String.format("Reused Passwords: %d accounts (%.1f%%) - shared with others", reused, report.getReusedPercentage()));

            chartPasswordReuse.getData().setAll(series);

            if (reuseYAxis != null) {
                reuseYAxis.setAutoRanging(false);
                reuseYAxis.setLowerBound(0);
                reuseYAxis.setUpperBound(Math.max(4, total + 1));
                reuseYAxis.setTickUnit(Math.max(1, (total + 1) / 4));
            }
        }
        if (chartReuseSummaryLabel != null) {
            chartReuseSummaryLabel.setText(String.format("%d Unique (%.0f%%) · %d Reused (%.0f%%)",
                    unique, report.getUniquePercentage(), reused, report.getReusedPercentage()));
        }
    }

    private void bindPieSliceNode(PieChart.Data slice, String colorHex, String tooltipText) {
        if (slice == null) return;
        Runnable apply = () -> {
            if (slice.getNode() != null) {
                slice.getNode().setStyle("-fx-pie-color: " + colorHex + ";");
                Tooltip.install(slice.getNode(), new Tooltip(tooltipText));
            }
        };
        apply.run();
        slice.nodeProperty().addListener((obs, oldNode, newNode) -> {
            if (newNode != null) {
                newNode.setStyle("-fx-pie-color: " + colorHex + ";");
                Tooltip.install(newNode, new Tooltip(tooltipText));
            }
        });
    }

    private void bindBarNode(XYChart.Data<String, Number> data, String colorHex, String tooltipText) {
        if (data == null) return;
        Runnable apply = () -> {
            if (data.getNode() != null) {
                data.getNode().setStyle("-fx-bar-fill: " + colorHex + ";");
                Tooltip.install(data.getNode(), new Tooltip(tooltipText));
            }
        };
        apply.run();
        data.nodeProperty().addListener((obs, oldNode, newNode) -> {
            if (newNode != null) {
                newNode.setStyle("-fx-bar-fill: " + colorHex + ";");
                Tooltip.install(newNode, new Tooltip(tooltipText));
            }
        });
    }

    private void applyHealthFilter() {
        if (currentHealthReport == null || healthTable == null) return;

        List<PasswordHealthReport.HealthItem> filtered = new ArrayList<>();
        for (PasswordHealthReport.HealthItem item : currentHealthReport.getItems()) {
            switch (currentHealthFilter) {
                case "ATTENTION":
                    if (item.isNeedsAttention()) filtered.add(item);
                    break;
                case "WEAK":
                    if (item.isWeak()) filtered.add(item);
                    break;
                case "REUSED":
                    if (item.isReused()) filtered.add(item);
                    break;
                case "ALL":
                default:
                    filtered.add(item);
                    break;
            }
        }

        healthTable.setItems(FXCollections.observableArrayList(filtered));

        boolean hasItems = !filtered.isEmpty();
        healthTable.setVisible(hasItems);
        healthTable.setManaged(hasItems);
        if (healthEmptyBox != null) {
            healthEmptyBox.setVisible(!hasItems);
            healthEmptyBox.setManaged(!hasItems);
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
            SecureClipboardManager.copy("Password", secGenResultField.getText(), stage);
        }
    }

    @FXML
    private void handleClearClipboardNow() {
        SecureClipboardManager.cancelPendingClear();
        javafx.scene.input.Clipboard.getSystemClipboard().clear();
        SecureClipboardManager.showToast(stage, "Clipboard cleared immediately", true);
    }

    // --- TWO-FACTOR AUTHENTICATION (2FA) ---

    public void updateTwoFactorUi() {
        if (userId <= 0) return;
        boolean enabled = TwoFactorService.is2FAEnabled(userId);

        if (twoFactorStatusBadge != null) {
            if (enabled) {
                twoFactorStatusBadge.setText("Active & Enforced");
                twoFactorStatusBadge.getStyleClass().setAll("health-badge", "badge-success");
            } else {
                twoFactorStatusBadge.setText("Disabled (Recommended)");
                twoFactorStatusBadge.getStyleClass().setAll("health-badge", "badge-amber");
            }
        }

        if (twoFactorDisabledBox != null) {
            twoFactorDisabledBox.setVisible(!enabled);
            twoFactorDisabledBox.setManaged(!enabled);
        }

        if (twoFactorEnabledBox != null) {
            twoFactorEnabledBox.setVisible(enabled);
            twoFactorEnabledBox.setManaged(enabled);
        }

        if (enabled && remainingRecoveryCodesLabel != null) {
            int count = TwoFactorService.getRemainingRecoveryCodesCount(userId);
            remainingRecoveryCodesLabel.setText(count + " code" + (count == 1 ? "" : "s") + " remaining");
        }
    }

    @FXML
    private void handleEnable2FA() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/two_factor_setup.fxml"));
            Parent root = loader.load();

            Stage setupStage = new Stage();
            setupStage.initModality(Modality.APPLICATION_MODAL);
            setupStage.initOwner(stage);
            setupStage.setTitle("SecureVault - Set Up Two-Factor Authentication");
            setupStage.setScene(new Scene(root, 520, 640));
            setupStage.setResizable(false);

            TwoFactorSetupController controller = loader.getController();
            controller.init(userId, currentUsername, setupStage, () -> {
                updateTwoFactorUi();
                refreshDashboard();
                SecureClipboardManager.showToast(stage, "Two-Factor Authentication is now active & enforced!", true);
            });

            setupStage.showAndWait();
        } catch (IOException e) {
            e.printStackTrace();
            showErrorAlert("Could not open 2FA setup wizard: " + e.getMessage());
        }
    }

    @FXML
    private void handleRegenerateRecoveryCodes() {
        boolean confirmed = promptMasterPasswordReauth("Regenerate Recovery Codes");
        if (!confirmed) return;

        List<String> newCodes = TwoFactorService.regenerateRecoveryCodes(userId);
        if (newCodes == null || newCodes.isEmpty()) {
            showErrorAlert("Failed to regenerate recovery codes.");
            return;
        }

        updateTwoFactorUi();

        // Show dialog with the new codes
        Dialog<Void> dialog = new Dialog<>();
        dialog.initOwner(stage);
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.setTitle("New Recovery Codes");
        dialog.setHeaderText("Your Previous Recovery Codes Have Been Invalidated.");

        VBox content = new VBox(12);
        content.setPadding(new Insets(16));
        content.getChildren().add(new Label("Please save these new single-use recovery codes in a secure location:"));

        GridPane grid = new GridPane();
        grid.setHgap(12);
        grid.setVgap(8);
        grid.setAlignment(Pos.CENTER);

        int col = 0;
        int row = 0;
        for (String code : newCodes) {
            Label lbl = new Label(TwoFactorService.formatRecoveryCode(code));
            lbl.getStyleClass().add("recovery-code-badge");
            lbl.setAlignment(Pos.CENTER);
            lbl.setPrefWidth(180);
            grid.add(lbl, col, row);
            col++;
            if (col >= 2) {
                col = 0;
                row++;
            }
        }
        content.getChildren().add(grid);

        Button copyBtn = new Button("📋 Copy All New Codes");
        copyBtn.getStyleClass().add("btn-secondary");
        copyBtn.setOnAction(e -> {
            StringBuilder sb = new StringBuilder();
            sb.append("SecureVault Two-Factor Authentication Recovery Codes\n");
            sb.append("Account: ").append(currentUsername).append("\n");
            sb.append("--------------------------------------------------\n");
            for (String c : newCodes) {
                sb.append(TwoFactorService.formatRecoveryCode(c)).append("\n");
            }
            sb.append("--------------------------------------------------\n");
            SecureClipboardManager.copy("Recovery Codes", sb.toString(), stage);
        });
        content.getChildren().add(copyBtn);

        dialog.getDialogPane().setContent(content);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dialog.getDialogPane().getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        dialog.getDialogPane().getStyleClass().add("dialog-pane-custom");

        dialog.showAndWait();
    }

    @FXML
    private void handleDisable2FA() {
        boolean confirmed = promptMasterPasswordReauth("Disable Two-Factor Authentication");
        if (!confirmed) return;

        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Confirm Disable 2FA");
        alert.setHeaderText("Disable Two-Factor Authentication?");
        alert.setContentText("Your vault will no longer be protected by a second factor. Are you sure?");

        Optional<ButtonType> res = alert.showAndWait();
        if (res.isPresent() && res.get() == ButtonType.OK) {
            boolean ok = TwoFactorService.disableTwoFactor(userId);
            if (ok) {
                updateTwoFactorUi();
                refreshDashboard();
                SecureClipboardManager.showToast(stage, "Two-Factor Authentication disabled.", true);
            } else {
                showErrorAlert("Failed to disable 2FA.");
            }
        }
    }

    private boolean promptMasterPasswordReauth(String actionTitle) {
        Dialog<String> dialog = new Dialog<>();
        dialog.initOwner(stage);
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.setTitle("Security Confirmation - " + actionTitle);
        dialog.setHeaderText("Confirm your master password to continue.");

        ButtonType confirmButtonType = new ButtonType("Confirm", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(confirmButtonType, ButtonType.CANCEL);

        PasswordField passwordField = new PasswordField();
        passwordField.setPromptText("Enter Master Password");
        passwordField.getStyleClass().add("dark-input");

        VBox box = new VBox(10);
        box.setPadding(new Insets(16));
        box.getChildren().addAll(new Label("Master Password:"), passwordField);

        dialog.getDialogPane().setContent(box);
        dialog.getDialogPane().getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        dialog.getDialogPane().getStyleClass().add("dialog-pane-custom");

        javafx.application.Platform.runLater(passwordField::requestFocus);

        dialog.setResultConverter(btn -> {
            if (btn == confirmButtonType) {
                return passwordField.getText();
            }
            return null;
        });

        Optional<String> res = dialog.showAndWait();
        if (res.isPresent() && !res.get().trim().isEmpty()) {
            String entered = res.get().trim();
            try (Connection conn = DBConnection.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT password FROM users WHERE id = ?")) {
                ps.setInt(1, userId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        String storedHash = rs.getString("password");
                        if (EncryptionService.verifyPassword(entered, storedHash)) {
                            return true;
                        }
                    }
                }
            } catch (SQLException e) {
                showErrorAlert("Database authentication error: " + e.getMessage());
                return false;
            }
            showErrorAlert("Incorrect master password. Action canceled.");
            return false;
        }
        return false;
    }

    // --- VAULT AUTO-LOCK (FEATURE A) ---

    @FXML
    public void lockVault() {
        if (inactivityManager.isLocked()) {
            return;
        }

        inactivityManager.stop();

        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/lock_screen.fxml"));
            Parent root = loader.load();

            Stage lockStage = new Stage();
            lockStage.initModality(Modality.APPLICATION_MODAL);
            lockStage.initOwner(stage);
            lockStage.setTitle("SecureVault - Locked");
            lockStage.setScene(new Scene(root, 420, 480));
            lockStage.setResizable(false);

            LockScreenController controller = loader.getController();
            controller.init(userId, currentUsername, lockStage, () -> {
                // On unlock success
                inactivityManager.unlock();
                SecureClipboardManager.showToast(stage, "Vault unlocked successfully", true);
                refreshDashboard();
            }, () -> {
                // On logout
                inactivityManager.stop();
                SecureClipboardManager.cancelPendingClear();
                handleLogoutDirect();
            });

            lockStage.showAndWait();

        } catch (Exception e) {
            e.printStackTrace();
            inactivityManager.unlock();
        }
    }

    // =========================================================================
    // PHASE 5: SECURE BACKUP & RESTORE
    // =========================================================================

    @FXML
    private void handleBackupVault() {
        if (stage == null && mainContentArea != null && mainContentArea.getScene() != null) {
            stage = (Stage) mainContentArea.getScene().getWindow();
        }

        // 1. Password setup dialog
        Dialog<String> pwdDialog = new Dialog<>();
        pwdDialog.setTitle("Secure Vault Backup");
        pwdDialog.setHeaderText("Create Authenticated Encrypted Backup");
        if (stage != null) pwdDialog.initOwner(stage);
        pwdDialog.initModality(Modality.APPLICATION_MODAL);

        DialogPane dp = pwdDialog.getDialogPane();
        dp.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        dp.getStyleClass().add("card-panel");

        VBox contentBox = new VBox(10);
        contentBox.setPrefWidth(360);

        Label infoLbl = new Label("Protect your backup file with a strong password.\nDerived with PBKDF2 (100,000 iterations) + AES-256-GCM.");
        infoLbl.getStyleClass().add("form-subtitle");
        infoLbl.setWrapText(true);

        Label pLbl = new Label("Backup Password:");
        pLbl.getStyleClass().add("form-label");
        PasswordField pwdField = new PasswordField();
        pwdField.setPromptText("Enter backup password (min. 6 characters)");
        pwdField.getStyleClass().add("dark-input");

        Label cLbl = new Label("Confirm Backup Password:");
        cLbl.getStyleClass().add("form-label");
        PasswordField confirmField = new PasswordField();
        confirmField.setPromptText("Re-enter backup password");
        confirmField.getStyleClass().add("dark-input");

        Label errorLbl = new Label();
        errorLbl.setStyle("-fx-text-fill: #ef4444; -fx-font-size: 11px;");
        errorLbl.setVisible(false);

        contentBox.getChildren().addAll(infoLbl, pLbl, pwdField, cLbl, confirmField, errorLbl);
        dp.setContent(contentBox);

        ButtonType btnTypeExport = new ButtonType("Choose Destination...", ButtonBar.ButtonData.OK_DONE);
        dp.getButtonTypes().addAll(btnTypeExport, ButtonType.CANCEL);

        Button exportBtnNode = (Button) dp.lookupButton(btnTypeExport);
        if (exportBtnNode != null) {
            exportBtnNode.getStyleClass().add("btn-primary");
            exportBtnNode.addEventFilter(ActionEvent.ACTION, event -> {
                String p1 = pwdField.getText();
                String p2 = confirmField.getText();
                if (p1 == null || p1.length() < 6) {
                    errorLbl.setText("Password must be at least 6 characters.");
                    errorLbl.setVisible(true);
                    event.consume();
                } else if (!p1.equals(p2)) {
                    errorLbl.setText("Passwords do not match.");
                    errorLbl.setVisible(true);
                    event.consume();
                }
            });
        }

        pwdDialog.setResultConverter(btnType -> {
            if (btnType == btnTypeExport) {
                return pwdField.getText();
            }
            return null;
        });

        Optional<String> pwdResult = pwdDialog.showAndWait();
        if (pwdResult.isEmpty()) return; // User cancelled

        String chosenPassword = pwdResult.get();

        // 2. Choose destination file
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Save Encrypted Vault Backup");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("SecureVault Backup (*.svbackup)", "*.svbackup"));
        String cleanUser = currentUsername != null ? currentUsername.toLowerCase().replaceAll("[^a-z0-9]", "") : "user";
        fileChooser.setInitialFileName("securevault_backup_" + cleanUser + ".svbackup");

        File targetFile = fileChooser.showSaveDialog(stage);
        if (targetFile == null) return; // User cancelled

        // 3. Background backup task
        Task<BackupService.BackupResult> task = new Task<>() {
            @Override
            protected BackupService.BackupResult call() throws Exception {
                return BackupService.createBackup(userId, chosenPassword, targetFile);
            }
        };

        task.setOnSucceeded(e -> {
            BackupService.BackupResult res = task.getValue();
            if (backupStatusLabel != null) {
                backupStatusLabel.setText("Last backup: " + targetFile.getName() + " (" + res.getItemCount() + " items)");
            }
            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            if (stage != null) alert.initOwner(stage);
            alert.setTitle("Backup Completed");
            alert.setHeaderText("Vault Backup Successfully Exported");
            alert.setContentText(String.format(
                    "File: %s\nItems Backed Up: %d\nFile Size: %d bytes\nSecurity: AES-256-GCM (Authenticated Envelope)\nKDF: PBKDF2WithHmacSHA256 (100,000 rounds)",
                    targetFile.getName(), res.getItemCount(), res.getFileSizeBytes()
            ));
            alert.showAndWait();
        });

        task.setOnFailed(e -> {
            Throwable ex = task.getException();
            Alert alert = new Alert(Alert.AlertType.ERROR);
            if (stage != null) alert.initOwner(stage);
            alert.setTitle("Backup Failed");
            alert.setHeaderText("Could Not Create Backup");
            alert.setContentText(ex != null ? ex.getMessage() : "An unexpected error occurred.");
            alert.showAndWait();
        });

        new Thread(task).start();
    }

    @FXML
    private void handleRestoreVault() {
        if (stage == null && mainContentArea != null && mainContentArea.getScene() != null) {
            stage = (Stage) mainContentArea.getScene().getWindow();
        }

        // 1. Select backup file
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Select SecureVault Backup File (*.svbackup)");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("SecureVault Backup (*.svbackup)", "*.svbackup"));

        File selectedFile = fileChooser.showOpenDialog(stage);
        if (selectedFile == null) return; // User cancelled

        // 2. Prompt for backup password
        Dialog<String> pwdDialog = new Dialog<>();
        pwdDialog.setTitle("Restore Vault Backup");
        pwdDialog.setHeaderText("Enter Backup Password");
        if (stage != null) pwdDialog.initOwner(stage);
        pwdDialog.initModality(Modality.APPLICATION_MODAL);

        DialogPane dp = pwdDialog.getDialogPane();
        dp.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        dp.getStyleClass().add("card-panel");

        VBox contentBox = new VBox(10);
        contentBox.setPrefWidth(340);
        Label infoLbl = new Label("Enter the password chosen when creating:\n" + selectedFile.getName());
        infoLbl.getStyleClass().add("form-subtitle");
        infoLbl.setWrapText(true);

        PasswordField pwdField = new PasswordField();
        pwdField.setPromptText("Enter backup password");
        pwdField.getStyleClass().add("dark-input");

        contentBox.getChildren().addAll(infoLbl, pwdField);
        dp.setContent(contentBox);

        ButtonType btnTypeUnlock = new ButtonType("Unlock & Inspect", ButtonBar.ButtonData.OK_DONE);
        dp.getButtonTypes().addAll(btnTypeUnlock, ButtonType.CANCEL);

        pwdDialog.setResultConverter(btnType -> btnType == btnTypeUnlock ? pwdField.getText() : null);

        Optional<String> pwdResult = pwdDialog.showAndWait();
        if (pwdResult.isEmpty() || pwdResult.get().trim().isEmpty()) return;

        String password = pwdResult.get();

        // 3. Inspect backup in background (verifies AEAD tag & structure before changing data)
        Task<BackupService.BackupPreview> inspectTask = new Task<>() {
            @Override
            protected BackupService.BackupPreview call() throws Exception {
                return BackupService.inspectBackup(selectedFile, password);
            }
        };

        inspectTask.setOnSucceeded(e -> {
            BackupService.BackupPreview preview = inspectTask.getValue();
            showRestoreConfirmationModal(selectedFile, preview);
        });

        inspectTask.setOnFailed(e -> {
            Throwable ex = inspectTask.getException();
            Alert alert = new Alert(Alert.AlertType.ERROR);
            if (stage != null) alert.initOwner(stage);
            alert.setTitle("Restore Authentication Failed");
            alert.setHeaderText("Could Not Unlock Backup File");
            alert.setContentText(ex != null ? ex.getMessage() : "File verification or decryption failed.");
            alert.showAndWait();
        });

        new Thread(inspectTask).start();
    }

    private void showRestoreConfirmationModal(File file, BackupService.BackupPreview preview) {
        Dialog<ButtonType> confirmDialog = new Dialog<>();
        confirmDialog.setTitle("Confirm Vault Restore");
        confirmDialog.setHeaderText("Backup Verified Successfully");
        if (stage != null) confirmDialog.initOwner(stage);
        confirmDialog.initModality(Modality.APPLICATION_MODAL);

        DialogPane dp = confirmDialog.getDialogPane();
        dp.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        dp.getStyleClass().add("card-panel");

        VBox box = new VBox(12);
        box.setPrefWidth(440);

        Label metaLbl = new Label(String.format(
                "• Vault Owner: %s\n• Export Timestamp: %s\n• Credentials in Backup: %d\n• 2FA Protection: %s\n• Current Vault Items: %d",
                preview.getVaultOwner(), preview.getExportedAt(), preview.getItemCount(),
                preview.has2FaData() ? "Present (TOTP + Recovery Codes)" : "None",
                allLoadedItems.size()
        ));
        metaLbl.getStyleClass().add("info-bullet");
        metaLbl.setWrapText(true);

        Label modeLbl = new Label("Choose Restore Strategy:");
        modeLbl.getStyleClass().add("form-label");

        ToggleGroup tg = new ToggleGroup();
        RadioButton rbMerge = new RadioButton("Merge into Vault (Recommended)\nPreserves existing items and skips duplicates.");
        rbMerge.setToggleGroup(tg);
        rbMerge.setSelected(true);
        rbMerge.getStyleClass().add("radio-dark");

        RadioButton rbReplace = new RadioButton("Replace Entire Vault\nDeletes current items and imports backup. Creates an emergency pre-restore recovery snapshot.");
        rbReplace.setToggleGroup(tg);
        rbReplace.getStyleClass().add("radio-dark");

        CheckBox cb2Fa = new CheckBox("Restore Two-Factor Authentication metadata");
        cb2Fa.setSelected(preview.has2FaData());
        cb2Fa.setDisable(!preview.has2FaData());
        cb2Fa.getStyleClass().add("checkbox-dark");

        box.getChildren().addAll(metaLbl, modeLbl, rbMerge, rbReplace, cb2Fa);
        dp.setContent(box);

        ButtonType btnTypeRestore = new ButtonType("Execute Restore", ButtonBar.ButtonData.OK_DONE);
        dp.getButtonTypes().addAll(btnTypeRestore, ButtonType.CANCEL);

        Optional<ButtonType> res = confirmDialog.showAndWait();
        if (res.isEmpty() || res.get() != btnTypeRestore) return; // User cancelled

        BackupService.RestoreMode mode = rbReplace.isSelected()
                ? BackupService.RestoreMode.REPLACE
                : BackupService.RestoreMode.MERGE;
        boolean restore2Fa = cb2Fa.isSelected();

        // 4. Execute restore in background thread
        Task<BackupService.RestoreResult> restoreTask = new Task<>() {
            @Override
            protected BackupService.RestoreResult call() throws Exception {
                return BackupService.restoreVault(userId, preview, mode, restore2Fa);
            }
        };

        restoreTask.setOnSucceeded(e -> {
            BackupService.RestoreResult rr = restoreTask.getValue();
            // Refresh entire vault and all dashboard & security metrics
            refreshDashboard();
            loadPasswordHealthReport();

            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            if (stage != null) alert.initOwner(stage);
            alert.setTitle("Restore Complete");
            alert.setHeaderText("Vault Successfully Restored");
            StringBuilder sb = new StringBuilder(rr.getMessage());
            if (rr.getSafetySnapshotFile() != null) {
                sb.append("\n\nPre-restore safety snapshot created at:\n").append(rr.getSafetySnapshotFile().getAbsolutePath());
            }
            alert.setContentText(sb.toString());
            alert.showAndWait();
        });

        restoreTask.setOnFailed(e -> {
            Throwable ex = restoreTask.getException();
            Alert alert = new Alert(Alert.AlertType.ERROR);
            if (stage != null) alert.initOwner(stage);
            alert.setTitle("Restore Failed");
            alert.setHeaderText("Transaction Rolled Back Cleanly");
            alert.setContentText(ex != null ? ex.getMessage() : "Unknown error during restore.");
            alert.showAndWait();
        });

        new Thread(restoreTask).start();
    }

    @FXML
    private void handleLogout() {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Confirm Logout");
        alert.setHeaderText("Log out and lock vault?");
        alert.setContentText("Your current session will be securely closed.");

        Optional<ButtonType> res = alert.showAndWait();
        if (res.isPresent() && res.get() == ButtonType.OK) {
            handleLogoutDirect();
        }
    }

    private void handleLogoutDirect() {
        inactivityManager.stop();
        SecureClipboardManager.cancelPendingClear();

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

    private void showErrorAlert(String msg) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(msg);
        alert.showAndWait();
    }
}
