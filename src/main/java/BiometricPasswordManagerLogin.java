import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.scene.text.FontWeight;
import javafx.stage.Stage;
import javafx.stage.StageStyle;

public class BiometricPasswordManagerLogin extends Application {
    
    private Stage primaryStage;
    private Button loginButton;
    private Button registerButton;
    private ProgressBar faceVerificationProgress;
    private Label statusLabel;
    private WebcamCapture webcamCapture;
    
    @Override
    public void start(Stage stage) {
        this.primaryStage = stage;
        stage.setTitle("Biometric Password Manager");
        stage.setResizable(false);
        stage.initStyle(StageStyle.UNDECORATED);
        
        // createLoginUI();
        
        stage.setScene(new Scene(createLoginPane(), 600, 500));
        stage.centerOnScreen();
        stage.show();
    }
    
    private Pane createLoginPane() {
        VBox mainContainer = new VBox(20);
        mainContainer.setPadding(new Insets(30));
        mainContainer.setAlignment(Pos.CENTER);
        mainContainer.setStyle("-fx-background-color: linear-gradient(to bottom, #2c3e50, #34495e);");
        
        // Logo/Title
        VBox titleSection = new VBox(10);
        titleSection.setAlignment(Pos.CENTER);
        
        Label title = new Label("Secure Vault");
        title.setFont(Font.font("Arial", FontWeight.BOLD, 32));
        title.setTextFill(Color.WHITE);
        
        Label subtitle = new Label("Biometric Password Manager");
        subtitle.setFont(Font.font("Arial", 14));
        subtitle.setTextFill(Color.LIGHTGRAY);
        
        titleSection.getChildren().addAll(title, subtitle);
        
        // Login Form
        VBox loginForm = new VBox(15);
        loginForm.setAlignment(Pos.CENTER);
        
        // Username field
        TextField usernameField = new TextField();
        usernameField.setPromptText("Enter username");
        usernameField.setPrefWidth(250);
        usernameField.setStyle(getTextFieldStyle());
        
        // Face recognition section
        VBox faceSection = createFaceRecognitionSection();
        
        // Buttons
        HBox buttonBox = new HBox(20);
        buttonBox.setAlignment(Pos.CENTER);
        
        loginButton = createStyledButton("🔐 Biometric Login", 120);
        registerButton = createStyledButton("📝 Register", 120);
        
        buttonBox.getChildren().addAll(loginButton, registerButton);
        
        // Status and progress
        faceVerificationProgress = new ProgressBar(0);
        faceVerificationProgress.setPrefWidth(250);
        faceVerificationProgress.setVisible(false);
        faceVerificationProgress.setStyle("-fx-accent: #3498db;");
        
        statusLabel = new Label("Ready for biometric authentication");
        statusLabel.setTextFill(Color.WHITE);
        statusLabel.setFont(Font.font(12));
        
        loginButton.setOnAction(e -> handleBiometricLogin(usernameField.getText()));
        registerButton.setOnAction(e -> handleRegistration());
        
        loginForm.getChildren().addAll(
            usernameField,
            faceSection,
            buttonBox,
            faceVerificationProgress,
            statusLabel
        );
        
        mainContainer.getChildren().addAll(titleSection, loginForm);
        return mainContainer;
    }
    
    private VBox createFaceRecognitionSection() {
        VBox faceSection = new VBox(10);
        faceSection.setAlignment(Pos.CENTER);
        
        Label faceLabel = new Label("👤 Face Recognition");
        faceLabel.setFont(Font.font("Arial", FontWeight.BOLD, 16));
        faceLabel.setTextFill(Color.WHITE);
        
        // Webcam placeholder
        ImageView webcamView = new ImageView();
        webcamView.setFitWidth(200);
        webcamView.setFitHeight(150);
        webcamView.setStyle("-fx-border-color: #3498db; -fx-border-width: 2; -fx-background-color: #2c3e50;");
        
        // Status indicator
        Label webcamStatus = new Label("🔴 Webcam not detected");
        webcamStatus.setTextFill(Color.ORANGE);
        
        faceSection.getChildren().addAll(faceLabel, webcamView, webcamStatus);
        
        // Initialize webcam capture
        initializeWebcam(webcamView, webcamStatus);
        
        return faceSection;
    }
    
    private void initializeWebcam(ImageView webcamView, Label statusLabel) {
        // Initialize webcam capture thread
        webcamCapture = new WebcamCapture(webcamView, statusLabel);
        webcamCapture.start();
    }
    
    private void handleBiometricLogin(String username) {
        if (username.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Username Required", "Please enter your username");
            return;
        }
        
        statusLabel.setText("🔍 Verifying facial identity...");
        faceVerificationProgress.setVisible(true);
        faceVerificationProgress.setProgress(0);
        
        // Simulate biometric verification process
        BiometricVerifier biometricVerifier = new BiometricVerifier();
        biometricVerifier.verifyFace(username, (success, message) -> {
            javafx.application.Platform.runLater(() -> {
                faceVerificationProgress.setProgress(1);
                if (success) {
                    statusLabel.setText("✅ Authentication successful! Opening vault...");
                    openPasswordVault();
                } else {
                    statusLabel.setText("❌ " + message);
                    faceVerificationProgress.setVisible(false);
                }
            });
        });
    }
    
    private void handleRegistration() {
        // Open registration window
        RegistrationWindow registrationWindow = new RegistrationWindow();
        registrationWindow.show(primaryStage);
    }
    
    private void openPasswordVault() {
        // Navigate to main password vault
        PasswordVaultWindow vaultWindow = new PasswordVaultWindow();
        vaultWindow.show(primaryStage);
        
        // Close login window after successful authentication
        primaryStage.close();
    }
    
    private Button createStyledButton(String text, double width) {
        Button button = new Button(text);
        button.setPrefWidth(width);
        button.setPrefHeight(40);
        button.setFont(Font.font("Arial", FontWeight.BOLD, 12));
        button.setStyle(
            "-fx-background-color: linear-gradient(to right, #3498db, #2980b9);" +
            "-fx-text-fill: white;" +
            "-fx-background-radius: 20;" +
            "-fx-effect: dropshadow(three-pass-box, rgba(0,0,0,0.3), 10, 0, 0, 5);"
        );
        
        button.setOnMouseEntered(e -> button.setStyle(
            "-fx-background-color: linear-gradient(to right, #2980b9, #1f5f8b);" +
            "-fx-text-fill: white;" +
            "-fx-background-radius: 20;" +
            "-fx-effect: dropshadow(three-pass-box, rgba(0,0,0,0.4), 15, 0, 0, 5);" +
            "-fx-scale-x: 1.05; -fx-scale-y: 1.05;"
        ));
        
        button.setOnMouseExited(e -> button.setStyle(
            "-fx-background-color: linear-gradient(to right, #3498db, #2980b9);" +
            "-fx-text-fill: white;" +
            "-fx-background-radius: 20;" +
            "-fx-effect: dropshadow(three-pass-box, rgba(0,0,0,0.3), 10, 0, 0, 5);" +
            "-fx-scale-x: 1; -fx-scale-y: 1;"
        ));
        
        return button;
    }
    
    private String getTextFieldStyle() {
        return "-fx-background-color: rgba(255,255,255,0.9);" +
               "-fx-background-radius: 10;" +
               "-fx-border-radius: 10;" +
               "-fx-border-color: #bdc3c7;" +
               "-fx-padding: 10;" +
               "-fx-font-size: 14;";
    }
    
    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
    
    // Webcam capture simulation class
    private static class WebcamCapture extends Thread {
        private ImageView webcamView;
        private Label statusLabel;
        private boolean running = true;
        
        public WebcamCapture(ImageView view, Label status) {
            this.webcamView = view;
            this.statusLabel = status;
        }
        
        @Override
        public void run() {
            try {
                // Simulate webcam initialization
                Thread.sleep(1000);
                javafx.application.Platform.runLater(() -> {
                    statusLabel.setText("🟢 Webcam ready");
                    statusLabel.setTextFill(Color.LIGHTGREEN);
                    // Here you would integrate with JavaCV/OpenCV for actual face capture
                });
                
                while (running) {
                    // Simulate continuous face detection
                    Thread.sleep(100);
                    // Update webcamView with captured frames
                    // webcamView.setImage(capturedFrame);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        
        public void stopCapture() {
            running = false;
            interrupt();
        }
    }
    
    // Biometric verification simulation
    private static class BiometricVerifier {
        public void verifyFace(String username, BiometricCallback callback) {
            // Simulate async biometric verification
            new Thread(() -> {
                try {
                    // Simulate processing time
                    Thread.sleep(3000);
                    
                    // Here integrate with JavaCV for actual face recognition
                    boolean success = performFaceRecognition(username);
                    String message = success ? "Access granted" : "Face doesn't match stored template";
                    
                    callback.onComplete(success, message);
                } catch (InterruptedException e) {
                    callback.onComplete(false, "Verification interrupted");
                }
            }).start();
        }
        
        private boolean performFaceRecognition(String username) {
            // TODO: Implement actual face recognition using JavaCV/OpenCV
            // Compare captured face with stored face_data BLOB from database
            return Math.random() > 0.3; // Simulated success rate
        }
    }
    
    @FunctionalInterface
    private interface BiometricCallback {
        void onComplete(boolean success, String message);
    }
    
    // Placeholder classes for other windows
    private static class RegistrationWindow {
        public void show(Stage parent) {
            // Implement registration window with face enrollment
            System.out.println("Opening registration window...");
        }
    }
    
    private static class PasswordVaultWindow {
        public void show(Stage parent) {
            // Implement main password vault UI
            System.out.println("Opening password vault...");
        }
    }
    
    public static void main(String[] args) {
        launch(args);
    }
}