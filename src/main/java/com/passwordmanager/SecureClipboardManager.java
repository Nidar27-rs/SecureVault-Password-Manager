package com.passwordmanager;

import javafx.animation.FadeTransition;
import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.stage.Popup;
import javafx.stage.Window;
import javafx.util.Duration;

public class SecureClipboardManager {

    private static final int DEFAULT_CLEAR_DELAY_SECONDS = 30;
    private static String lastCopiedSecret = null;
    private static PauseTransition clearTimer = null;

    /**
     * Copies secret text to clipboard and schedules auto-clear after 30 seconds.
     * Shows a non-intrusive notification toast on the given window.
     */
    public static boolean copy(String label, String secret, Window window) {
        if (secret == null || secret.isEmpty()) {
            showToast(window, "Nothing to copy", false);
            return false;
        }

        try {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            ClipboardContent content = new ClipboardContent();
            content.putString(secret);
            clipboard.setContent(content);

            lastCopiedSecret = secret;

            // Cancel any previously scheduled clear task
            if (clearTimer != null) {
                clearTimer.stop();
            }

            // Schedule auto-clear after 30 seconds on JavaFX application thread
            clearTimer = new PauseTransition(Duration.seconds(DEFAULT_CLEAR_DELAY_SECONDS));
            clearTimer.setOnFinished(e -> performClearIfMatching(secret, window));
            clearTimer.play();

            String message = label + " copied (auto-clears in " + DEFAULT_CLEAR_DELAY_SECONDS + "s)";
            showToast(window, message, true);
            return true;
        } catch (Throwable t) {
            System.err.println("Failed to access system clipboard: " + t.getMessage());
            showToast(window, "Clipboard access failed", false);
            return false;
        }
    }

    /**
     * Clears clipboard ONLY IF it still contains the exact secret copied by this application.
     * If user copied something else in the meantime, newer clipboard content is preserved.
     */
    public static boolean performClearIfMatching(String expectedSecret, Window optionalWindowForToast) {
        if (expectedSecret == null) {
            return false;
        }

        try {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            if (clipboard.hasString()) {
                String currentContent = clipboard.getString();
                if (expectedSecret.equals(currentContent)) {
                    clipboard.clear();
                    lastCopiedSecret = null;
                    if (optionalWindowForToast != null && optionalWindowForToast.isShowing()) {
                        showToast(optionalWindowForToast, "Clipboard cleared for security", false);
                    }
                    return true;
                }
            }
        } catch (Throwable t) {
            System.err.println("Error while checking/clearing clipboard: " + t.getMessage());
        }
        return false;
    }

    /**
     * Explicitly cancel any pending clipboard clearing.
     */
    public static void cancelPendingClear() {
        if (clearTimer != null) {
            clearTimer.stop();
            clearTimer = null;
        }
        lastCopiedSecret = null;
    }

    /**
     * Returns the currently tracked copied secret (for testing verification).
     */
    public static String getLastCopiedSecret() {
        return lastCopiedSecret;
    }

    /**
     * Displays a modern, non-intrusive floating toast notification.
     */
    public static void showToast(Window window, String message, boolean isSuccess) {
        if (window == null || !window.isShowing()) {
            return;
        }

        Platform.runLater(() -> {
            try {
                Popup popup = new Popup();
                popup.setAutoFix(true);
                popup.setAutoHide(true);

                HBox toastBox = new HBox(8);
                toastBox.setAlignment(Pos.CENTER);
                toastBox.getStyleClass().add("toast-notification");
                if (!isSuccess) {
                    toastBox.getStyleClass().add("toast-warning");
                }

                Label iconLabel = new Label(isSuccess ? "✓" : "ℹ");
                iconLabel.setStyle("-fx-font-weight: bold; -fx-text-fill: " + (isSuccess ? "#10b981" : "#f59e0b") + ";");

                Label msgLabel = new Label(message);
                msgLabel.setStyle("-fx-text-fill: #f8fafc; -fx-font-weight: 600; -fx-font-size: 12px;");

                toastBox.getChildren().addAll(iconLabel, msgLabel);

                popup.getContent().add(toastBox);

                // Position near top-right of window
                double x = window.getX() + window.getWidth() - 320;
                double y = window.getY() + 60;
                popup.show(window, Math.max(window.getX() + 20, x), Math.max(window.getY() + 20, y));

                FadeTransition fadeIn = new FadeTransition(Duration.millis(180), toastBox);
                fadeIn.setFromValue(0.0);
                fadeIn.setToValue(1.0);
                fadeIn.play();

                PauseTransition delay = new PauseTransition(Duration.seconds(2.5));
                delay.setOnFinished(ev -> {
                    FadeTransition fadeOut = new FadeTransition(Duration.millis(250), toastBox);
                    fadeOut.setFromValue(1.0);
                    fadeOut.setToValue(0.0);
                    fadeOut.setOnFinished(e -> popup.hide());
                    fadeOut.play();
                });
                delay.play();
            } catch (Throwable t) {
                // Ignore popup positioning errors if window minimized
            }
        });
    }
}
