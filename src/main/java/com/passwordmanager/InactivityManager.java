package com.passwordmanager;

import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.event.Event;
import javafx.event.EventHandler;
import javafx.scene.Scene;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;
import javafx.scene.input.ScrollEvent;
import javafx.util.Duration;

public class InactivityManager {

    public static final int DEFAULT_TIMEOUT_MINUTES = 5;

    private int timeoutMinutes = DEFAULT_TIMEOUT_MINUTES;
    private final PauseTransition timer;
    private Runnable onTimeoutAction;
    private Scene attachedScene;
    private boolean isLocked = false;

    private final EventHandler<Event> activityFilter = event -> recordUserActivity();

    public InactivityManager() {
        this.timer = new PauseTransition(Duration.minutes(timeoutMinutes));
        this.timer.setOnFinished(e -> handleTimeout());
    }

    public void setOnTimeout(Runnable action) {
        this.onTimeoutAction = action;
    }

    public int getTimeoutMinutes() {
        return timeoutMinutes;
    }

    public void setTimeoutMinutes(int minutes) {
        if (minutes <= 0) minutes = DEFAULT_TIMEOUT_MINUTES;
        this.timeoutMinutes = minutes;
        boolean wasRunning = timer.getStatus() == PauseTransition.Status.RUNNING;
        timer.stop();
        timer.setDuration(Duration.minutes(minutes));
        if (wasRunning && !isLocked) {
            timer.playFromStart();
        }
    }

    /**
     * Attaches activity listeners to the given JavaFX Scene.
     */
    public void attachToScene(Scene scene) {
        detachFromScene();
        if (scene != null) {
            this.attachedScene = scene;
            scene.addEventFilter(MouseEvent.ANY, activityFilter);
            scene.addEventFilter(KeyEvent.ANY, activityFilter);
            scene.addEventFilter(ScrollEvent.ANY, activityFilter);
            start();
        }
    }

    public void detachFromScene() {
        if (attachedScene != null) {
            attachedScene.removeEventFilter(MouseEvent.ANY, activityFilter);
            attachedScene.removeEventFilter(KeyEvent.ANY, activityFilter);
            attachedScene.removeEventFilter(ScrollEvent.ANY, activityFilter);
            attachedScene = null;
        }
        stop();
    }

    public void start() {
        isLocked = false;
        resetTimer();
    }

    public void stop() {
        timer.stop();
    }

    public void recordUserActivity() {
        if (!isLocked) {
            resetTimer();
        }
    }

    public void resetTimer() {
        timer.stop();
        if (!isLocked) {
            timer.playFromStart();
        }
    }

    private void handleTimeout() {
        if (isLocked) {
            return;
        }
        isLocked = true;
        timer.stop();
        if (onTimeoutAction != null) {
            Platform.runLater(onTimeoutAction);
        }
    }

    public void unlock() {
        isLocked = false;
        resetTimer();
    }

    public boolean isLocked() {
        return isLocked;
    }

    /**
     * For automated testing: forces timeout execution immediately.
     */
    public void simulateTimeoutForTesting() {
        handleTimeout();
    }
}
