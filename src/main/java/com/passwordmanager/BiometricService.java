package com.passwordmanager;

import java.awt.image.BufferedImage;

public class BiometricService {

    // DISABLED: OpenCV functionality - returns true for demo
    public boolean authenticateFingerprint(BufferedImage image) {
        return true; // Always authenticate for demo
    }

    public boolean authenticateFace(BufferedImage image) {
        return true; // Always authenticate for demo
    }

    // Simple methods - no OpenCV dependencies
    public String getFingerprintHash(String userId) {
        return "demo_hash_" + userId;
    }

    // ADDED: Methods for SignupController
    public byte[] captureFaceVector() {
        return new byte[512]; // Demo face vector
    }

    public byte[] captureFingerprintTemplate() {
        return new byte[1024]; // Demo fingerprint template
    }

    public void storeFaceVector(int userId, byte[] vector) {
        // Demo storage
        System.out.println("Stored face vector for user: " + userId);
    }

    public void storeFingerprintTemplate(int userId, byte[] template) {
        // Demo storage
        System.out.println("Stored fingerprint template for user: " + userId);
    }
}