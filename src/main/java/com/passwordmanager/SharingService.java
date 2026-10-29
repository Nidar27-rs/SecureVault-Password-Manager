package com.passwordmanager;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import javax.crypto.Cipher;

public class SharingService {
    public static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    public static String createShareToken(String itemData, long expiration, PublicKey recipientPublicKey) throws Exception {
        String tokenData = itemData + "|" + expiration;
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey);
        byte[] encrypted = cipher.doFinal(tokenData.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public static String validateAndDecryptToken(String token, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        byte[] decoded = Base64.getDecoder().decode(token);
        String data = new String(cipher.doFinal(decoded), "UTF-8");
        String[] parts = data.split("\\|");
        long expiration = Long.parseLong(parts[1]);
        if (System.currentTimeMillis() > expiration) {
            throw new Exception("Token expired");
        }
        return parts[0];
    }
}