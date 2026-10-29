package com.passwordmanager;

public class SSHKeyItem extends VaultItem {
    private String privateKey;
    private String publicKey;
    private String host;

    public SSHKeyItem() {
        super();
        this.type = "ssh_key";
    }

    public SSHKeyItem(int userId, String name, String privateKey, String publicKey, String host, boolean favorite, String notes) {
        super(userId, name, favorite, notes, "ssh_key");
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.host = host;
    }

    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }

    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }

    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }

    @Override
    public String getDisplayDetail() {
        if (host != null && !host.trim().isEmpty()) {
            return host;
        }
        if (publicKey != null && !publicKey.trim().isEmpty()) {
            String clean = publicKey.trim();
            if (clean.length() > 30) {
                return clean.substring(0, 27) + "...";
            }
            return clean;
        }
        return "—";
    }
}
