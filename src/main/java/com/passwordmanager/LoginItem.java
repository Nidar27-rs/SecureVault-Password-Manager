package com.passwordmanager;

public class LoginItem extends VaultItem {
    private String username;
    private String password;
    private String url;
    private String totp;

    public LoginItem() {
        super();
        this.type = "login";
    }

    public LoginItem(int userId, String name, String username, String password, String url, String totp, boolean favorite, String notes) {
        super(userId, name, favorite, notes, "login");
        this.username = username;
        this.password = password;
        this.url = url;
        this.totp = totp;
    }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public String getTotp() { return totp; }
    public void setTotp(String totp) { this.totp = totp; }

    @Override
    public String getDisplayDetail() {
        if (username != null && !username.trim().isEmpty()) {
            return username;
        }
        if (url != null && !url.trim().isEmpty()) {
            return url;
        }
        return "—";
    }
}
