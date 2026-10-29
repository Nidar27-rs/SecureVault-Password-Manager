package com.passwordmanager;

public abstract class VaultItem {
    protected int id;
    protected int userId;
    protected String name;
    protected boolean favorite;
    protected String notes;
    protected String type;
    protected String createdAt;
    protected String updatedAt;

    public VaultItem() {
    }

    public VaultItem(int userId, String name, boolean favorite, String notes, String type) {
        this.userId = userId;
        this.name = name;
        this.favorite = favorite;
        this.notes = notes;
        this.type = type;
    }

    protected String encrypt(String data) {
        return EncryptionService.encrypt(data);
    }

    protected String decrypt(String encryptedData) {
        return EncryptionService.decrypt(encryptedData);
    }

    public int getId() { return id; }
    public void setId(int id) { this.id = id; }

    public int getUserId() { return userId; }
    public void setUserId(int userId) { this.userId = userId; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public boolean isFavorite() { return favorite; }
    public void setFavorite(boolean favorite) { this.favorite = favorite; }

    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }

    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public String getCreatedAt() { return createdAt; }
    public void setCreatedAt(String createdAt) { this.createdAt = createdAt; }

    public String getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(String updatedAt) { this.updatedAt = updatedAt; }

    /**
     * Non-sensitive detail string for display in dashboard table or list.
     */
    public abstract String getDisplayDetail();

    public String getFormattedType() {
        if (type == null) return "Item";
        switch (type.toLowerCase()) {
            case "login": return "Login";
            case "card": return "Payment Card";
            case "identity": return "Identity";
            case "note": return "Secure Note";
            case "ssh_key":
            case "ssh": return "SSH Key";
            default: return type.substring(0, 1).toUpperCase() + type.substring(1);
        }
    }

    public String getTypeIcon() {
        if (type == null) return "📄";
        switch (type.toLowerCase()) {
            case "login": return "🔑";
            case "card": return "💳";
            case "identity": return "👤";
            case "note": return "📝";
            case "ssh_key":
            case "ssh": return "🗝️";
            default: return "📄";
        }
    }
}
