package com.passwordmanager;

public class CardItem extends VaultItem {
    private String cardholderName;
    private String brand;
    private String cardNumber;
    private int expiryMonth;
    private int expiryYear;
    private String cvv;

    public CardItem() {
        super();
        this.type = "card";
    }

    public CardItem(int userId, String name, String cardholderName, String brand, String cardNumber, int expiryMonth, int expiryYear, String cvv, boolean favorite, String notes) {
        super(userId, name, favorite, notes, "card");
        this.cardholderName = cardholderName;
        this.brand = brand;
        this.cardNumber = cardNumber;
        this.expiryMonth = expiryMonth;
        this.expiryYear = expiryYear;
        this.cvv = cvv;
    }

    public String getCardholderName() { return cardholderName; }
    public void setCardholderName(String cardholderName) { this.cardholderName = cardholderName; }

    public String getBrand() { return brand; }
    public void setBrand(String brand) { this.brand = brand; }

    public String getCardNumber() { return cardNumber; }
    public void setCardNumber(String cardNumber) { this.cardNumber = cardNumber; }

    public int getExpiryMonth() { return expiryMonth; }
    public void setExpiryMonth(int expiryMonth) { this.expiryMonth = expiryMonth; }

    public int getExpiryYear() { return expiryYear; }
    public void setExpiryYear(int expiryYear) { this.expiryYear = expiryYear; }

    public String getCvv() { return cvv; }
    public void setCvv(String cvv) { this.cvv = cvv; }

    public String getMaskedCardNumber() {
        if (cardNumber == null || cardNumber.trim().isEmpty()) {
            return "•••• •••• •••• ••••";
        }
        String cleaned = cardNumber.replaceAll("\\s+", "");
        if (cleaned.length() <= 4) {
            return "•••• " + cleaned;
        }
        return "•••• •••• •••• " + cleaned.substring(cleaned.length() - 4);
    }

    public String getExpiryFormatted() {
        if (expiryMonth <= 0 && expiryYear <= 0) return "—";
        return String.format("%02d/%s", expiryMonth, expiryYear > 0 ? String.valueOf(expiryYear).substring(Math.max(0, String.valueOf(expiryYear).length() - 2)) : "YY");
    }

    @Override
    public String getDisplayDetail() {
        String b = (brand != null && !brand.trim().isEmpty()) ? brand : "Card";
        return b + " (" + getMaskedCardNumber() + ")";
    }
}
