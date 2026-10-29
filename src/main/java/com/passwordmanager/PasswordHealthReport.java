package com.passwordmanager;

import java.util.*;

public class PasswordHealthReport {

    private final int totalAccounts;
    private final int weakCount;
    private final int reusedCount;
    private final int needsAttentionCount;
    private final int strongCount;
    private final int healthScore;
    private final String scoreExplanation;
    private final List<HealthItem> items;

    public PasswordHealthReport(int totalAccounts, int weakCount, int reusedCount,
                                int needsAttentionCount, int strongCount, int healthScore,
                                String scoreExplanation, List<HealthItem> items) {
        this.totalAccounts = totalAccounts;
        this.weakCount = weakCount;
        this.reusedCount = reusedCount;
        this.needsAttentionCount = needsAttentionCount;
        this.strongCount = strongCount;
        this.healthScore = healthScore;
        this.scoreExplanation = scoreExplanation;
        this.items = items != null ? items : Collections.emptyList();
    }

    public int getTotalAccounts() { return totalAccounts; }
    public int getWeakCount() { return weakCount; }
    public int getReusedCount() { return reusedCount; }
    public int getNeedsAttentionCount() { return needsAttentionCount; }
    public int getStrongCount() { return strongCount; }
    public int getMediumCount() { return Math.max(0, totalAccounts - strongCount - weakCount); }
    public int getUniqueCount() { return Math.max(0, totalAccounts - reusedCount); }
    public int getHealthScore() { return healthScore; }
    public String getScoreExplanation() { return scoreExplanation; }
    public List<HealthItem> getItems() { return items; }

    public double getStrongPercentage() {
        return totalAccounts > 0 ? (strongCount * 100.0) / totalAccounts : 0.0;
    }

    public double getMediumPercentage() {
        return totalAccounts > 0 ? (getMediumCount() * 100.0) / totalAccounts : 0.0;
    }

    public double getWeakPercentage() {
        return totalAccounts > 0 ? (weakCount * 100.0) / totalAccounts : 0.0;
    }

    public double getUniquePercentage() {
        return totalAccounts > 0 ? (getUniqueCount() * 100.0) / totalAccounts : 0.0;
    }

    public double getReusedPercentage() {
        return totalAccounts > 0 ? (reusedCount * 100.0) / totalAccounts : 0.0;
    }

    /**
     * Represents a single audited login account for the health dashboard table.
     */
    public static class HealthItem {
        private final LoginItem loginItem;
        private final String accountName;
        private final String username;
        private final String strengthLabel;
        private final int strengthScore;
        private final boolean weak;
        private final boolean reused;
        private final int reuseCount;
        private final String reuseDetails;
        private final boolean needsAttention;
        private final String primaryReason;

        public HealthItem(LoginItem loginItem, String accountName, String username,
                          String strengthLabel, int strengthScore, boolean weak,
                          boolean reused, int reuseCount, String reuseDetails,
                          boolean needsAttention, String primaryReason) {
            this.loginItem = loginItem;
            this.accountName = accountName;
            this.username = username;
            this.strengthLabel = strengthLabel;
            this.strengthScore = strengthScore;
            this.weak = weak;
            this.reused = reused;
            this.reuseCount = reuseCount;
            this.reuseDetails = reuseDetails;
            this.needsAttention = needsAttention;
            this.primaryReason = primaryReason;
        }

        public LoginItem getLoginItem() { return loginItem; }
        public int getVaultItemId() { return loginItem != null ? loginItem.getId() : 0; }
        public String getAccountName() { return accountName; }
        public String getUsername() { return username; }
        public String getStrengthLabel() { return strengthLabel; }
        public int getStrengthScore() { return strengthScore; }
        public boolean isWeak() { return weak; }
        public boolean isReused() { return reused; }
        public int getReuseCount() { return reuseCount; }
        public String getReuseDetails() { return reuseDetails; }
        public boolean isNeedsAttention() { return needsAttention; }
        public String getPrimaryReason() { return primaryReason; }

        public String getStatusBadgeText() {
            if (weak && reused) return "Weak & Reused";
            if (weak) return "Weak Password";
            if (reused) return "Reused (" + reuseCount + "x)";
            if (strengthScore >= 70) return "Strong";
            return "Medium";
        }

        public String getStatusBadgeStyleClass() {
            if (weak && reused) return "badge-danger";
            if (weak) return "badge-danger";
            if (reused) return "badge-warning";
            if (strengthScore >= 70) return "badge-success";
            return "badge-amber";
        }
    }
}
