package com.passwordmanager;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

public class DBConnection {
    private static final String URL = "jdbc:sqlite:passwords.db";

    static {
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            System.err.println("SQLite JDBC driver not found: " + e.getMessage());
        }
    }

    public static Connection getConnection() throws SQLException {
        Connection conn = DriverManager.getConnection(URL);
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("PRAGMA foreign_keys = ON;");
        }
        return conn;
    }

    public static void initDatabase() {
        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            // Users table (preserves existing schema and existing user accounts)
            stmt.execute("CREATE TABLE IF NOT EXISTS users ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "username TEXT UNIQUE NOT NULL, "
                    + "password TEXT NOT NULL, "
                    + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                    + ");");

            // Base Vault Items table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_items ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "user_id INTEGER NOT NULL, "
                    + "type TEXT NOT NULL, "
                    + "name TEXT NOT NULL, "
                    + "favorite INTEGER DEFAULT 0, "
                    + "notes TEXT, "
                    + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                    + "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                    + "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
                    + ");");

            // Vault Logins table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_logins ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "vault_item_id INTEGER NOT NULL UNIQUE, "
                    + "username TEXT, "
                    + "password TEXT, "
                    + "url TEXT, "
                    + "totp TEXT, "
                    + "FOREIGN KEY (vault_item_id) REFERENCES vault_items(id) ON DELETE CASCADE"
                    + ");");

            // Vault Cards table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_cards ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "vault_item_id INTEGER NOT NULL UNIQUE, "
                    + "cardholder_name TEXT, "
                    + "brand TEXT, "
                    + "card_number TEXT, "
                    + "expiry_month INTEGER, "
                    + "expiry_year INTEGER, "
                    + "cvv TEXT, "
                    + "FOREIGN KEY (vault_item_id) REFERENCES vault_items(id) ON DELETE CASCADE"
                    + ");");

            // Vault Identities table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_identities ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "vault_item_id INTEGER NOT NULL UNIQUE, "
                    + "title TEXT, "
                    + "first_name TEXT, "
                    + "middle_name TEXT, "
                    + "last_name TEXT, "
                    + "username TEXT, "
                    + "company TEXT, "
                    + "ssn TEXT, "
                    + "passport_number TEXT, "
                    + "license_number TEXT, "
                    + "email TEXT, "
                    + "phone TEXT, "
                    + "address1 TEXT, "
                    + "address2 TEXT, "
                    + "city TEXT, "
                    + "state TEXT, "
                    + "postal_code TEXT, "
                    + "country TEXT, "
                    + "FOREIGN KEY (vault_item_id) REFERENCES vault_items(id) ON DELETE CASCADE"
                    + ");");

            // Vault Notes table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_notes ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "vault_item_id INTEGER NOT NULL UNIQUE, "
                    + "note_text TEXT, "
                    + "FOREIGN KEY (vault_item_id) REFERENCES vault_items(id) ON DELETE CASCADE"
                    + ");");

            // Vault SSH Keys table
            stmt.execute("CREATE TABLE IF NOT EXISTS vault_ssh_keys ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "vault_item_id INTEGER NOT NULL UNIQUE, "
                    + "private_key TEXT, "
                    + "public_key TEXT, "
                    + "host TEXT, "
                    + "FOREIGN KEY (vault_item_id) REFERENCES vault_items(id) ON DELETE CASCADE"
                    + ");");

            // Two-Factor Authentication table (TOTP)
            stmt.execute("CREATE TABLE IF NOT EXISTS user_2fa ("
                    + "user_id INTEGER PRIMARY KEY, "
                    + "totp_secret TEXT NOT NULL, "
                    + "is_enabled INTEGER DEFAULT 0, "
                    + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                    + "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                    + "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
                    + ");");

            // Recovery Codes table (salted hashes only, single-use)
            stmt.execute("CREATE TABLE IF NOT EXISTS user_recovery_codes ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "user_id INTEGER NOT NULL, "
                    + "code_hash TEXT NOT NULL, "
                    + "used INTEGER DEFAULT 0, "
                    + "used_at DATETIME, "
                    + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                    + "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
                    + ");");

        } catch (SQLException e) {
            System.err.println("Database initialization failed: " + e.getMessage());
        }
    }
}
