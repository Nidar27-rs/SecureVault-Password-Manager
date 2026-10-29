# SecureVault — Desktop Password & Credential Manager

SecureVault is an enterprise-grade desktop password manager application developed in **Java 17** and **JavaFX 17**, utilizing **SQLite** for secure local storage, **AES-GCM (256-bit)** for authenticated cryptographic vault encryption, and **BCrypt** with PBKDF2 for master password security.

Built as a college demonstration and submission project, SecureVault provides a clean, modern dark navy interface inspired by modern desktop security utilities (1Password, Bitwarden), with full support for organizing logins, payment cards, identity profiles, encrypted notes, and SSH keys.

---

## 🚀 Key Features

### 1. Robust Cryptography & Authentication
- **BCrypt Master Password Hashing**: Master passwords are protected using BCrypt (12 rounds) with individual salts, preventing rainbow-table and brute-force attacks.
- **Backward-Compatible Migration**: Existing accounts with legacy passwords are automatically and securely migrated to salted BCrypt hashes upon first login without user disruption.
- **AES-GCM Authenticated Encryption**: Vault secrets (passwords, payment card numbers, CVVs, private keys, notes, national IDs) are encrypted using AES with Galois/Counter Mode (GCM), ensuring both confidentiality and cryptographic integrity.
- **PBKDF2 Key Derivation**: Master keys are derived with 100,000 iterations of HMAC-SHA256.
- **Zero Console Secret Leakage**: Passwords, encryption keys, and secrets are never logged to console outputs or system alerts.

### 2. Multi-Category Vault Management
Support for five distinct vault item categories, each with full Create, Read, Update, Delete (CRUD) and favorite toggling:
- **🔑 Login Credentials**: Website / application name, username / email, password, URL, optional TOTP two-factor key, notes.
- **💳 Payment Cards**: Card name, cardholder, card brand, encrypted card number, expiry month/year, CVV, notes (with safe masking `•••• •••• •••• 1234` on list views).
- **👤 Identity Profiles**: Title, full name, username, company, encrypted SSN / National ID, passport number, license number, email, phone, physical address, notes.
- **📝 Secure Notes**: Encrypted confidential memos, PIN codes, safe combinations, and recovery keys.
- **🗝️ SSH Keys**: Server host, encrypted private key, public key, and passphrase notes.

### 3. Professional Dark Navy UI/UX
- **Unified Modern Theme**: Sleek slate-900 / dark navy aesthetic (`#0f172a`, `#1e293b`) with high-contrast text and accessibility.
- **Sidebar Navigation**: Instant switching between Dashboard Overview, All Items, category filters (Logins, Cards, Identities, Notes, SSH Keys), Favorites, Security Center, and Settings.
- **Real-Time Global Search**: Instant client-side search filtering across names, usernames, URLs, and notes.
- **Real-Time Dynamic Statistics**: Live summary cards calculating total saved items, login count, favorite items, and overall vault security health directly from database records.
- **Responsive Layout**: Resizable desktop window with custom styled `TableView`, hover effects, empty state illustration, and modal dialogs.

### 4. Interactive Password Generator & Security Center
- **Cryptographic Password Generator**: Uses `java.security.SecureRandom` to generate high-entropy passwords with custom length (6 to 36 chars) and configurable character sets (uppercase, lowercase, numbers, symbols).
- **Live Password Strength Meter**: Immediate visual feedback (score 0–100%, color code, and rating: Weak, Medium, Strong, Very Strong).
- **Vault Security Audit**: Automatic analysis identifying weak (< 8 characters or low entropy) and reused passwords across login records, with 1-click update shortcuts.

---

## 🛠️ Technology Stack

| Component | Technology | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Language** | Java (JDK) | 17 LTS | Core application runtime |
| **GUI Framework** | OpenJFX (JavaFX) | 17.0.1 | UI controls, FXML layouts, and CSS |
| **Database** | SQLite & JDBC | 3.45.3.0 | Embedded relational database (`passwords.db`) |
| **Hashing** | at.favre.lib:bcrypt | 0.9.0 | Salted password hashing |
| **Cryptography** | Java Crypto & BouncyCastle | 1.70 | AES-GCM, PBKDF2, SecureRandom |
| **Build Tool** | Apache Maven | 3.8+ / 3.10 | Project dependency and lifecycle management |

---

## 📂 Project Structure

```
Password_Manager-main/
├── pom.xml                               # Maven project configuration
├── passwords.db                          # Primary SQLite database file
├── passwords.db.bak (in db_backups/)     # Safe database backup
├── README.md                             # Documentation & user guide
├── .gitignore                            # Build and environment exclusions
└── src/
    ├── main/
    │   ├── java/
    │   │   └── com/passwordmanager/
    │   │       ├── Main.java                     # Application entry point
    │   │       ├── DBConnection.java             # SQLite connection & schema migration
    │   │       ├── EncryptionService.java        # AES-GCM, BCrypt & SecureRandom engine
    │   │       ├── VaultService.java             # Data access service (CRUD, stats, security)
    │   │       ├── SystemIntegrationTest.java    # Automated 58-point test suite
    │   │       ├── VaultItem.java                # Abstract base model
    │   │       ├── LoginItem.java                # Login credential model
    │   │       ├── CardItem.java                 # Payment card model
    │   │       ├── IdentityItem.java             # Identity profile model
    │   │       ├── NoteItem.java                 # Secure note model
    │   │       ├── SSHKeyItem.java               # SSH key model
    │   │       ├── LoginController.java          # Authentication UI controller
    │   │       ├── SignupController.java         # User registration UI controller
    │   │       ├── DashboardController.java      # Main dashboard & navigation controller
    │   │       ├── AddLoginController.java       # Add / Edit login controller
    │   │       ├── AddCardController.java        # Add / Edit card controller
    │   │       ├── AddIdentityController.java    # Add / Edit identity controller
    │   │       ├── AddNoteController.java        # Add / Edit note controller
    │   │       └── AddSSHKeyController.java      # Add / Edit SSH key controller
    │   └── resources/
    │       ├── styles.css                        # Professional dark navy stylesheet
    │       ├── login.fxml                        # Login screen FXML
    │       ├── signup.fxml                       # Signup screen FXML
    │       ├── dashboard.fxml                    # Dashboard & navigation FXML
    │       ├── add_login.fxml                    # Login modal dialog FXML
    │       ├── add_card.fxml                     # Payment card modal dialog FXML
    │       ├── add_identity.fxml                 # Identity modal dialog FXML
    │       ├── add_note.fxml                     # Secure note modal dialog FXML
    │       └── add_ssh_key.fxml                  # SSH key modal dialog FXML
```

---

## ⚙️ Setup and Running Instructions

### Prerequisites
1. **Java Development Kit (JDK) 17** installed.
2. **Maven 3.8+** installed. (If `mvn` is located on your desktop at `C:\Users\User\Desktop\apache-maven-3.10.0\bin\mvn.cmd`, you can use the direct path).

### 1. Build and Compile
Open PowerShell in the project directory:
```powershell
cd C:\Users\User\Desktop\Password_Manager-main
mvn clean compile
```

*(Or using the desktop Maven binary)*:
```powershell
& "C:\Users\User\Desktop\apache-maven-3.10.0\bin\mvn.cmd" clean compile
```

### 2. Run the Application
Launch the JavaFX desktop interface:
```powershell
mvn javafx:run
```

*(Or using the desktop Maven binary)*:
```powershell
& "C:\Users\User\Desktop\apache-maven-3.10.0\bin\mvn.cmd" javafx:run
```

### 3. Run Automated System Integration Tests
Run the self-contained 58-assertion test suite verifying encryption, authentication, CRUD operations, user isolation, and security reporting:
```powershell
$cp = "target/classes;" + ((Get-ChildItem -Path "C:\Users\User\.m2\repository" -Recurse -Filter "*.jar" | ForEach-Object { $_.FullName }) -join ";")
java -cp $cp com.passwordmanager.SystemIntegrationTest
```

---

## 🗄️ Database Architecture & Migrations

The application exclusively uses the SQLite database file: `passwords.db`.

### Schema Details
1. **`users` Table**:
   - `id`: INTEGER PRIMARY KEY AUTOINCREMENT
   - `username`: TEXT UNIQUE NOT NULL
   - `password`: TEXT NOT NULL (BCrypt hash)
   - `created_at`: DATETIME DEFAULT CURRENT_TIMESTAMP
2. **`vault_items` Table**:
   - `id`: INTEGER PRIMARY KEY AUTOINCREMENT
   - `user_id`: INTEGER NOT NULL (FK -> users.id ON DELETE CASCADE)
   - `type`: TEXT NOT NULL ('login', 'card', 'identity', 'note', 'ssh_key')
   - `name`: TEXT NOT NULL
   - `favorite`: INTEGER DEFAULT 0 (Boolean flag)
   - `notes`: TEXT (AES encrypted)
   - `created_at`: DATETIME DEFAULT CURRENT_TIMESTAMP
   - `updated_at`: DATETIME DEFAULT CURRENT_TIMESTAMP
3. **Category Detail Tables** (`vault_logins`, `vault_cards`, `vault_identities`, `vault_notes`, `vault_ssh_keys`):
   - Linked to `vault_items` via `vault_item_id` with foreign key constraints.
   - All sensitive attributes (passwords, card numbers, CVVs, SSNs, passport numbers, private keys) are encrypted before insertion.

### Preserved User Accounts
All 4 pre-existing user records have been strictly preserved in `passwords.db`:
- User ID 1: `shyam` (Password: `123`)
- User ID 2: `javaPackage` (Password: `nidar@2706`)
- User ID 3: `PasswordManager` (Password: `nidar2706`)
- User ID 4: `Nidar` (Password: `nidar2706`)

---

## 🎓 Faculty Demonstration Walkthrough

When presenting to faculty, follow these sequential steps for a smooth demo:

1. **Demonstrate Launch & Login**:
   - Start the app using `mvn javafx:run`.
   - Show the polished dark navy login window.
   - Enter existing username `shyam` and password `123`.
   - Click **Unlock Vault** (or press Enter).
   - Point out that the legacy password was authenticated and seamlessly upgraded to a BCrypt hash in SQLite without losing data.

2. **Demonstrate Dashboard Overview**:
   - Highlight the top bar showing "Welcome back, shyam" and the active user badge.
   - Show the sidebar with icons for all categories.
   - Point out the 4 live Summary Cards (Total Items, Login Credentials, Favorites, Security Health) dynamically calculated from the database.

3. **Demonstrate Adding Items Across Categories**:
   - Click **+ New Item** -> **Login Credential**.
   - Enter Name (e.g. `Google Work`), Username (`shyam@gmail.com`).
   - Click **🎲 Generator** to show the interactive password generator.
   - Adjust length slider to 20 characters and click **⚡ Generate New Password**.
   - Point out the live password strength indicator bar turning green (**Very Strong - 100%**).
   - Toggle the eye icon `👁️` to view and mask the password.
   - Check **⭐ Mark as Favorite** and click **Save Credential**.
   - Show that the item immediately appears on the dashboard table!

4. **Demonstrate View Details, Copy, and Edit**:
   - Click `👁️` (View) on the item: show that passwords remain safely masked with an explicit reveal/copy action.
   - Click `📋` (Copy): verify the secret is copied to system clipboard without exposing it on screen.
   - Click `✏️` (Edit): change the username or notes and click Save. Notice the instant refresh.
   - Click the star icon `⭐` / `☆` directly in the table to toggle favorite status in real time.

5. **Demonstrate Payment Cards & Secure Notes**:
   - Add a Payment Card (e.g., `HDFC Regalia`, card number `4532111122223333`).
   - Show that the dashboard displays safe masking (`•••• •••• •••• 3333`) while preserving full encrypted data in SQLite.

6. **Demonstrate Category Filtering & Search**:
   - Click **Logins** in sidebar: only logins are displayed.
   - Click **Cards** in sidebar: only payment cards are displayed.
   - Click **Favorites**: only starred items appear.
   - Type in the search bar: observe instant filtering across all items.

7. **Demonstrate Security Center**:
   - Click **Security Center** in the sidebar.
   - Show the security health breakdown (Overall Score, Weak Passwords, Reused Passwords, Strong Passwords).
   - Show the table listing weak credentials with a direct "Update Password" button.

8. **Demonstrate Cross-User Isolation & Lock**:
   - Click **🔒 Lock** in the top bar to return to the login screen.
   - Log in as another user (e.g. `javaPackage` / `nidar@2706`).
   - Verify that `javaPackage` cannot see any of `shyam`'s vault items.

---

## 🔒 Security Architecture & Known College Limitations

### Implemented Security Measures
- AES-256 GCM authenticated encryption for sensitive vault fields.
- Salted BCrypt password hashing for user accounts.
- PreparedStatements throughout all SQL queries to prevent SQL injection.
- Ownership verification (`user_id = ?`) enforced on all update, read, and delete operations.
- Clean isolation between database transactions and UI controllers.

### College Demonstration Scope & Production Considerations
For real-world production deployment beyond a college submission, the following enhancements would be added:
1. **Master Key Storage**: The current implementation derives the AES key using PBKDF2 with an application salt. In enterprise production, the master key would be held strictly in ephemeral RAM and integrated with an OS keychain / TPM (such as Windows DPAPI, macOS Keychain, or Linux Secret Service).
2. **Clipboard Auto-Clearing**: In production, clipboard contents containing passwords should be flushed automatically after 30 seconds via a background daemon.
3. **Biometrics**: Biometric facial recognition and fingerprint features are simulated for demonstration purposes without requiring physical OpenCV or external biometric hardware drivers.
4. **Online Compromised Password Checking**: To check if a password was previously leaked in a known breach, production apps query the HaveIBeenPwned k-anonymity API using SHA-1 prefixes. In this offline project, strength is calculated purely algorithmically to prevent exposing data to external networks.
