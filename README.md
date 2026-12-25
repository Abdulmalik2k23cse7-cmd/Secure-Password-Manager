# Secure Password Manager 🔐

A local, single-user password vault built with **Python**, **Streamlit**, **SQLite**, and **Fernet authenticated encryption**.

## Features

- Create a vault protected by a master password (minimum 12 characters).
- Derive an encryption key from the master password using scrypt and a random salt.
- Encrypt the complete vault before saving it to SQLite.
- Add website/service, username, password, URL, and optional notes.
- Search saved accounts and reveal passwords only when requested.
- Delete saved entries.
- Generate random passwords with configurable length, numbers, and symbols.
- Lock the vault when finished.

## Requirements

- Python 3.9+
- pip

## Run locally

1. Clone or download this repository.
2. Open a terminal in the project folder.
3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Start the app:

   ```bash
   streamlit run app.py
   ```

5. Open the local URL printed by Streamlit and create your master password.

## How encryption works

- A random 16-byte salt is generated when the vault is created.
- scrypt derives a 32-byte key from the master password and salt.
- The derived key is encoded for Fernet, which encrypts and authenticates the vault JSON.
- SQLite stores the salt and encrypted data, not the plaintext entries or master password.
- The master password is not stored. If it is forgotten, the vault cannot be unlocked.

## Important security notes

This is an educational portfolio project, not a professionally audited password manager. It is designed for local use by one person. The unlocked encryption key is held in the Streamlit session while the vault is open. Protect your computer and backups, use a unique strong master password, and do not commit your personal `vault.db` file.

Do not expose this demo to the public internet or use it as the only storage for critical credentials. Production password managers need additional protections, security review, hardened deployment, and careful secret-handling practices.

## Project structure

```text
Secure-Password-Manager/
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Tech stack

- Python
- Streamlit
- SQLite
- cryptography (Fernet and scrypt)
