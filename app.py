import base64
import json
import os
import secrets
import sqlite3
import string
from datetime import datetime, timezone

import streamlit as st
from cryptography.fernet import Fernet, InvalidToken

DB_PATH = "vault.db"
SALT_BYTES = 16
KDF_N = 2**14


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            encrypted_data BLOB NOT NULL
        )
    """)
    conn.commit()
    return conn


def derive_key(password: str, salt: bytes) -> bytes:
    raw_key = __import__("hashlib").scrypt(
        password.encode("utf-8"), salt=salt, n=KDF_N, r=8, p=1, dklen=32
    )
    return base64.urlsafe_b64encode(raw_key)


def get_vault_record():
    conn = connect()
    row = conn.execute("SELECT salt, encrypted_data FROM vault WHERE id = 1").fetchone()
    conn.close()
    return row


def create_vault(password: str):
    salt = os.urandom(SALT_BYTES)
    key = derive_key(password, salt)
    encrypted = Fernet(key).encrypt(b"[]")
    conn = connect()
    conn.execute(
        "INSERT INTO vault (id, salt, encrypted_data) VALUES (1, ?, ?)",
        (salt, encrypted),
    )
    conn.commit()
    conn.close()
    return key


def load_entries(key: bytes):
    record = get_vault_record()
    if not record:
        return []
    _, encrypted = record
    plaintext = Fernet(key).decrypt(encrypted)
    return json.loads(plaintext.decode("utf-8"))


def save_entries(key: bytes, entries):
    record = get_vault_record()
    if not record:
        raise RuntimeError("Vault does not exist.")
    salt, _ = record
    encrypted = Fernet(key).encrypt(
        json.dumps(entries, ensure_ascii=False).encode("utf-8")
    )
    conn = connect()
    conn.execute(
        "UPDATE vault SET salt = ?, encrypted_data = ? WHERE id = 1",
        (salt, encrypted),
    )
    conn.commit()
    conn.close()


def generate_password(length: int, use_symbols: bool, use_digits: bool) -> str:
    alphabet = string.ascii_letters
    if use_digits:
        alphabet += string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}?"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (not use_digits or any(c.isdigit() for c in candidate)) and (
            not use_symbols or any(c in "!@#$%^&*()-_=+[]{}?" for c in candidate)
        ):
            return candidate


st.set_page_config(page_title="Secure Password Manager", page_icon="🔐", layout="centered")
st.title("🔐 Secure Password Manager")
st.caption("A local encrypted password vault built with Python, Streamlit and Fernet.")

record = get_vault_record()

if "vault_key" not in st.session_state:
    st.session_state.vault_key = None

if record is None:
    st.subheader("Create your vault")
    st.info("Choose a strong master password. It is never saved, and it cannot be recovered if lost.")
    with st.form("create_vault_form"):
        master = st.text_input("Master password", type="password")
        confirm = st.text_input("Confirm master password", type="password")
        submitted = st.form_submit_button("Create encrypted vault", use_container_width=True)
    if submitted:
        if len(master) < 12:
            st.error("Use at least 12 characters for the master password.")
        elif master != confirm:
            st.error("The passwords do not match.")
        else:
            st.session_state.vault_key = create_vault(master)
            st.success("Vault created and unlocked.")
            st.rerun()
    st.stop()

if st.session_state.vault_key is None:
    st.subheader("Unlock your vault")
    master = st.text_input("Master password", type="password")
    if st.button("Unlock", use_container_width=True):
        salt, encrypted = record
        key = derive_key(master, salt)
        try:
            Fernet(key).decrypt(encrypted)
            st.session_state.vault_key = key
            st.rerun()
        except (InvalidToken, ValueError):
            st.error("Incorrect master password.")
    st.caption("The vault data is encrypted at rest. The master password is not stored.")
    st.stop()

key = st.session_state.vault_key
try:
    entries = load_entries(key)
except (InvalidToken, ValueError, json.JSONDecodeError):
    st.session_state.vault_key = None
    st.error("Could not decrypt the vault. Please unlock it again.")
    st.stop()

with st.sidebar:
    st.header("Vault controls")
    st.write(f"**Saved accounts:** {len(entries)}")
    if st.button("Lock vault", use_container_width=True):
        st.session_state.vault_key = None
        st.rerun()
    st.divider()
    st.caption("Keep a secure backup of vault.db. Never share it with anyone.")

tab_add, tab_view, tab_generator = st.tabs(["Add account", "My passwords", "Password generator"])

with tab_add:
    st.subheader("Save a login")
    with st.form("add_entry_form", clear_on_submit=True):
        service = st.text_input("Website or service *", placeholder="e.g. GitHub")
        username = st.text_input("Username or email")
        password = st.text_input("Password *", type="password")
        url = st.text_input("Website URL")
        notes = st.text_area("Notes (optional)")
        add = st.form_submit_button("Encrypt and save", use_container_width=True)
    if add:
        if not service.strip() or not password:
            st.error("Website/service and password are required.")
        else:
            entries.append({
                "id": secrets.token_hex(8),
                "service": service.strip(),
                "username": username.strip(),
                "password": password,
                "url": url.strip(),
                "notes": notes.strip(),
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
            save_entries(key, entries)
            st.success(f"Encrypted login for {service.strip()} saved.")

with tab_view:
    st.subheader("Your saved accounts")
    query = st.text_input("Search by service or username")
    filtered = [
        item for item in entries
        if query.lower() in item["service"].lower()
        or query.lower() in item["username"].lower()
    ]
    if not filtered:
        st.info("No matching logins. Add an account or change your search.")
    for item in filtered:
        with st.expander(f"🔑 {item['service']}"):
            st.write(f"**Username:** {item['username'] or '—'}")
            if item["url"]:
                st.write(f"**URL:** {item['url']}")
            show = st.checkbox("Reveal password", key=f"reveal_{item['id']}")
            st.code(item["password"] if show else "••••••••••••")
            if item["notes"]:
                st.write(f"**Notes:** {item['notes']}")
            if st.button("Delete this login", key=f"delete_{item['id']}"):
                entries = [entry for entry in entries if entry["id"] != item["id"]]
                save_entries(key, entries)
                st.rerun()

with tab_generator:
    st.subheader("Generate a strong password")
    length = st.slider("Password length", min_value=12, max_value=64, value=20)
    digits = st.checkbox("Include numbers", value=True)
    symbols = st.checkbox("Include symbols", value=True)
    if st.button("Generate password", use_container_width=True):
        st.session_state.generated_password = generate_password(length, symbols, digits)
    if st.session_state.get("generated_password"):
        st.code(st.session_state.generated_password)
        st.caption("Copy this password into the account form before leaving this page.")

st.divider()
st.caption("Security note: this is an educational, single-user local app. Use a unique master password, protect your computer, and keep encrypted backups. Do not deploy this demo as a production password manager.")
