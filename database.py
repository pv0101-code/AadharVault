import sqlite3
import bcrypt
import os

# Database location
DB_PATH = os.path.join("instance", "vault.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def create_tables():
    conn = get_connection()
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
    """)

    # Vault table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vault(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        encrypted_aadhaar TEXT NOT NULL,
        encrypted_aes_key TEXT NOT NULL,
        integrity_hash TEXT NOT NULL,
        timestamp TEXT NOT NULL
    )
    """)

    # Audit logs table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        timestamp TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()


def create_admin():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE username=?", ("admin",))
    user = cursor.fetchone()

    if user is None:
        password = "admin123"

        hashed_password = bcrypt.hashpw(
            password.encode(),
            bcrypt.gensalt()
        )

        cursor.execute("""
        INSERT INTO users(username,password,role)
        VALUES(?,?,?)
        """, ("admin", hashed_password.decode(), "Admin"))

        conn.commit()
        print("Admin account created.")
    else:
        print("Admin already exists.")

    conn.close()


if __name__ == "__main__":

    if not os.path.exists("instance"):
        os.makedirs("instance")

    create_tables()
    create_admin()

    print("Database initialized successfully.")

def get_user(username):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    )

    user = cursor.fetchone()

    conn.close()

    return user


def insert_vault_record(
    token,
    name,
    encrypted_aadhaar,
    encrypted_aes_key,
    integrity_hash,
    timestamp
):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO vault(
            token,
            name,
            encrypted_aadhaar,
            encrypted_aes_key,
            integrity_hash,
            timestamp
        )
        VALUES(?,?,?,?,?,?)
    """, (
        token,
        name,
        encrypted_aadhaar,
        encrypted_aes_key,
        integrity_hash,
        timestamp
    ))

    conn.commit()
    conn.close()

def get_vault_record(token):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM vault
        WHERE token = ?
    """, (token,))

    record = cursor.fetchone()

    conn.close()

    return record

def insert_audit_log(username, action, timestamp):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO audit_logs(username, action, timestamp)
        VALUES (?, ?, ?)
    """, (
        username,
        action,
        timestamp
    ))

    conn.commit()
    conn.close()

def get_audit_logs():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM audit_logs
        ORDER BY id DESC
    """)

    logs = cursor.fetchall()

    conn.close()

    return logs