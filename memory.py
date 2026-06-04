import sqlite3
import os

BASE_DIR = os.path.dirname(__file__)
DB_DIR = os.path.join(BASE_DIR, "vega_data")
DB_PATH = os.path.join(DB_DIR, "memory.db")

os.makedirs(DB_DIR, exist_ok=True)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL,
            message TEXT NOT NULL,
            target TEXT DEFAULT '',
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

def save_message(role, message, target=""):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO conversations (role, message, target) VALUES (?, ?, ?)",
        (role, message, target)
    )
    conn.commit()
    conn.close()

def get_history(limit=10, target=""):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    if target:
        cursor.execute(
            "SELECT role, message FROM conversations WHERE target=? ORDER BY timestamp DESC LIMIT ?",
            (target, limit)
        )
    else:
        cursor.execute(
            "SELECT role, message FROM conversations ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        )
    rows = cursor.fetchall()
    conn.close()
    return list(reversed(rows))

def clear_history():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM conversations")
    conn.commit()
    conn.close()