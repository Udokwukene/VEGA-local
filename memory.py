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
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_target
        ON conversations(target)
    """)
    conn.commit()
    conn.close()

def save_message(role, message, target=""):
    message = message[:500] if len(message) > 500 else message
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO conversations (role, message, target) VALUES (?, ?, ?)",
        (role, message, target)
    )
    conn.commit()
    conn.close()

def get_history(limit=4, target=""):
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

def get_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM conversations")
    total = cursor.fetchone()[0]
    cursor.execute("SELECT DISTINCT target FROM conversations WHERE target != ''")
    targets = [row[0] for row in cursor.fetchall()]
    conn.close()
    return {"total_messages": total, "targets": targets}