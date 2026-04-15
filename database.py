import sqlite3
from contextlib import contextmanager

DATABASE_URL = "users.db"

@contextmanager
def get_db_connection():
    conn = sqlite3.connect(DATABASE_URL)
    conn.row_factory = sqlite3.Row  # чтобы возвращать dict-подобные строки
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    """Создаёт таблицы, если их нет (вызывается при старте)"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        # Таблица users для заданий 8.1 и 8.2 (без хеша пока, но мы будем хранить хеш)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                hashed_password TEXT NOT NULL,
                role TEXT DEFAULT 'user'
            )
        """)
        # Таблица todos для задания 8.2
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                completed BOOLEAN DEFAULT 0
            )
        """)
        conn.commit()