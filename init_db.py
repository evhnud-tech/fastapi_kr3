# Запустите этот файл один раз для создания таблиц
from database import init_db

if __name__ == "__main__":
    init_db()
    print("Tables created successfully!")