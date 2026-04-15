import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext
import jwt
from dotenv import load_dotenv
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from database import get_db_connection

load_dotenv()

# === Хеширование (6.2, 6.5) ===
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# === JWT (6.4, 6.5) ===
JWT_SECRET = os.getenv("JWT_SECRET_KEY", "defaultsecret")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))

# === Rate Limiting (6.5) ===
limiter = Limiter(key_func=get_remote_address, default_limits=[])
security_basic = HTTPBasic()
security_bearer = HTTPBearer(auto_error=False)

# === Вспомогательные функции ===
def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_jwt_token(username: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {"sub": username, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_jwt_token(token: str) -> Optional[str]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None

# === Зависимости аутентификации (6.2, 6.4, 6.5) ===
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_bearer)) -> str:
    """Извлекает username из JWT токена"""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    username = decode_jwt_token(credentials.credentials)
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return username

def get_current_user_role(username: str) -> str:
    """Получает роль пользователя из БД"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        if row:
            return row["role"]
    return "guest"

# === RBAC (7.1) ===
def require_role(required_role: str):
    def role_checker(username: str = Depends(get_current_user)):
        user_role = get_current_user_role(username)
        roles_hierarchy = {
            "admin": ["admin", "user", "guest"],
            "user": ["user", "guest"],
            "guest": ["guest"]
        }
        if required_role not in roles_hierarchy.get(user_role, []):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {required_role} required, but you have {user_role}"
            )
        return username
    return role_checker

# === Basic Auth для документации (6.3) ===
def verify_docs_auth(credentials: HTTPBasicCredentials = Depends(security_basic)):
    correct_username = os.getenv("DOCS_USER", "admin")
    correct_password = os.getenv("DOCS_PASSWORD", "secret")
    is_username_ok = secrets.compare_digest(credentials.username, correct_username)
    is_password_ok = secrets.compare_digest(credentials.password, correct_password)
    if not (is_username_ok and is_password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

# === Функция для создания admin пользователя (для тестирования) ===
def create_admin_user_if_not_exists():
    from database import get_db_connection
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM users WHERE username = ?", ("admin",))
        if not cursor.fetchone():
            hashed_pw = hash_password("admin123")
            cursor.execute(
                "INSERT INTO users (username, hashed_password, role) VALUES (?, ?, ?)",
                ("admin", hashed_pw, "admin")
            )
            conn.commit()
            print("Admin user created: username='admin', password='admin123'")