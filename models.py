from pydantic import BaseModel
from typing import Optional

# === Задание 6.2 ===
class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

# === Задание 8.1 ===
class UserRegister(BaseModel):
    username: str
    password: str

# === Задание 8.2 ===
class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None

class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

class TodoResponse(BaseModel):
    id: int
    title: str
    description: Optional[str] = None
    completed: bool

# === Задание 7.1 ===
class UserRole(BaseModel):
    username: str
    role: str  # admin, user, guest