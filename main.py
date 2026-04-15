import os
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasicCredentials
from dotenv import load_dotenv

from database import get_db_connection, init_db
from models import UserRegister, TodoCreate, TodoUpdate, TodoResponse
from auth import (
    hash_password, verify_password, create_jwt_token,
    get_current_user, require_role, verify_docs_auth,
    limiter, _rate_limit_exceeded_handler, security_basic
)
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

load_dotenv()
MODE = os.getenv("MODE", "DEV")

# Инициализация БД при старте
init_db()
from auth import create_admin_user_if_not_exists

create_admin_user_if_not_exists()  # Создаём admin пользователя для тестов

# === FastAPI приложение ===
app = FastAPI(title="My API", docs_url=None, redoc_url=None, openapi_url=None)

# === Rate limiting middleware ===
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

# ==================== КОРНЕВОЙ ЭНДПОИНТ ====================
@app.get("/")
async def root():
    return JSONResponse(
        status_code=200,
        content={
            "message": "API Server is running",
            "mode": MODE,
            "endpoints": [
                "POST /register - Register new user",
                "POST /login - Login and get JWT token",
                "GET /protected_resource - Protected resource (requires user role)",
                "GET /admin_only - Admin only endpoint",
                "GET /user_only - User only endpoint",
                "GET /guest_only - Guest only endpoint",
                "POST /todos - Create todo",
                "GET /todos/{id} - Get todo by ID",
                "PUT /todos/{id} - Update todo",
                "DELETE /todos/{id} - Delete todo",
                "GET /docs - API documentation (DEV mode only, requires basic auth)"
            ]
        }
    )

# === Режим PROD: документация полностью отключена ===
if MODE == "PROD":
    @app.get("/docs", include_in_schema=False)
    @app.get("/openapi.json", include_in_schema=False)
    @app.get("/redoc", include_in_schema=False)
    async def not_found():
        raise HTTPException(status_code=404, detail="Not Found")

# === Режим DEV: защищённая документация ===
elif MODE == "DEV":
    from fastapi.openapi.docs import get_swagger_ui_html
    from fastapi.openapi.utils import get_openapi

    @app.get("/docs", include_in_schema=False)
    async def custom_swagger_ui_html(auth: str = Depends(verify_docs_auth)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    async def get_open_api_endpoint(auth: str = Depends(verify_docs_auth)):
        return get_openapi(title="My API", version="1.0", routes=app.routes)

    # redoc скрыт
    @app.get("/redoc", include_in_schema=False)
    async def not_found():
        raise HTTPException(status_code=404, detail="Not Found")

else:
    raise ValueError("MODE must be DEV or PROD")

# ==================== ЗАДАНИЕ 6.2, 6.5: Регистрация ====================
@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")  # rate limit для регистрации
async def register(user: UserRegister, request: Request):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        # Проверка существования пользователя
        cursor.execute("SELECT username FROM users WHERE username = ?", (user.username,))
        if cursor.fetchone():
            raise HTTPException(status_code=409, detail="User already exists")
        # Хеширование пароля
        hashed_pw = hash_password(user.password)
        cursor.execute(
            "INSERT INTO users (username, hashed_password, role) VALUES (?, ?, ?)",
            (user.username, hashed_pw, "user")
        )
        conn.commit()
    return {"message": "New user created"}

# ==================== ЗАДАНИЕ 6.4, 6.5: Логин (JWT) ====================
@app.post("/login")
@limiter.limit("5/minute")
async def login(user: UserRegister, request: Request):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, hashed_password, role FROM users WHERE username = ?", (user.username,))
        db_user = cursor.fetchone()
        if not db_user:
            raise HTTPException(status_code=404, detail="User not found")
        if not verify_password(user.password, db_user["hashed_password"]):
            raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_jwt_token(user.username)
    return {"access_token": token, "token_type": "bearer"}

# ==================== ЗАДАНИЕ 6.4, 7.1: Защищённый ресурс ====================
@app.get("/protected_resource")
async def protected_resource(username: str = Depends(require_role("user"))):
    return {"message": f"Access granted for {username}"}

# ==================== ЗАДАНИЕ 7.1: Ролевые эндпоинты ====================
@app.get("/admin_only")
async def admin_resource(username: str = Depends(require_role("admin"))):
    return {"message": f"Welcome admin {username}, you have full CRUD access"}

@app.get("/user_only")
async def user_resource(username: str = Depends(require_role("user"))):
    return {"message": f"Hello user {username}, you can read and update resources"}

@app.get("/guest_only")
async def guest_resource(username: str = Depends(require_role("guest"))):
    return {"message": f"Hi guest {username}, you have read-only access"}

# ==================== ЗАДАНИЕ 8.2: CRUD для Todo ====================
@app.post("/todos", status_code=201, response_model=TodoResponse)
async def create_todo(todo: TodoCreate, username: str = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
            (todo.title, todo.description, False)
        )
        conn.commit()
        todo_id = cursor.lastrowid
        cursor.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        if row:
            return TodoResponse(**row)
        raise HTTPException(status_code=500, detail="Failed to create todo")

@app.get("/todos/{todo_id}", response_model=TodoResponse)
async def get_todo(todo_id: int, username: str = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Todo not found")
        return TodoResponse(**row)

@app.get("/todos/", response_model=list[TodoResponse])
async def get_all_todos(username: str = Depends(get_current_user)):
    """Получить все todo (дополнительный эндпоинт)"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, title, description, completed FROM todos")
        rows = cursor.fetchall()
        return [TodoResponse(**row) for row in rows]

@app.put("/todos/{todo_id}", response_model=TodoResponse)
async def update_todo(todo_id: int, todo: TodoUpdate, username: str = Depends(require_role("user"))):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM todos WHERE id = ?", (todo_id,))
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")
        new_title = todo.title if todo.title is not None else existing["title"]
        new_desc = todo.description if todo.description is not None else existing["description"]
        new_completed = todo.completed if todo.completed is not None else existing["completed"]
        cursor.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (new_title, new_desc, new_completed, todo_id)
        )
        conn.commit()
        cursor.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        if row:
            return TodoResponse(**row)
        raise HTTPException(status_code=500, detail="Failed to update todo")

@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int, username: str = Depends(require_role("admin"))):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Todo not found")
        conn.commit()
    return {"message": "Todo deleted successfully"}