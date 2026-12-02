from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, ConfigDict

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("BUDGETLITE_DB", BASE_DIR / "data" / "budgetlite.sqlite3"))
COOKIE_NAME = "budgetlite_session"
SESSION_DAYS = int(os.getenv("SESSION_DAYS", "7"))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
MAX_USERS = 5
REGISTRATION_ENABLED = os.getenv("REGISTRATION_ENABLED", "false").lower() == "true"
MAX_STATE_BYTES = 2_000_000
PASSWORD_MIN = 10
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="BudgetLite API", version="1.0.0", docs_url=None, redoc_url=None)

ALLOWED_HOSTS = [x.strip() for x in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",") if x.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

@app.middleware("http")
async def security_headers_and_origin_check(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin:
            expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
            forwarded_proto = request.headers.get("x-forwarded-proto")
            if forwarded_proto:
                expected = f"{forwarded_proto}://{request.headers.get('host', '')}"
            if origin.rstrip("/") != expected.rstrip("/"):
                return Response("Недопустимый источник запроса", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA busy_timeout = 15000")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
        """)
        # Safe schema migration for databases created by the earlier MVP.
        cols = {r[1] for r in con.execute("PRAGMA table_info(users)").fetchall()}
        if "role" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        if "is_active" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS user_state (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            payload TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """)

@app.on_event("startup")
def startup():
    init_db()

class RegisterBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN, max_length=128)
    name: str = Field(min_length=1, max_length=60)

class LoginBody(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

class StateBody(BaseModel):
    transactions: list[dict[str, Any]] = Field(default_factory=list)
    goals: list[dict[str, Any]] = Field(default_factory=list)
    categories: list[dict[str, Any]] = Field(default_factory=list)

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, dklen=64, maxmem=128 * 1024 * 1024)
    return "scrypt$32768$8$1$" + salt.hex() + "$" + derived.hex()

def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                n=int(n), r=int(r), p=int(p), dklen=len(bytes.fromhex(digest_hex)), maxmem=128 * 1024 * 1024)
        return hmac.compare_digest(actual.hex(), digest_hex)
    except (ValueError, TypeError):
        return False

def issue_session(response: Response, user_id: int):
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)
    with db() as con:
        con.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso(),))
        con.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
                    (token_hash, user_id, expires.isoformat(), now_iso()))
    response.set_cookie(COOKIE_NAME, raw, httponly=True, secure=COOKIE_SECURE,
                        samesite="lax", max_age=SESSION_DAYS * 86400,
                        path="/")

def current_user(request: Request):
    raw = request.cookies.get(COOKIE_NAME)
    if not raw:
        raise HTTPException(status_code=401, detail="Требуется войти в аккаунт")
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    with db() as con:
        row = con.execute("""SELECT users.id, users.email, users.display_name, users.role
            FROM sessions JOIN users ON users.id=sessions.user_id
            WHERE sessions.token_hash=? AND sessions.expires_at>? AND users.is_active=1""",
            (token_hash, now_iso())).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Сессия истекла. Войдите снова.")
    return {"id": row["id"], "email": row["email"], "name": row["display_name"], "role": row["role"]}

def validate_state(payload: dict):
    # Bound request size and basic schema to avoid accidental abuse/corrupt data.
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_STATE_BYTES:
        raise HTTPException(413, "Слишком большой объём данных")
    if len(payload.get("transactions", [])) > 20000 or len(payload.get("goals", [])) > 1000 or len(payload.get("categories", [])) > 500:
        raise HTTPException(400, "Превышено допустимое количество записей")
    for tx in payload.get("transactions", []):
        try:
            amount = float(tx.get("amount", 0))
        except (TypeError, ValueError):
            raise HTTPException(400, "Некорректная сумма операции")
        if amount <= 0 or amount > 1_000_000_000_000:
            raise HTTPException(400, "Сумма операции вне допустимого диапазона")
        if tx.get("type") not in ("income", "expense"):
            raise HTTPException(400, "Некорректный тип операции")
        if tx.get("repeat") not in ("monthly", "once"):
            raise HTTPException(400, "Некорректная периодичность операции")
        if not isinstance(tx.get("date"), str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", tx["date"]):
            raise HTTPException(400, "Некорректная дата операции")
    for category in payload.get("categories", []):
        if category.get("type") not in ("income", "expense") or not isinstance(category.get("name"), str) or not category["name"].strip() or len(category["name"]) > 60:
            raise HTTPException(400, "Некорректная категория")
    for goal in payload.get("goals", []):
        try:
            target, saved = float(goal.get("target", 0)), float(goal.get("saved", 0))
        except (TypeError, ValueError):
            raise HTTPException(400, "Некорректная цель")
        if target <= 0 or saved < 0 or target > 1_000_000_000_000:
            raise HTTPException(400, "Сумма цели вне допустимого диапазона")
    return encoded

class AdminPasswordBody(BaseModel):
    password: str = Field(min_length=PASSWORD_MIN, max_length=128)


class AdminCreateUserBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: EmailStr
    name: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=PASSWORD_MIN, max_length=128)
    role: str = Field(default="user", pattern="^(user|admin)$")


def require_admin(request: Request):
    user = current_user(request)
    if user["role"] != "admin":
        raise HTTPException(403, detail="Недостаточно прав")
    return user


@app.get("/api/admin/users")
def admin_users(request: Request):
    require_admin(request)
    with db() as con:
        rows = con.execute("SELECT id,email,display_name,role,is_active,created_at FROM users ORDER BY id").fetchall()
    return {"users": [dict(r) for r in rows], "max_users": MAX_USERS}


@app.post("/api/admin/users")
def admin_create_user(body: AdminCreateUserBody, request: Request):
    require_admin(request)
    email, name = str(body.email).lower(), body.name.strip()
    if not name:
        raise HTTPException(400, "Укажите имя")
    with db() as con:
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= MAX_USERS:
            raise HTTPException(403, "Достигнут лимит в 5 пользователей")
        try:
            cur = con.execute("INSERT INTO users(email,display_name,password_hash,role,is_active,created_at) VALUES(?,?,?,?,1,?)",
                              (email, name, password_hash(body.password), body.role, now_iso()))
            uid = cur.lastrowid
            initial = {"transactions": [], "goals": [], "categories": [
                {"name":"Продукты","type":"expense","builtin":True}, {"name":"Жильё","type":"expense","builtin":True},
                {"name":"Транспорт","type":"expense","builtin":True}, {"name":"Развлечения","type":"expense","builtin":True},
                {"name":"Здоровье","type":"expense","builtin":True}, {"name":"Подарки","type":"expense","builtin":True},
                {"name":"Другое","type":"expense","builtin":True}, {"name":"Зарплата","type":"income","builtin":True},
                {"name":"Подарки","type":"income","builtin":True}, {"name":"Прочие доходы","type":"income","builtin":True}]}
            con.execute("INSERT INTO user_state(user_id,payload,updated_at) VALUES(?,?,?)", (uid,json.dumps(initial,ensure_ascii=False),now_iso()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Аккаунт с такой почтой уже существует")
    return {"ok": True, "id": uid}


@app.patch("/api/admin/users/{user_id}/active")
def admin_set_active(user_id: int, request: Request):
    admin = require_admin(request)
    with db() as con:
        target = con.execute("SELECT id,role,is_active FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Пользователь не найден")
        if user_id == admin["id"]:
            raise HTTPException(400, "Нельзя заблокировать собственный аккаунт")
        if target["role"] == "admin":
            admins = con.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1").fetchone()[0]
            if target["is_active"] and admins <= 1:
                raise HTTPException(400, "Нельзя отключить последнего активного администратора")
        new_value = 0 if target["is_active"] else 1
        con.execute("UPDATE users SET is_active=? WHERE id=?", (new_value,user_id))
        if not new_value:
            con.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return {"ok": True, "is_active": bool(new_value)}


@app.put("/api/admin/users/{user_id}/password")
def admin_reset_password(user_id: int, body: AdminPasswordBody, request: Request):
    require_admin(request)
    with db() as con:
        target = con.execute("SELECT id FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Пользователь не найден")
        con.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash(body.password), user_id))
        # Revoke every active session for the account after a password reset.
        con.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return {"ok": True}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    admin = require_admin(request)
    if user_id == admin["id"]:
        raise HTTPException(400, "Нельзя удалить собственный аккаунт")
    with db() as con:
        target = con.execute("SELECT id,role FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Пользователь не найден")
        if target["role"] == "admin":
            admins = con.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
            if admins <= 1:
                raise HTTPException(400, "Нельзя удалить последнего администратора")
        con.execute("DELETE FROM users WHERE id=?", (user_id,))
    return {"ok": True}


@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.post("/api/auth/register")
def register(body: RegisterBody, response: Response):
    if not REGISTRATION_ENABLED:
        raise HTTPException(403, detail="Самостоятельная регистрация отключена. Обратитесь к администратору.")
    email = str(body.email).lower()
    name = body.name.strip()
    if len(name) < 1:
        raise HTTPException(400, "Укажите имя")
    with db() as con:
        count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count >= MAX_USERS:
            raise HTTPException(403, detail="Достигнут лимит в 5 пользователей. Обратитесь к владельцу сервера.")
        try:
            cur = con.execute("INSERT INTO users(email,display_name,password_hash,created_at) VALUES(?,?,?,?)",
                              (email, name, password_hash(body.password), now_iso()))
            user_id = cur.lastrowid
            initial = {"transactions": [], "goals": [], "categories": [
                {"name": "Продукты", "type": "expense", "builtin": True},
                {"name": "Жильё", "type": "expense", "builtin": True},
                {"name": "Транспорт", "type": "expense", "builtin": True},
                {"name": "Развлечения", "type": "expense", "builtin": True},
                {"name": "Здоровье", "type": "expense", "builtin": True},
                {"name": "Подарки", "type": "expense", "builtin": True},
                {"name": "Другое", "type": "expense", "builtin": True},
                {"name": "Зарплата", "type": "income", "builtin": True},
                {"name": "Подарки", "type": "income", "builtin": True},
                {"name": "Прочие доходы", "type": "income", "builtin": True}]}
            con.execute("INSERT INTO user_state(user_id,payload,updated_at) VALUES(?,?,?)",
                        (user_id, json.dumps(initial, ensure_ascii=False), now_iso()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, detail="Аккаунт с такой почтой уже существует")
    issue_session(response, user_id)
    return {"user": {"id": user_id, "email": email, "name": name, "role": "user"}}

@app.post("/api/auth/login")
def login(body: LoginBody, response: Response):
    email = str(body.email).lower()
    with db() as con:
        row = con.execute("SELECT id,email,display_name,password_hash,role,is_active FROM users WHERE email=? COLLATE NOCASE",
                          (email,)).fetchone()
    # Constant-ish response for unknown email; avoid account enumeration detail.
    if not row or not row["is_active"] or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(401, detail="Неверная почта или пароль")
    issue_session(response, row["id"])
    return {"user": {"id": row["id"], "email": row["email"], "name": row["display_name"], "role": row["role"]}}

@app.get("/api/auth/me")
def me(request: Request):
    return {"user": current_user(request)}

@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    raw = request.cookies.get(COOKIE_NAME)
    if raw:
        with db() as con:
            con.execute("DELETE FROM sessions WHERE token_hash=?",
                        (hashlib.sha256(raw.encode()).hexdigest(),))
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, secure=COOKIE_SECURE, samesite="lax")
    return {"ok": True}

@app.get("/api/state")
def get_state(request: Request):
    user = current_user(request)
    with db() as con:
        row = con.execute("SELECT payload FROM user_state WHERE user_id=?", (user["id"],)).fetchone()
    if not row:
        return {"transactions": [], "goals": [], "categories": []}
    return json.loads(row["payload"])

@app.put("/api/state")
def put_state(body: StateBody, request: Request):
    user = current_user(request)
    payload = body.model_dump()
    encoded = validate_state(payload)
    with db() as con:
        con.execute("""INSERT INTO user_state(user_id,payload,updated_at) VALUES(?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at""",
            (user["id"], encoded, now_iso()))
    return {"ok": True, "updated_at": now_iso()}

@app.get("/")
def index():
    return FileResponse(BASE_DIR / "index.html")

# Only static assets are exposed. SQLite database and backups remain outside the web root.
app.mount("/assets", StaticFiles(directory=BASE_DIR / "assets", check_dir=False), name="assets")
