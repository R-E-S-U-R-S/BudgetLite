"""Create the first BudgetLite administrator or promote an existing account."""
import argparse
import getpass
import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from app import DB_PATH, MAX_USERS, password_hash, init_db


def main():
    parser = argparse.ArgumentParser(description="Создать администратора BudgetLite")
    parser.add_argument("email", help="Email администратора")
    parser.add_argument("--name", default="Администратор", help="Отображаемое имя")
    args = parser.parse_args()
    email = args.email.strip().lower()
    if "@" not in email or len(email) > 254:
        parser.error("Укажите корректный email")
    password = getpass.getpass("Новый пароль (минимум 10 символов): ")
    confirm = getpass.getpass("Повторите пароль: ")
    if password != confirm:
        parser.error("Пароли не совпадают")
    if len(password) < 10 or len(password) > 128:
        parser.error("Пароль должен содержать от 10 до 128 символов")
    init_db()
    con = sqlite3.connect(DB_PATH)
    try:
        row = con.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
        if row:
            con.execute("UPDATE users SET role='admin',is_active=1,password_hash=? WHERE id=?", (password_hash(password), row[0]))
            print(f"Пользователь {email} повышен до администратора, пароль обновлён.")
        else:
            count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count >= MAX_USERS:
                raise SystemExit("Достигнут лимит пользователей. Сначала удалите лишний аккаунт через админ-панель.")
            cur = con.execute("INSERT INTO users(email,display_name,password_hash,role,is_active,created_at) VALUES(?,?,?,'admin',1,?)",
                              (email, args.name.strip() or "Администратор", password_hash(password), datetime.now(timezone.utc).isoformat()))
            uid = cur.lastrowid
            import json
            defaults = {"transactions": [], "goals": [], "categories": [
                {"name":"Продукты","type":"expense","builtin":True}, {"name":"Жильё","type":"expense","builtin":True},
                {"name":"Транспорт","type":"expense","builtin":True}, {"name":"Развлечения","type":"expense","builtin":True},
                {"name":"Здоровье","type":"expense","builtin":True}, {"name":"Подарки","type":"expense","builtin":True},
                {"name":"Другое","type":"expense","builtin":True}, {"name":"Зарплата","type":"income","builtin":True},
                {"name":"Подарки","type":"income","builtin":True}, {"name":"Прочие доходы","type":"income","builtin":True}]}
            con.execute("INSERT INTO user_state(user_id,payload,updated_at) VALUES(?,?,?)", (uid,json.dumps(defaults,ensure_ascii=False),datetime.now(timezone.utc).isoformat()))
            print(f"Создан администратор {email} (ID {uid}).")
        con.commit()
        print(f"База данных: {DB_PATH}")
    finally:
        con.close()

if __name__ == "__main__":
    main()
