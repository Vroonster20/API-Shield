"""
Separate, minimal DB for the fake target app -- intentionally
not shared with the gateway's db/database.py. Keeps the target fully
independent, as a real protected app would be.
"""
import sqlite3
from contextlib import contextmanager
import csv
import bcrypt
import datetime


@contextmanager
def get_target_db():
    conn = sqlite3.connect("./target/target_db.db")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def create_target_tables():
    with get_target_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            username TEXT UNIQUE NOT NULL,
                            password TEXT NOT NULL,
                            customer_id INTEGER UNIQUE NOT NULL
                        )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "customer_id" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN customer_id INTEGER")
        columns = (
            "Customer ID",
            "Customer Status",
            "Date Order was placed",
            "Order ID",
            "Product ID",
            "Quantity Ordered",
            "Total Retail Price for This Order",
        )

        conn.execute("DROP TABLE IF EXISTS orders")
        conn.execute("""
            CREATE TABLE orders (
                "Customer ID" INTEGER,
                "Customer Status" TEXT,
                "Date Order was placed" TEXT,
                "Order ID" INTEGER,
                "Product ID" INTEGER,
                "Quantity Ordered" INTEGER,
                "Total Retail Price for This Order" REAL
            )
        """)

        with open(
            "./target/source_files/orders.csv",
            newline="",
            encoding="utf-8-sig",
        ) as source:
            conn.executemany(
                "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    tuple(row[column] or None for column in columns)
                    for row in csv.DictReader(source)
                ),
            )

        conn.execute("""
            CREATE TABLE IF NOT EXISTS webhooks (
                            event_id INTEGER PRIMARY KEY,
                            recieved_at TIMESTAMP
                        )
        """)
    
def fill_user_table():
    with get_target_db() as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        has_customer_id = "customer_id" in columns
        test_user = "johnsmith"
        test_pass = b'$2b$12$.t3J/Xbu82Oyzde/5v/xGuUjvSIfw97Xz3pQnSvY1zm0RtFTfiQ4O'
        if has_customer_id:
            conn.execute(
                "INSERT OR IGNORE INTO users (username,password,customer_id) VALUES (?,?,?)",
                (test_user, test_pass, 1001),
            )
        for i in range(1,10):
            fake_user = f"user{i}"
            gen_pass = f"password{i}"
            salt = bcrypt.gensalt()
            enc_pass = str.encode(gen_pass)
            fake_pass = bcrypt.hashpw(enc_pass,salt)
            if has_customer_id:
                user_data = (fake_user,fake_pass,1100+i)
                conn.execute("INSERT OR IGNORE INTO users (username,password,customer_id) VALUES (?,?,?)", user_data)
            else:
                conn.execute("INSERT OR IGNORE INTO users (username,password) VALUES (?,?)", (fake_user, fake_pass))
            conn.commit()

def addwebhook(event_id, recieved: datetime.datetime):
    with get_target_db() as conn:
        conn.execute(
            "INSERT INTO webhooks (event_id, recieved_at) VALUES (?, ?)",
            (event_id, recieved.isoformat(timespec="microseconds")),
        )

def check_username(username:str|None):
    if username is None:
        return None
    with get_target_db() as conn:
        user=conn.execute("SELECT username FROM users WHERE username = ?",(username,)).fetchone()
    return user["username"] if user is not None else None

def retrieve_password(username:str):
    with get_target_db() as conn:
        passwd = conn.execute("SELECT password FROM users WHERE username = ?",(username,)).fetchone()
    return passwd["password"] if passwd is not None else None


# tests to make sure tables are set up correctly
def test_orders_table():
    with get_target_db() as conn:
        rows = conn.execute('SELECT "Customer ID" FROM orders WHERE "Customer Status"=="Silver"')
        for row in rows:
            print(row)