"""SQLite helpers, password hashing and database setup."""
import hashlib, hmac, os, sqlite3
from contextlib import closing
from datetime import datetime

import pandas as pd

from app import DB, SCHEMA

def _con():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def q(sql, args=(), one=False):
    with closing(_con()) as c:
        rows = c.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows

def run(sql, args=()):
    with closing(_con()) as c:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid

def df(sql, args=()):
    with closing(_con()) as c:
        return pd.read_sql_query(sql, c, params=args)

def hash_pw(p, salt=None):
    salt = salt or os.urandom(16).hex()
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"

def check_pw(p, stored):
    salt, _ = stored.split("$")
    return hmac.compare_digest(hash_pw(p, salt), stored)

def init_db():
    with closing(_con()) as c:
        c.executescript(SCHEMA)
        c.commit()
    if not q("SELECT 1 FROM users LIMIT 1"):
        run("INSERT INTO users(username,full_name,password,role,created) VALUES(?,?,?,?,?)",
            ("admin", "Administrator", hash_pw("Admin@123"), "admin", datetime.now().isoformat()))

