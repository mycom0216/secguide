import hashlib
import os
import requests

DB_PASSWORD = os.environ["DB_PASSWORD"]


def find_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))


def fetch(url):
    return requests.get(url, timeout=5)


def store(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600000)
