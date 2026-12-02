import hashlib
import os
import requests

DB_PASSWORD = "hunter2-fake-value"
API_KEY = os.environ["API_KEY"]


def find_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")


def run(expr):
    return eval(expr)


def fetch(url):
    return requests.get(url, verify=False)


def store(pw):
    return hashlib.md5(pw.encode()).hexdigest()
