import sqlite3
from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username VARCHAR(80) UNIQUE NOT NULL,
 email VARCHAR(160) UNIQUE NOT NULL,
 password_hash VARCHAR(255) NOT NULL,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scans (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 source_name VARCHAR(255) NOT NULL,
 findings_count INTEGER NOT NULL DEFAULT 0,
 status VARCHAR(40) NOT NULL,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS encrypted_files (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 original_name VARCHAR(255) NOT NULL,
 stored_name VARCHAR(255) NOT NULL,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
"""

def get_db():
    if "db" not in g:
        # SQLite is the zero-configuration demo database. MySQL can be enabled with DB_TYPE=mysql.
        if current_app.config["DB_TYPE"] == "mysql":
            import mysql.connector
            g.db = mysql.connector.connect(
                host=current_app.config["MYSQL_HOST"],
                port=current_app.config["MYSQL_PORT"],
                user=current_app.config["MYSQL_USER"],
                password=current_app.config["MYSQL_PASSWORD"],
                database=current_app.config["MYSQL_DATABASE"],
                autocommit=True
            )
        else:
            g.db = sqlite3.connect(current_app.config["SQLITE_PATH"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db(app):
    with app.app_context():
        db = get_db()
        if app.config["DB_TYPE"] == "mysql":
            cur = db.cursor()
            statements = [
                """CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(80) UNIQUE NOT NULL,
                email VARCHAR(160) UNIQUE NOT NULL, password_hash VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""",
                """CREATE TABLE IF NOT EXISTS scans (
                id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL,
                source_name VARCHAR(255) NOT NULL, findings_count INT NOT NULL DEFAULT 0,
                status VARCHAR(40) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""",
                """CREATE TABLE IF NOT EXISTS encrypted_files (
                id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL,
                original_name VARCHAR(255) NOT NULL, stored_name VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)"""
            ]
            for sql in statements:
                cur.execute(sql)
            cur.close()
        else:
            db.executescript(SCHEMA)
            db.commit()
