import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret-key-before-hosting")
    DATABASE_URL = os.environ.get("DATABASE_URL", "")
    DB_TYPE = os.environ.get("DB_TYPE", "sqlite").lower()
    SQLITE_PATH = os.environ.get("SQLITE_PATH", str(BASE_DIR / "safeshare.db"))
    MYSQL_HOST = os.environ.get("MYSQL_HOST", "localhost")
    MYSQL_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
    MYSQL_USER = os.environ.get("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.environ.get("MYSQL_DATABASE", "safeshare_ai")
    UPLOAD_FOLDER = str(BASE_DIR / "uploads")
    ENCRYPTED_FOLDER = str(BASE_DIR / "encrypted_files")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
