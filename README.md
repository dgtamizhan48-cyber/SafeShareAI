# SafeShare AI

A Flask-based college project prototype for sensitive-data pattern detection, text masking and encrypted file storage.

## Features
- Registration and login with hashed passwords
- Dashboard with scan and encrypted-file statistics
- Text scanning for email, Indian mobile-number patterns, Aadhaar-like numbers, PAN-like numbers, card-like number strings and sensitive keywords
- Redaction of detected text
- File encryption using Fernet (authenticated symmetric encryption)
- Per-user encrypted-file listing and decrypted download
- SQLite works immediately; optional MySQL configuration is included

> Detection is rule-based pattern matching, not a trained machine-learning model. Findings are potential matches and should be reviewed. This prototype is for academic demonstration, not a certified production security product.

## Run on Windows
1. Install Python 3.10 or newer.
2. Extract the ZIP and open the `SafeShareAI` folder in VS Code.
3. Open Terminal and run:

```powershell
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

4. Open `http://127.0.0.1:5000` in your browser.
5. Register an account and test the scanner and file encryption.

## MySQL setup (optional)
Create the database in MySQL:

```sql
CREATE DATABASE safeshare_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

Set environment variables before starting Flask (PowerShell example):

```powershell
$env:DB_TYPE="mysql"
$env:MYSQL_HOST="localhost"
$env:MYSQL_PORT="3306"
$env:MYSQL_USER="root"
$env:MYSQL_PASSWORD="YOUR_PASSWORD"
$env:MYSQL_DATABASE="safeshare_ai"
python run.py
```

Tables are created automatically at startup. SQLite is the default for a quick first run.

## Local network access
The server binds to `0.0.0.0:5000`. To find your computer's LAN IPv4 address in Windows, run:

```powershell
ipconfig
```

Use the IPv4 address shown under your active Wi-Fi adapter, for example `http://192.168.1.5:5000` (replace with your actual address). Other devices on the same Wi-Fi may be able to access it if Windows Firewall allows Python on private networks.

`127.0.0.1` is loopback and works only on the same computer. A LAN IP is not a public hosting URL.

## Hosting checklist
- Use a production WSGI server (e.g. Waitress on Windows or Gunicorn on Linux); do not use Flask debug server in production.
- Set a strong random `SECRET_KEY`.
- Set a persistent `FERNET_KEY` and keep it secret. Never regenerate it after encrypting files, or old files cannot be decrypted.
- Use persistent storage for `encrypted_files` and the database.
- Configure HTTPS and production database credentials.
- Do not commit `.env`, `secret.key`, database files, or encrypted user uploads to a public Git repository.
