import os, uuid
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_from_directory, abort,jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet, InvalidToken
from config import Config
from database import get_db, close_db, init_db
from ai_engine.detection import scan_text, mask_text, detect_scam

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["ENCRYPTED_FOLDER"], exist_ok=True)
    app.teardown_appcontext(close_db)
    init_db(app)

    key_path = os.path.join(app.root_path, "secret.key")
    key = os.environ.get("FERNET_KEY")
    if not key:
        if os.path.exists(key_path):
            with open(key_path, "rb") as f: key = f.read()
        else:
            key = Fernet.generate_key()
            with open(key_path, "wb") as f: f.write(key)
    app.extensions["fernet"] = Fernet(key)

    def query(sql, params=(), one=False):
        db = get_db()
        if app.config["DB_TYPE"] == "mysql":
            cur = db.cursor(dictionary=True)
            cur.execute(sql.replace("?", "%s"), params)
            result = cur.fetchone() if one else cur.fetchall()
            cur.close()
            return result
        cur = db.execute(sql, params)
        return cur.fetchone() if one else cur.fetchall()

    def execute(sql, params=()):
        db = get_db()
        if app.config["DB_TYPE"] == "mysql":
            cur = db.cursor()
            cur.execute(sql.replace("?", "%s"), params)
            last_id = cur.lastrowid
            cur.close()
            return last_id
        cur = db.execute(sql, params)
        db.commit()
        return cur.lastrowid

    def login_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            return fn(*args, **kwargs)
        return wrapped

    @app.context_processor
    def inject_user():
        return {"current_username": session.get("username")}

    @app.route("/")
    def home():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return render_template("home.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(username) < 3 or len(password) < 8 or "@" not in email:
                flash("Use a username (3+ chars), valid email and password (8+ chars).", "danger")
                return render_template("register.html")
            try:
                execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                        (username, email, generate_password_hash(password)))
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except Exception:
                flash("Username or email already exists.", "danger")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            identity = request.form.get("identity", "").strip()
            user = query("SELECT * FROM users WHERE username=? OR email=?", (identity, identity.lower()), one=True)
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                return redirect(url_for("dashboard"))
            flash("Invalid login details.", "danger")
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("home"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        uid = session["user_id"]
        scans = query("SELECT * FROM scans WHERE user_id=? ORDER BY created_at DESC LIMIT 8", (uid,))
        total = query("SELECT COUNT(*) AS n FROM scans WHERE user_id=?", (uid,), one=True)["n"]
        safe = query("SELECT COUNT(*) AS n FROM scans WHERE user_id=? AND findings_count=0", (uid,), one=True)["n"]
        encrypted = query("SELECT COUNT(*) AS n FROM encrypted_files WHERE user_id=?", (uid,), one=True)["n"]
        return render_template("dashboard.html", scans=scans, stats={"total": total, "safe": safe, "encrypted": encrypted})

    @app.route("/scan", methods=["GET", "POST"])
    @login_required
    def scan():
        result = None
        original = ""
        if request.method == "POST":
            original = request.form.get("text", "")
            if not original.strip():
                flash("Enter some text to scan.", "warning")
            elif len(original) > 100000:
                flash("Text is too long. Maximum 100,000 characters.", "danger")
            else:
                findings = scan_text(original)
                result = {"findings": findings, "masked": mask_text(original, findings), "count": len(findings)}
                execute("INSERT INTO scans(user_id,source_name,findings_count,status) VALUES(?,?,?,?)",
                        (session["user_id"], "Text scan", len(findings), "Suspicious" if findings else "Safe"))
        return render_template("scan.html", result=result, original=original)

    @app.route("/encrypt", methods=["GET", "POST"])
    @login_required
    def encrypt():
        if request.method == "POST":
            file = request.files.get("file")
            if not file or not file.filename:
                flash("Choose a file first.", "warning")
                return redirect(url_for("encrypt"))
            original = secure_filename(file.filename)
            if not original:
                flash("Invalid filename.", "danger")
                return redirect(url_for("encrypt"))
            raw = file.read(app.config["MAX_CONTENT_LENGTH"] + 1)
            if len(raw) > app.config["MAX_CONTENT_LENGTH"]:
                flash("File exceeds the 16 MB limit.", "danger")
                return redirect(url_for("encrypt"))
            stored = f"{uuid.uuid4().hex}.enc"
            encrypted = app.extensions["fernet"].encrypt(raw)
            with open(os.path.join(app.config["ENCRYPTED_FOLDER"], stored), "wb") as f:
                f.write(encrypted)
            execute("INSERT INTO encrypted_files(user_id,original_name,stored_name) VALUES(?,?,?)",
                    (session["user_id"], original, stored))
            flash("File encrypted and stored securely.", "success")
            return redirect(url_for("files"))
        return render_template("encrypt.html")

    @app.route("/files")
    @login_required
    def files():
        rows = query("SELECT * FROM encrypted_files WHERE user_id=? ORDER BY created_at DESC", (session["user_id"],))
        return render_template("files.html", files=rows)

    @app.route("/download/<int:file_id>")
    @login_required
    def download(file_id):
        row = query("SELECT * FROM encrypted_files WHERE id=? AND user_id=?", (file_id, session["user_id"]), one=True)
        if not row: abort(404)
        path = os.path.join(app.config["ENCRYPTED_FOLDER"], row["stored_name"])
        if not os.path.isfile(path): abort(404)
        with open(path, "rb") as f: encrypted = f.read()
        try:
            data = app.extensions["fernet"].decrypt(encrypted)
        except InvalidToken:
            abort(400, "Unable to decrypt this file. Check that the original encryption key is available.")
        from flask import Response
        return Response(data, mimetype="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{row["original_name"]}"'})

    @app.errorhandler(413)
    def too_large(_error):
        flash("File too large. Maximum size is 16 MB.", "danger")
        return redirect(url_for("encrypt"))
    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        data = request.get_json(silent=True) or {}
        message = data.get("message", "")

        if not isinstance(message, str) or not message.strip():
            return jsonify({"error": "Message is required"}), 400

        if len(message) > 10000:
            return jsonify({"error": "Message is too long"}), 400

        scam_result = detect_scam(message)
        sensitive = scan_text(message)

        return jsonify({
            "scam": scam_result,
            "sensitive_count": len(sensitive),
            "masked_message": mask_text(message, sensitive)
        })
    return app
