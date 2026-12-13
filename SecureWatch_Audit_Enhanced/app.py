
from flask import Flask, render_template, request, session, redirect, url_for, flash, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from datetime import datetime, timedelta
import sqlite3, os, json, base64, secrets

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "CHANGE-THIS-DEMO-SECRET-KEY")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "login_monitor.db")
KEY_DIR = os.path.join(BASE, "keys")
os.makedirs(KEY_DIR, exist_ok=True)

# College demonstration accounts. Change these before any deployment.
DEMO_USERS = {
    "admin": ("admin@123", "Administrator"),
    "defence": ("defence@123", "Defence Officer"),
    "substitute": ("substitute@123", "Substitute Officer"),
}
HEAD_OFFICE_LABEL = "Head Office – Demo Location"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def ensure_keys():
    for username in DEMO_USERS:
        private_path = os.path.join(KEY_DIR, username + "_private.pem")
        public_path = os.path.join(KEY_DIR, username + "_public.pem")
        if not os.path.exists(private_path):
            private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            with open(private_path, "wb") as f:
                f.write(private.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()
                ))
            with open(public_path, "wb") as f:
                f.write(private.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo
                ))

def init_db():
    con = db()
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS login_attempts(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
        status TEXT NOT NULL, attempt_time TEXT NOT NULL, ip_address TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL,
        ciphertext TEXT NOT NULL, nonce TEXT NOT NULL, key_admin TEXT NOT NULL,
        key_defence TEXT NOT NULL, key_substitute TEXT NOT NULL,
        sender TEXT NOT NULL, origin_label TEXT NOT NULL, sender_ip TEXT,
        created_at TEXT NOT NULL, opened_by TEXT, opened_at TEXT,
        opened_ip TEXT, opened_location TEXT, expires_at TEXT,
        status TEXT NOT NULL DEFAULT 'UNREAD')""")
    con.execute("""CREATE TABLE IF NOT EXISTS audit_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, event TEXT NOT NULL,
        details TEXT, event_time TEXT NOT NULL, ip_address TEXT, location TEXT)""")
    for username, (password, role) in DEMO_USERS.items():
        existing = con.execute("SELECT username FROM users WHERE username=?", (username,)).fetchone()
        if not existing:
            con.execute("INSERT INTO users VALUES(?,?,?)",
                        (username, generate_password_hash(password), role))
    con.commit()
    con.close()
    ensure_keys()

def log_event(actor, event, details="", ip=None, location="Not provided"):
    con = db()
    con.execute("""INSERT INTO audit_events(actor,event,details,event_time,ip_address,location)
                   VALUES(?,?,?,?,?,?)""",
                (actor or "UNKNOWN", event, details, now(), ip or "Unknown", location or "Not provided"))
    con.commit()
    con.close()

def current_user():
    return session.get("username")

def role():
    return session.get("role")

def require_login():
    if not current_user():
        return redirect(url_for("home"))
    return None

def private_key(username):
    path = os.path.join(KEY_DIR, username + "_private.pem")
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def encrypt_for_all(plaintext):
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), None)
    envelopes = {}
    for username in DEMO_USERS:
        with open(os.path.join(KEY_DIR, username + "_public.pem"), "rb") as f:
            pub = serialization.load_pem_public_key(f.read())
        wrapped = pub.encrypt(aes_key, padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        envelopes[username] = base64.b64encode(wrapped).decode()
    return base64.b64encode(ciphertext).decode(), base64.b64encode(nonce).decode(), envelopes

def purge_expired():
    con = db()
    rows = con.execute("""SELECT id FROM messages
        WHERE status='OPENED' AND expires_at IS NOT NULL AND expires_at <= ?""", (now(),)).fetchall()
    for row in rows:
        con.execute("""UPDATE messages SET ciphertext='', nonce='',
            key_admin='', key_defence='', key_substitute='', status='DESTROYED'
            WHERE id=?""", (row["id"],))
        con.execute("""INSERT INTO audit_events(actor,event,details,event_time,ip_address,location)
            VALUES(?,?,?,?,?,?)""", ("SYSTEM", "MESSAGE_DESTROYED",
            f"Message #{row['id']} expired after opening", now(), "Local server", "System"))
    con.commit()
    con.close()

@app.route("/")
def home():
    if current_user():
        return redirect(url_for("dashboard"))
    return render_template("index.html", message=None, status=None)

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    ip = request.remote_addr or "Unknown"
    con = db()
    user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    ok = bool(user and check_password_hash(user["password_hash"], password))
    con.execute("INSERT INTO login_attempts(username,status,attempt_time,ip_address) VALUES(?,?,?,?)",
                (username or "(empty)", "SUCCESS" if ok else "FAILED", now(), ip))
    con.commit()
    con.close()
    if ok:
        session.clear()
        session.permanent = True
        session["username"] = username
        session["role"] = user["role"]
        log_event(username, "LOGIN_SUCCESS", "Authorized login", ip)
        return redirect(url_for("dashboard"))
    log_event(username or "UNKNOWN", "UNAUTHORIZED_LOGIN", "Invalid username or password", ip)
    return render_template("index.html", message="Invalid credentials. Access attempt recorded.", status="FAILED"), 401

@app.route("/dashboard")
def dashboard():
    guard = require_login()
    if guard: return guard
    purge_expired()
    con = db()
    if current_user() == "admin":
        messages = con.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    else:
        messages = con.execute("SELECT * FROM messages WHERE status!='DESTROYED' ORDER BY id DESC").fetchall()
    counts = {
        "messages": con.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
        "unread": con.execute("SELECT COUNT(*) FROM messages WHERE status='UNREAD'").fetchone()[0],
        "events": con.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
    }
    con.close()
    return render_template("dashboard.html", messages=messages, counts=counts,
                           username=current_user(), role=role())

@app.route("/send", methods=["GET", "POST"])
def send_message():
    guard = require_login()
    if guard: return guard
    if current_user() != "admin":
        log_event(current_user(), "BLOCKED_SEND_ATTEMPT", "Only Admin Officer may send", request.remote_addr)
        abort(403)
    if request.method == "POST":
        subject = request.form.get("subject", "").strip()[:120]
        body = request.form.get("message", "").strip()
        if not subject or not body:
            flash("Enter both a subject and a message.", "error")
            return redirect(url_for("send_message"))
        ciphertext, nonce, envelopes = encrypt_for_all(body)
        con = db()
        cur = con.execute("""INSERT INTO messages(subject,ciphertext,nonce,key_admin,key_defence,
            key_substitute,sender,origin_label,sender_ip,created_at,status)
            VALUES(?,?,?,?,?,?,?,?,?,?, 'UNREAD')""",
            (subject, ciphertext, nonce, envelopes["admin"], envelopes["defence"],
             envelopes["substitute"], "admin", HEAD_OFFICE_LABEL,
             request.remote_addr or "Unknown", now()))
        message_id = cur.lastrowid
        con.commit()
        con.close()
        log_event("admin", "MESSAGE_SENT", f"Message #{message_id}: {subject}", request.remote_addr, HEAD_OFFICE_LABEL)
        flash("Encrypted dispatch sent to the three authorized identities.", "success")
        return redirect(url_for("dashboard"))
    return render_template("send.html", role=role())

@app.route("/message/<int:message_id>/open", methods=["GET", "POST"])
def open_message(message_id):
    guard = require_login()
    if guard: return guard
    purge_expired()
    con = db()
    msg = con.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
    if not msg:
        con.close(); abort(404)
    if msg["status"] == "DESTROYED" or not msg["ciphertext"]:
        con.close()
        flash("This message has already self-destructed.", "error")
        return redirect(url_for("dashboard"))
    user = current_user()
    envelope_field = {"admin":"key_admin", "defence":"key_defence", "substitute":"key_substitute"}[user]
    try:
        wrapped = base64.b64decode(msg[envelope_field])
        aes_key = private_key(user).decrypt(wrapped, padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        plaintext = AESGCM(aes_key).decrypt(base64.b64decode(msg["nonce"]),
                                            base64.b64decode(msg["ciphertext"]), None).decode()
    except Exception:
        con.close()
        log_event(user, "DECRYPTION_FAILURE", f"Message #{message_id}", request.remote_addr)
        abort(403)
    if request.method == "POST":
        location = request.form.get("location", "Location permission not granted")[:180]
        ip = request.remote_addr or "Unknown"
        opened = now()
        if msg["status"] == "UNREAD":
            expiry = (datetime.now().astimezone() + timedelta(seconds=60)).isoformat(timespec="seconds")
            con.execute("""UPDATE messages SET status='OPENED', opened_by=?, opened_at=?,
                opened_ip=?, opened_location=?, expires_at=? WHERE id=? AND status='UNREAD'""",
                (user, opened, ip, location, expiry, message_id))
        else:
            expiry = msg["expires_at"]
        con.commit()
        con.close()
        log_event(user, "MESSAGE_OPENED", f"Message #{message_id}; shared expiry window", ip, location)
        remaining = max(1, int((datetime.fromisoformat(expiry) - datetime.now().astimezone()).total_seconds()))
        return render_template("view_message.html", msg=msg, plaintext=plaintext,
                               expires_at=expiry, remaining_seconds=remaining)
    con.close()
    return render_template("confirm_open.html", msg=msg)

@app.route("/message/<int:message_id>/destroy", methods=["POST"])
def destroy_message(message_id):
    guard = require_login()
    if guard: return guard
    purge_expired()
    return jsonify({"ok": True})

@app.route("/api/notifications")
def notifications():
    guard = require_login()
    if guard: return jsonify({"count": 0})
    con = db()
    count = con.execute("SELECT COUNT(*) FROM messages WHERE status='UNREAD'").fetchone()[0]
    con.close()
    return jsonify({"count": count})

@app.route("/audit")
def audit():
    guard = require_login()
    if guard: return guard
    if current_user() != "admin":
        abort(403)
    con = db()
    events = con.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 500").fetchall()
    attempts = con.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT 300").fetchall()
    access_summary = con.execute("""
        SELECT username,
               SUM(CASE WHEN status='SUCCESS' THEN 1 ELSE 0 END) AS successful_logins,
               SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) AS failed_logins,
               COUNT(*) AS total_attempts,
               MAX(attempt_time) AS last_attempt,
               GROUP_CONCAT(DISTINCT ip_address) AS ip_addresses
        FROM login_attempts GROUP BY username
        ORDER BY failed_logins DESC, total_attempts DESC
    """).fetchall()
    message_access_summary = con.execute("""
        SELECT actor AS username, COUNT(*) AS messages_opened,
               MAX(event_time) AS last_opened,
               GROUP_CONCAT(DISTINCT ip_address) AS ip_addresses
        FROM audit_events WHERE event='MESSAGE_OPENED'
        GROUP BY actor ORDER BY messages_opened DESC
    """).fetchall()
    messages = con.execute("""SELECT id,subject,sender,origin_label,sender_ip,created_at,
        opened_by,opened_at,opened_ip,opened_location,status FROM messages ORDER BY id DESC""").fetchall()
    con.close()
    return render_template("audit.html", events=events, attempts=attempts, messages=messages,
                           access_summary=access_summary, message_access_summary=message_access_summary)

@app.route("/logs")
def logs():
    guard = require_login()
    if guard: return guard
    if current_user() != "admin": abort(403)
    con = db()
    attempts = con.execute("SELECT * FROM login_attempts ORDER BY id DESC").fetchall()
    con.close()
    return render_template("logs.html", attempts=attempts)

@app.route("/logout")
def logout():
    if current_user():
        log_event(current_user(), "LOGOUT", "User signed out", request.remote_addr)
    session.clear()
    return redirect(url_for("home"))

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Access denied. This action is not permitted for your account."), 403

if __name__ == "__main__":
    init_db()
    print("SecureWatch Restricted Messaging is running at http://127.0.0.1:5000")
    app.run(debug=False, host="127.0.0.1", port=5000)
