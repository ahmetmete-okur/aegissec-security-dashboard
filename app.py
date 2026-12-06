from cs50 import SQL
from flask import Flask, flash, redirect, render_template, request, session
from flask_session import Session
from werkzeug.security import check_password_hash, generate_password_hash

from helpers import analyze_logs, analyze_password, generate_hashes, login_required

app = Flask(__name__)

app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

db = SQL("sqlite:///aegis.db")


@app.after_request
def after_request(response):
    """Ensure responses aren't cached"""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/")
@login_required
def index():
    """Dashboard showing audit history and summary metrics"""
    user_id = session["user_id"]
    audits = db.execute(
        "SELECT id, tool_name, input_summary, result_summary, risk_level, timestamp FROM audits WHERE user_id = ? ORDER BY timestamp DESC",
        user_id
    )

    total_scans = len(audits)
    high_risk = sum(1 for a in audits if a["risk_level"] == "High")
    medium_risk = sum(1 for a in audits if a["risk_level"] == "Medium")
    low_risk = sum(1 for a in audits if a["risk_level"] == "Low")

    return render_template(
        "index.html",
        audits=audits,
        total_scans=total_scans,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk
    )


@app.route("/delete/<int:audit_id>", methods=["POST"])
@login_required
def delete_audit(audit_id):
    """Delete a specific audit record belonging to the current user"""
    db.execute("DELETE FROM audits WHERE id = ? AND user_id = ?", audit_id, session["user_id"])
    flash("Audit record deleted.")
    return redirect("/")


@app.route("/password", methods=["GET", "POST"])
@login_required
def password_tool():
    """Password Strength & Entropy Analyzer"""
    result = None
    if request.method == "POST":
        pwd = request.form.get("password", "")
        if not pwd:
            flash("Please enter a password to analyze.")
            return redirect("/password")

        result = analyze_password(pwd)
        # Güvenlik gereği parolanın kendisi yerine yalnızca uzunluğu veritabanına kaydedilir
        input_summary = f"Password (length: {result['length']} chars)"
        result_summary = f"{result['rating']} ({result['entropy']} bits, est. crack: {result['crack_time']})"

        db.execute(
            "INSERT INTO audits (user_id, tool_name, input_summary, result_summary, risk_level) VALUES (?, ?, ?, ?, ?)",
            session["user_id"], "Password Analyzer", input_summary, result_summary, result["risk"]
        )

    return render_template("password.html", result=result)


@app.route("/hash", methods=["GET", "POST"])
@login_required
def hash_tool():
    """Cryptographic Hash Generator & File Integrity Checker"""
    hashes = None
    verification = None
    source_label = ""

    if request.method == "POST":
        expected_hash = request.form.get("expected_hash", "")
        uploaded_file = request.files.get("file")
        text_input = request.form.get("text_input", "")

        if uploaded_file and uploaded_file.filename:
            data_bytes = uploaded_file.read()
            source_label = f"File: {uploaded_file.filename} ({len(data_bytes)} bytes)"
        elif text_input:
            data_bytes = text_input.encode("utf-8")
            preview = text_input[:25] + ("..." if len(text_input) > 25 else "")
            source_label = f"Text: '{preview}'"
        else:
            flash("Please provide text or upload a file to hash.")
            return redirect("/hash")

        hashes, verification = generate_hashes(data_bytes, expected_hash)

        if verification:
            risk = "Low" if verification["matched"] else "High"
            res_summary = verification["message"]
        else:
            risk = "Low"
            res_summary = f"Generated SHA-256: {hashes['SHA-256'][:16]}..."

        db.execute(
            "INSERT INTO audits (user_id, tool_name, input_summary, result_summary, risk_level) VALUES (?, ?, ?, ?, ?)",
            session["user_id"], "Hash & Integrity", source_label, res_summary, risk
        )

    return render_template("hash.html", hashes=hashes, verification=verification, source_label=source_label)


@app.route("/logs", methods=["GET", "POST"])
@login_required
def log_tool():
    """Server & Auth Log Anomaly Scanner"""
    report = None
    if request.method == "POST":
        log_file = request.files.get("log_file")
        log_text = request.form.get("log_text", "")

        if log_file and log_file.filename:
            log_content = log_file.read().decode("utf-8", errors="replace")
            source_name = f"Log File: {log_file.filename}"
        elif log_text.strip():
            log_content = log_text
            source_name = "Pasted Log Snippet"
        else:
            flash("Please paste log entries or upload a .log/.txt file.")
            return redirect("/logs")

        report = analyze_logs(log_content)
        res_summary = f"Scanned {report['total_lines']} lines | {report['flagged_count']} alerts | {len(report['brute_force_ips'])} brute-force IPs"

        db.execute(
            "INSERT INTO audits (user_id, tool_name, input_summary, result_summary, risk_level) VALUES (?, ?, ?, ?, ?)",
            session["user_id"], "Log Scanner", source_name, res_summary, report["risk"]
        )

    return render_template("logs.html", report=report)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Log user in"""
    session.clear()
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if not username or not password:
            flash("Must provide username and password.")
            return render_template("login.html")

        rows = db.execute("SELECT * FROM users WHERE username = ?", username)
        if len(rows) != 1 or not check_password_hash(rows[0]["hash"], password):
            flash("Invalid username and/or password.")
            return render_template("login.html")

        session["user_id"] = rows[0]["id"]
        return redirect("/")

    return render_template("login.html")


@app.route("/logout")
def logout():
    """Log user out"""
    session.clear()
    return redirect("/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register new user"""
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        confirmation = request.form.get("confirmation")

        if not username or not password:
            flash("Must provide username and password.")
            return render_template("register.html")
        if password != confirmation:
            flash("Passwords do not match.")
            return render_template("register.html")

        try:
            new_id = db.execute(
                "INSERT INTO users (username, hash) VALUES (?, ?)",
                username, generate_password_hash(password)
            )
        except ValueError:
            flash("Username already taken.")
            return render_template("register.html")

        session["user_id"] = new_id
        flash("Account created successfully!")
        return redirect("/")

    return render_template("register.html")
