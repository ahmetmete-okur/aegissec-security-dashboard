import hashlib
import math
import re
from collections import Counter
from functools import wraps
from flask import redirect, session


def login_required(f):
    """Decorate routes to require login."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get("user_id") is None:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated_function


def analyze_password(password):
    """Calculate password entropy, estimated crack time, and weakness feedback."""
    length = len(password)
    pool_size = 0
    feedback = []

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    if has_lower:
        pool_size += 26
    else:
        feedback.append("Add lowercase letters (a-z).")

    if has_upper:
        pool_size += 26
    else:
        feedback.append("Add uppercase letters (A-Z).")

    if has_digit:
        pool_size += 10
    else:
        feedback.append("Include numbers (0-9).")

    if has_symbol:
        pool_size += 32
    else:
        feedback.append("Include special characters (!@#$%^&*).")

    if length < 12:
        feedback.append("Increase password length to at least 12 characters.")

    common_patterns = ["123456", "password", "qwerty", "admin", "111111", "abc123", "welcome"]
    if any(pattern in password.lower() for pattern in common_patterns):
        feedback.append("Avoid predictable sequences or common dictionary words.")

    # Entropi hesaplaması: L * log2(N)
    entropy = round(length * math.log2(pool_size), 2) if pool_size > 0 and length > 0 else 0.0

    # Saniyede 10 milyar tahmin (10^10 guesses/sec) varsayımıyla kırılma süresi
    guesses = (pool_size ** length) if pool_size > 0 else 0
    seconds = guesses / 1e10

    if seconds < 1:
        crack_time = "Instantly (< 1 second)"
    elif seconds < 60:
        crack_time = f"{int(seconds)} seconds"
    elif seconds < 3600:
        crack_time = f"{int(seconds // 60)} minutes"
    elif seconds < 86400:
        crack_time = f"{int(seconds // 3600)} hours"
    elif seconds < 31536000:
        crack_time = f"{int(seconds // 86400)} days"
    elif seconds < 31536000 * 1000:
        crack_time = f"{int(seconds // 31536000)} years"
    else:
        crack_time = "Centuries (1,000+ years)"

    # Risk seviyesi belirleme
    if entropy < 45 or any("common" in f.lower() for f in feedback):
        risk = "High"
        rating = "Weak"
    elif entropy < 70:
        risk = "Medium"
        rating = "Moderate"
    else:
        risk = "Low"
        rating = "Strong"

    if not feedback:
        feedback.append("Excellent! Strong length and character diversity.")

    return {
        "length": length,
        "entropy": entropy,
        "crack_time": crack_time,
        "rating": rating,
        "risk": risk,
        "feedback": feedback
    }


def generate_hashes(data_bytes, expected_hash=""):
    """Compute MD5, SHA-1, SHA-256, and SHA-512 hashes and verify integrity if expected_hash is given."""
    hashes = {
        "MD5": hashlib.md5(data_bytes).hexdigest(),
        "SHA-1": hashlib.sha1(data_bytes).hexdigest(),
        "SHA-256": hashlib.sha256(data_bytes).hexdigest(),
        "SHA-512": hashlib.sha512(data_bytes).hexdigest(),
    }

    verification = None
    expected_clean = expected_hash.strip().lower()
    if expected_clean:
        matched_algo = None
        for algo, digest in hashes.items():
            if digest == expected_clean:
                matched_algo = algo
                break
        if matched_algo:
            verification = {
                "matched": True,
                "message": f"Integrity Verified! Matches {matched_algo} checksum."
            }
        else:
            verification = {
                "matched": False,
                "message": "Integrity Warning! Checksum does NOT match any generated hash."
            }

    return hashes, verification


def analyze_logs(log_text):
    """Parse server/auth logs for failed login attempts, suspicious IPs, and HTTP error spikes."""
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    total_lines = len(lines)

    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    suspicious_keywords = ["failed password", "authentication failure", "invalid user", "401", "403", "unauthorized", "sqlmap", "nikto"]

    flagged_lines = []
    suspicious_ips = Counter()

    for idx, line in enumerate(lines, start=1):
        lower_line = line.lower()
        if any(kw in lower_line for kw in suspicious_keywords):
            flagged_lines.append({"line_num": idx, "content": line})
            found_ips = ip_pattern.findall(line)
            for ip in found_ips:
                suspicious_ips[ip] += 1

    # 3 veya daha fazla başarısız deneme yapan IP'leri brute-force şüphelisi olarak işaretle
    brute_force_ips = [{"ip": ip, "count": count} for ip, count in suspicious_ips.most_common() if count >= 3]
    all_flagged_ips = [{"ip": ip, "count": count} for ip, count in suspicious_ips.most_common()]

    if brute_force_ips or len(flagged_lines) >= 5:
        risk = "High"
    elif flagged_lines:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "total_lines": total_lines,
        "flagged_count": len(flagged_lines),
        "flagged_lines": flagged_lines[:20],
        "brute_force_ips": brute_force_ips,
        "all_flagged_ips": all_flagged_ips,
        "risk": risk
    }
