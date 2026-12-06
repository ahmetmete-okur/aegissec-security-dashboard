# AegisSec: Web-Based Security Audit & Log Analyzer
#### Video Demo: https://youtu.be/6g2MEWfoNmY

**AegisSec** is a full-stack cybersecurity auditing and log analysis web application built with Python, Flask, SQLite, HTML, CSS, and Bootstrap 5 as a final project for Harvard's CS50. The platform simulates a lightweight Security Operations Center dashboard where registered analysts can evaluate password resilience, generate and verify cryptographic file checksums, scan server authentication logs for brute-force anomalies, and maintain a persistent history of security assessments.



### Motivation and Design Philosophy

Modern web applications and system administrators face recurring security challenges: weak user credentials, tampered software packages, and automated brute-force login attempts. While enterprise security suites offer comprehensive protection, smaller teams and students often lack an intuitive, unified interface to perform quick diagnostic checks. AegisSec was designed to consolidate these three foundational security workflows into a clean, dark-themed web dashboard backed by persistent relational storage.

A critical design decision during development was ensuring privacy-by-design within the Password Analyzer module. Rather than storing raw user-submitted passwords in the SQLite database—which would introduce a severe security vulnerability—AegisSec calculates cryptographic entropy and estimated crack times in memory, discards the plaintext string immediately, and logs only non-sensitive metadata to the audit history.



### Project Architecture and File Breakdown

* **`app.py`**: The core Flask application server responsible for routing, session management, user authentication, and database interactions. It implements routes for user registration, login, logout, the main analytics dashboard, audit deletion, and the three security modules. All database queries use parameterized SQL statements via the `cs50` SQL library to prevent SQL injection attacks.
* **`helpers.py`**: A modular Python library containing the core security algorithms and decorators:
  * `login_required`: A route decorator restricting access to authenticated analysts.
  * `analyze_password: Evaluates character pool size, detects common dictionary patterns, computes Shannon entropy, and estimates brute-force cracking duration assuming 10^10 guesses per second.
  * `generate_hashes`: Computes MD5, SHA-1, SHA-256, and SHA-512 digests simultaneously for raw text or uploaded binary files using Python's `hashlib` module, and performs constant-style comparison against an optional expected checksum to detect file tampering.
  * `analyze_logs: Parses multi-line authentication or web server logs using regular expressions to extract IPv4 addresses, flag failed login attempts, and isolate IP addresses exhibiting brute-force behavior.
* **`aegis.db`**: A SQLite relational database consisting of two primary tables: `users` and `audits`.
* **`templates/`**: Contains Jinja2 HTML templates extending a shared `layout.html` skeleton . Each tool template dynamically renders risk badges and structured diagnostic tables.
* **`static/styles.css`**: Custom stylesheet providing a high-contrast dark SOC aesthetic, monospace formatting for cryptographic hashes and log outputs, and responsive card layouts alongside Bootstrap 5.
* **`requirements.txt`**: Lists the Python dependencies required to run the application.



### Usage Workflow

1. **Account Creation**: New users register via `/register`, where passwords are hashed with `generate_password_hash` before storage.
2. **Running Audits**: Analysts select any tool from the top navigation bar, submit text or files, and immediately receive a risk-classified report.
3. **Tracking & Remediation**: Every completed scan is recorded on the main dashboard with summary metrics and can be deleted individually once remediated.
