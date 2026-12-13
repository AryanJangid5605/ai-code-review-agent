# Secure Coding Guidelines for Python

## 1. Overview & Threat Model
Python is one of the most widely adopted programming languages for web services, data engineering, machine learning, and automation. However, dynamic typing, dynamic evaluation features, and broad standard libraries present distinct security considerations. This document defines secure coding standards, vulnerability patterns, and concrete remediation examples in Python for automated code review agents and RAG-based security inspection.

---

## 2. Input Validation and Dynamic Execution

### Principles
- Never use dynamic evaluation primitives (`eval()`, `exec()`, `compile()`, `input()` in Python 2) with untrusted user data.
- Validate types, formats, ranges, and lengths using robust schema validation libraries (such as Pydantic or Marshmallow).
- Guard against Regular Expression Denial of Service (ReDoS) by avoiding catastrophic backtracking in regular expressions.

### Vulnerable and Secure Patterns
```python
# VULNERABLE: Using eval() to dynamically compute expressions or parse JSON/literals
def calculate_expression_vuln(user_expression: str):
    # An attacker can pass: "__import__('os').system('rm -rf /')"
    return eval(user_expression)

def parse_data_vuln(serialized_data: str):
    # eval() used to parse Python literals
    return eval(serialized_data)

# SECURE: Safe literal evaluation and structured schema validation
import ast
from pydantic import BaseModel, Field, field_validator
import re

def calculate_literal_secure(literal_str: str):
    # ast.literal_eval only evaluates literal structures (strings, numbers, tuples, lists, dicts, booleans)
    return ast.literal_eval(literal_str)

class UserRegistrationSchema(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., max_length=254)
    age: int = Field(..., ge=18, le=120)

    @field_validator("username")
    def validate_username(cls, value):
        # Strict alphanumeric allowlist
        if not re.match(r"^[a-zA-Z0-9_]+$", value):
            raise ValueError("Username must be alphanumeric with underscores")
        return value
```

---

## 3. SQL Injection Prevention

### Principles
- Untrusted user input must never be interpolated into SQL strings via `+`, `%`, `.format()`, or f-strings.
- Always use parameterized queries (prepared statements) supported by database drivers (e.g., `sqlite3`, `psycopg2`, `asyncpg`).
- When using ORMs like SQLAlchemy or Django, avoid raw SQL bypass functions (`text()` with string interpolation, `extra()`, `raw()`) unless using parameter binding.

### Vulnerable and Secure Patterns: Raw SQL, SQLAlchemy, Django ORM
```python
# VULNERABLE: sqlite3 / psycopg2 raw string concatenation
import sqlite3

def find_user_vuln(conn: sqlite3.Connection, username: str):
    cursor = conn.cursor()
    # Attacker input: "admin' --"
    query = f"SELECT id, role FROM users WHERE username = '{username}'"
    return cursor.execute(query).fetchall()

# SECURE: sqlite3 parameterized query
def find_user_secure(conn: sqlite3.Connection, username: str):
    cursor = conn.cursor()
    # Parameter marker '?' ensures database engine parses query structure before inserting value
    query = "SELECT id, role FROM users WHERE username = ?"
    return cursor.execute(query, (username,)).fetchall()


# VULNERABLE: SQLAlchemy with text() string interpolation
from sqlalchemy import text
from sqlalchemy.orm import Session

def get_orders_vuln(session: Session, status: str):
    # Insecure text query formatting
    sql = text(f"SELECT * FROM orders WHERE status = '{status}'")
    return session.execute(sql).fetchall()

# SECURE: SQLAlchemy parameterized text or ORM filter
def get_orders_secure(session: Session, status: str):
    # Using bound parameters
    sql = text("SELECT * FROM orders WHERE status = :status")
    return session.execute(sql, {"status": status}).fetchall()


# VULNERABLE: Django ORM raw() with format string
from myapp.models import Account

def query_account_vuln(account_name: str):
    return Account.objects.raw(f"SELECT * FROM myapp_account WHERE name = '{account_name}'")

# SECURE: Django ORM parameterized raw or standard QuerySet
def query_account_secure(account_name: str):
    # Parameterized raw query or standard filter
    return Account.objects.raw("SELECT * FROM myapp_account WHERE name = %s", [account_name])
    # Preferred: Account.objects.filter(name=account_name)
```

---

## 4. Cross-Site Scripting (XSS) Prevention in Web Frameworks

### Principles
- Modern Python web frameworks (Flask/Jinja2, Django) enable HTML autoescaping by default.
- Vulnerabilities occur when developers intentionally disable escaping using `| safe`, `Markup()`, `mark_safe()`, or by rendering untrusted data inside raw `<script>` blocks or HTML event handlers.
- Untrusted user data passed into JSON payloads in HTML templates must be escaped using safe serializers (`tojson` in Jinja2).

### Vulnerable and Secure Patterns: Jinja2 & Django Templates
```python
# VULNERABLE: Bypassing Jinja2 autoescaping with Markup or | safe
from flask import Flask, render_template_string
from markupsafe import Markup

@app.route("/greeting")
def greeting_vuln():
    user_name = request.args.get("name", "")
    # Flaw: Markup explicitly tells Jinja2 not to escape this string
    safe_markup = Markup(f"<h1>Welcome, {user_name}!</h1>")
    return render_template_string("{{ content }}", content=safe_markup)

# SECURE: Relying on Jinja2 autoescaping and contextual encoding
@app.route("/greeting")
def greeting_secure():
    user_name = request.args.get("name", "")
    # Remediated: HTML template escapes special characters (&, <, >, ", ') automatically
    return render_template_string("<h1>Welcome, {{ name }}!</h1>", name=user_name)
```

```python
# VULNERABLE: Django mark_safe on untrusted input
from django.utils.safestring import mark_safe
from django.http import HttpResponse

def render_comment_vuln(request):
    comment = request.GET.get("comment", "")
    # Flaw: Marking unvalidated user input as safe for raw HTML rendering
    return HttpResponse(mark_safe(f"<div>{comment}</div>"))

# SECURE: Django template engine with automatic escaping
from django.shortcuts import render

def render_comment_secure(request):
    comment = request.GET.get("comment", "")
    # Remediated: Django escapes HTML entities in context variables
    return render(request, "comment.html", {"comment": comment})
```

---

## 5. Authentication and Password Security

### Principles
- Never store passwords in plaintext or using fast hash algorithms (MD5, SHA-1, SHA-256, SHA-512).
- Use modern, adaptive memory-hard password hashing functions: Argon2id (preferred) or bcrypt.
- Use Python's `secrets` module for generating session tokens, reset tokens, and cryptographic keys. Never use `random`.
- Use constant-time comparison (`hmac.compare_digest`) when validating tokens, signatures, or keys.

### Vulnerable and Secure Patterns
```python
# VULNERABLE: SHA-256 password hashing and standard random module for tokens
import hashlib
import random
import string

def hash_pw_vuln(password: str) -> str:
    # Flaw: SHA-256 without salt is vulnerable to rainbow tables and GPU brute-forcing
    return hashlib.sha256(password.encode()).hexdigest()

def generate_reset_token_vuln() -> str:
    # Flaw: random uses the Mersenne Twister algorithm (PRNG), which is predictable
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(32))

def verify_token_vuln(user_token: str, stored_token: str) -> bool:
    # Flaw: Standard == operator is susceptible to timing side-channel attacks
    return user_token == stored_token


# SECURE: Argon2id/bcrypt, secrets module, and constant-time comparison
import secrets
import hmac
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

def hash_pw_secure(password: str) -> str:
    # Remediated: Argon2id includes salting, memory-hardness, and iteration controls
    return hasher.hash(password)

def verify_pw_secure(password: str, hashed: str) -> bool:
    try:
        return hasher.verify(hashed, password)
    except VerifyMismatchError:
        return False

def generate_reset_token_secure() -> str:
    # Remediated: secrets uses os.urandom (cryptographically secure PRNG)
    return secrets.token_urlsafe(32)

def verify_token_secure(user_token: str, stored_token: str) -> bool:
    # Remediated: Constant-time comparison prevents timing side-channel attacks
    return hmac.compare_digest(user_token.encode("utf-8"), stored_token.encode("utf-8"))
```

---

## 6. Cryptography & Key Management

### Principles
- Use the standard `cryptography` library (`hazmat` or high-level recipes like `Fernet` and `AESGCM`).
- Do not use obsolete symmetric ciphers (DES, 3DES, RC4) or unauthenticated modes (AES-ECB, AES-CBC without HMAC).
- Always use Authenticated Encryption with Associated Data (AEAD) such as AES-GCM or ChaCha20-Poly1305.
- Ensure initialization vectors (IVs) and nonces are generated using `os.urandom()` and are never reused with the same key.

### Vulnerable and Secure Patterns
```python
# VULNERABLE: AES in ECB mode without IV
from Crypto.Cipher import AES

def encrypt_data_vuln(plaintext: bytes, key: bytes) -> bytes:
    # Flaw: ECB mode encrypts identical plaintext blocks into identical ciphertext blocks
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(plaintext)

# SECURE: AES-256-GCM authenticated encryption (AEAD)
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def encrypt_data_secure(plaintext: bytes, key: bytes, associated_data: bytes = None) -> tuple[bytes, bytes]:
    # Remediated: 96-bit unique nonce per operation, authenticated encryption
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext

def decrypt_data_secure(nonce: bytes, ciphertext: bytes, key: bytes, associated_data: bytes = None) -> bytes:
    aesgcm = AESGCM(key)
    # Automatically validates the 128-bit authentication tag before returning plaintext
    return aesgcm.decrypt(nonce, ciphertext, associated_data)
```

---

## 7. File Handling and Filesystem Security

### Principles
- Prevent Path Traversal (CWE-22) by resolving all paths to canonical forms and verifying they reside inside the allowed directory.
- Use `tempfile.NamedTemporaryFile` or `tempfile.TemporaryDirectory` with secure file descriptors instead of constructing static `/tmp` filenames (prevents symlink race conditions / TOCTOU).
- Set explicit restrictive file permissions (`umask` or `os.chmod`) when writing sensitive files.
- Guard against "Zip Slip" directory traversal when extracting archives by verifying target paths before extraction.

### Vulnerable and Secure Patterns
```python
# VULNERABLE: Direct path joining susceptible to path traversal
import os
from flask import request, send_file

UPLOAD_DIR = "/var/app/data"

def serve_file_vuln():
    filename = request.args.get("file")
    # Flaw: filename="../../etc/shadow" resolves outside UPLOAD_DIR
    full_path = os.path.join(UPLOAD_DIR, filename)
    return open(full_path, "rb").read()


# SECURE: Pathlib resolution, boundary verification, and safe temporary files
from pathlib import Path
import tempfile
import zipfile

BASE_DIR = Path("/var/app/data").resolve()

def serve_file_secure(filename: str) -> bytes:
    target_path = (BASE_DIR / filename).resolve()
    # Remediated: Verify the resolved path starts with the base directory
    if not str(target_path).startswith(str(BASE_DIR)) or not target_path.is_file():
        raise PermissionError("Access to requested file is denied")
    return target_path.read_bytes()

def write_secure_temp_file(content: bytes) -> str:
    # Remediated: NamedTemporaryFile creates a unique file with restrictive permissions (0600)
    with tempfile.NamedTemporaryFile(delete=False, mode="wb") as temp_file:
        temp_file.write(content)
        return temp_file.name

def safe_extract_zip(archive_path: Path, destination_dir: Path):
    with zipfile.ZipFile(archive_path, "r") as archive:
        for member in archive.infolist():
            target_path = (destination_dir / member.filename).resolve()
            if not str(target_path).startswith(str(destination_dir.resolve())):
                raise ValueError(f"Zip slip attempt detected: {member.filename}")
            archive.extract(member, destination_dir)
```

---

## 8. Dependency Security & Supply Chain Defense

### Principles
- Pin exact versions of all direct and transitive dependencies in production using lockfiles (`poetry.lock`, `Pipfile.lock`, or `requirements.txt --require-hashes`).
- Continuously scan dependencies for known CVEs using tools like `pip-audit` or `safety`.
- Use trusted private package indexes or verify package source integrity to prevent dependency confusion attacks.

### Vulnerable and Secure Workflow
```text
# VULNERABLE: Floating requirements.txt allowing automatic unverified dependency upgrades
requests>=2.0.0
django~=4.1
cryptography

# SECURE: requirements.txt with pinned versions and cryptographic hashes
# Generated via: pip-compile --generate-hashes
requests==2.32.3 \
    --hash=sha256:55365413c0f22e45bed8a1224b91f848f3094196bd01522b44888565c6947ba8 \
    --hash=sha256:70761cfe03c773ceb22aa2f601b6d93261a10729f92947af2719a6676584e934
cryptography==42.0.8 \
    --hash=sha256:6e18bc25ffb6c7a72d8a43657b9890289ab7db8e7ffea6eb4fb8ec042b4501a1
```

```bash
# CI/CD Security Audit Command
pip-audit --desc on --requirement requirements.txt --strict
```

---

## 9. Secrets Management & Environment Isolation

### Principles
- Never hardcode API keys, passwords, database credentials, or private keys in source code or version control.
- Load secrets at runtime from environment variables using `os.environ` or `.env` files managed by `python-dotenv` (ensuring `.env` is listed in `.gitignore`).
- For enterprise environments, fetch credentials dynamically from managed secret vaults (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault).

### Vulnerable and Secure Patterns
```python
# VULNERABLE: Hardcoded API credentials committed to repository
DATABASE_URL = "postgres://admin:SuperSecretPassword123@prod-db.internal:5432/main"
STRIPE_API_KEY = "fictional-demo-api-key-placeholder"

# SECURE: Loading secrets securely from environment variables
import os
from dotenv import load_dotenv

# Load local environment overrides in development only
load_dotenv()

def get_database_url() -> str:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        raise RuntimeError("CRITICAL: DATABASE_URL environment variable is not configured")
    return db_url

def get_stripe_key() -> str:
    key = os.environ.get("STRIPE_API_KEY")
    if not key:
        raise RuntimeError("CRITICAL: STRIPE_API_KEY environment variable is not configured")
    return key
```

---

## 10. Error Handling & Information Leakage

### Principles
- Never expose internal tracebacks, SQL queries, or framework debug screens to end users.
- Catch specific exceptions rather than using bare `except:` clauses which mask critical issues like `KeyboardInterrupt` or `SystemExit`.
- Ensure logs contain diagnostic context without recording sensitive variables (credentials, authorization tokens, full credit card numbers).

### Vulnerable and Secure Patterns
```python
# VULNERABLE: Returning traceback to client and bare except swallowing
import traceback
from flask import Flask, request, jsonify

@app.route("/api/profile")
def profile_vuln():
    try:
        user_id = request.args.get("id")
        return fetch_profile_from_db(user_id)
    except:
        # Flaw 1: Bare except catches all exceptions including system signals
        # Flaw 2: Exposing internal traceback and database structure to user
        return jsonify({"traceback": traceback.format_exc()}), 500

# SECURE: Specific exception handling, generic user errors, and sanitized logging
import logging

logger = logging.getLogger("app.security")

@app.route("/api/profile")
def profile_secure():
    user_id = request.args.get("id")
    try:
        if not user_id or not user_id.isdigit():
            return jsonify({"error": "Invalid request parameter"}), 400
        return jsonify(fetch_profile_from_db(int(user_id)))
    except UserNotFoundError:
        return jsonify({"error": "Profile not found"}), 404
    except DatabaseConnectionError as db_err:
        # Remediated: Log diagnostic details internally, return clean error to client
        logger.error("Database connection failure during profile fetch", exc_info=True)
        return jsonify({"error": "Service temporarily unavailable"}), 503
```

---

## 11. Subprocess & OS Command Execution Security

### Principles
- Avoid using the operating system shell: set `shell=False` in all `subprocess` invocations.
- Pass command and arguments as a list of distinct strings (`["cmd", "arg1", "arg2"]`) rather than a single concatenated string.
- If dynamic arguments must be passed to a shell (strongly discouraged), quote each argument strictly with `shlex.quote()`.
- Validate arguments against a strict allowlist before execution.

### Vulnerable and Secure Patterns
```python
# VULNERABLE: Subprocess with shell=True and user input interpolation
import subprocess

def convert_image_vuln(user_filename: str):
    # Flaw: user_filename="test.png; rm -rf /" executes arbitrary shell commands
    cmd = f"convert {user_filename} output.jpg"
    return subprocess.run(cmd, shell=True)

# SECURE: Distinct argument list with shell=False and strict validation
import subprocess
import re
from pathlib import Path

SAFE_FILENAME_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]+$")

def convert_image_secure(user_filename: str, source_dir: Path):
    if not SAFE_FILENAME_PATTERN.match(user_filename):
        raise ValueError("Invalid characters in filename")
        
    resolved_path = (source_dir / user_filename).resolve()
    if not str(resolved_path).startswith(str(source_dir.resolve())):
        raise PermissionError("Path traversal attempt")

    # Remediated: Executable and arguments passed as isolated elements in list
    result = subprocess.run(
        ["convert", str(resolved_path), "output.jpg"],
        shell=False,
        check=True,
        capture_output=True,
        timeout=15
    )
    return result.returncode
```

---

## 12. Automated Code Review Checklist & AST Detection Map

| Vulnerability Category | Insecure Code Pattern (AST / Tokens) | Recommended Fix |
| :--- | :--- | :--- |
| **Code Execution** | `Call(func=Name(id='eval'\|'exec'))` | Use `ast.literal_eval()` or standard JSON deserialization |
| **SQL Injection** | `Call(func=Attribute(value=..., attr='execute'), args=[JoinedStr(...)])` | Use parameterized query placeholders `(?, %s)` |
| **Command Injection** | `Call(func=Attribute(value=..., attr='Popen'\|'run'), keywords=[keyword(arg='shell', value=Constant(value=True))])` | Set `shell=False` and pass arguments as a list |
| **Weak Crypto** | `Call(func=Attribute(value=Name(id='hashlib'), attr='md5'\|'sha1'))` | Use `bcrypt` or `argon2-cffi` for passwords |
| **Insecure PRNG** | `Call(func=Attribute(value=Name(id='random'), attr='choice'\|'randint'))` in security context | Use `secrets.token_urlsafe()` or `secrets.choice()` |
| **Path Traversal** | `Call(func=Attribute(value=Name(id='os.path'), attr='join'))` without `.resolve().startswith(...)` | Resolve canonical path with `pathlib.Path.resolve()` and verify root |
| **Insecure Deserialization** | `Call(func=Attribute(value=Name(id='pickle'), attr='loads'\|'load'))` | Use `json.loads()` or HMAC-signed serializers |
| **Secrets in Code** | Variable names matching `password`, `secret_key`, `api_token` assigned constant strings | Load from `os.environ` or secure secret management service |
