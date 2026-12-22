import csv
import hashlib
import hmac
import html as html_lib
import io
import os
import secrets
import smtplib
import sqlite3
import struct
import time
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "cybercrime.db")
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")
OUTBOX_DIR = os.path.join(BASE_DIR, "outbox")

# Indian Standard Time (UTC+05:30) — works reliably on Windows & Linux without tzdata
IST = timezone(timedelta(hours=5, minutes=30), name="IST")

SESSION_DURATION_SECONDS = 10 * 60  # 10 minutes of inactivity
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_SECONDS = 5 * 60  # 5 minutes
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".pdf"}
EXT_TO_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
}

COMMON_WEAK_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "admin123",
    "admin@123",
    "qwerty",
    "qwerty123",
    "123456",
    "12345678",
    "1234567890",
    "letmein",
    "welcome",
    "welcome123",
    "cyber123",
    "india123",
}

CATEGORIES = [
    "Phishing / Social Engineering",
    "Financial / UPI Fraud",
    "Ransomware / Malware",
    "Unauthorized Access / Account Takeover",
    "Identity Theft",
    "Cyberbullying / Harassment",
    "Data Breach",
    "Other",
]

SEVERITIES = ["Low", "Medium", "High", "Critical"]

STATUSES = [
    "Reported",
    "Under Investigation",
    "Evidence Analysis",
    "Escalated to External Agency",
    "Resolved / Closed",
]

# Assignable non-super-admin roles (Super Admin is strictly singular)
ASSIGNABLE_ROLE_KEYS = ("user", "admin", "authority")
PRIVILEGED_ROLE_KEYS = ("admin", "authority", "super_admin")
EXECUTIVE_ROLE_KEYS = ("authority", "super_admin")

AUTHORITY_GROUPS = [
    (
        "Pending Assignment",
        ["Unassigned"],
    ),
    (
        "Executive Command",
        [
            "Super Admin — Cyber Cell HQ",
            "The Officer in Charge — Cyber Cell HQ",
        ],
    ),
    (
        "State Cyber Police Cell",
        [
            "Cyber Police — Insp. R. Sharma (Triage Unit)",
            "Cyber Police — SI P. Nair (Digital Crime Desk)",
            "Cyber Police — ACP V. Kulkarni (Supervisory)",
        ],
    ),
    (
        "National Law Enforcement & CERT",
        [
            "I4C — Nodal Officer A. Deshmukh",
            "CERT-In — Incident Analyst K. Iyer",
            "CBI Cyber Unit — Dy. SP M. Rao",
        ],
    ),
    (
        "External Forensics & Partner Firms",
        [
            "DFIR Lab — Forensics Lead S. Mehta",
            "FinCrime Desk — Banking Fraud Liaison",
            "External Legal — Cyber Compliance Counsel",
            "Telecom Nodal — ISP Trace Specialist",
        ],
    ),
]

ALL_AUTHORITIES = [opt for _, opts in AUTHORITY_GROUPS for opt in opts]

FORBIDDEN_SCRIPT_TOKENS = (
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "<iframe",
    "<object",
    "<embed",
    "<svg",
    "<img",
    "<link",
    "<style",
    "<meta",
    "onerror=",
    "onload=",
    "onclick=",
    "onmouseover=",
    "onfocus=",
    "onblur=",
    "onsubmit=",
    "onchange=",
    "oninput=",
    "document.cookie",
    "document.write",
    "window.location",
    "eval(",
    "alert(",
    "prompt(",
    "confirm(",
    "expression(",
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "cybercell-portal-secure-key-change-in-production-2026"
)
app.config["UPLOAD_FOLDER"] = EVIDENCE_DIR
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=SESSION_DURATION_SECONDS)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE") == "1"

os.makedirs(EVIDENCE_DIR, exist_ok=True)
os.makedirs(OUTBOX_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# Time Helpers (Always IST — DD-MM-YYYY hh:mm:ss AM/PM IST)
# ---------------------------------------------------------------------------
def now_ist():
    return datetime.now(IST)


def format_ist(dt=None):
    target = dt if dt is not None else now_ist()
    return target.strftime("%d-%m-%Y %I:%M:%S %p IST")


def today_ist_iso():
    return now_ist().strftime("%Y-%m-%d")


def format_incident_datetime_ist(date_str, time_str=""):
    d = (date_str or "").strip()
    t = (time_str or "").strip()
    if t:
        dt = datetime.strptime(f"{d} {t}", "%Y-%m-%d %H:%M")
        return dt.strftime("%d-%m-%Y %I:%M %p IST")
    dt = datetime.strptime(d, "%Y-%m-%d")
    return dt.strftime("%d-%m-%Y") + " (Time not specified, IST)"


# ---------------------------------------------------------------------------
# Explicit Validation Helpers (No HTML5 pattern attributes, No regex module)
# ---------------------------------------------------------------------------
def has_script_or_html(value):
    if not value:
        return False
    lower = value.lower()
    if "<" in lower or ">" in lower or "\x00" in value:
        return True
    for token in FORBIDDEN_SCRIPT_TOKENS:
        if token in lower:
            return True
    return False


def validate_safe_text(value, label, required=True, min_len=0, max_len=2000):
    s = (value or "").strip()
    if has_script_or_html(s):
        return f"{label} cannot contain HTML tags, angle brackets, or script code."
    if required and not s:
        return f"{label} is required."
    if s and len(s) < min_len:
        return f"{label} must be at least {min_len} characters."
    if len(s) > max_len:
        return f"{label} must be {max_len} characters or fewer."
    return None


def validate_mobile_number(value):
    s = (value or "").strip()
    if has_script_or_html(s):
        return "Phone number cannot contain HTML or script code."
    if not s:
        return "10-digit phone number is required."
    if not s.isdigit():
        return "Phone number must contain digits only (0-9)."
    if s[0] not in "6789":
        return "Phone number must start with 6, 7, 8, or 9."
    if len(s) != 10:
        return "Phone number must be exactly 10 digits."
    return None


def validate_full_name(value):
    s = (value or "").strip()
    if has_script_or_html(s):
        return "Full name cannot contain HTML tags or script code."
    if not s:
        return "Full name is required."
    if len(s) < 2 or len(s) > 60:
        return "Full name must be between 2 and 60 characters."
    for ch in s:
        if not (ch.isalpha() or ch in (" ", ".", "'", "-")):
            return "Full name may only use letters, spaces, dots, hyphens, or apostrophes."
    return None


def validate_incident_date(value):
    s = (value or "").strip()
    if has_script_or_html(s):
        return "Incident date cannot contain HTML or script code."
    if not s:
        return "Please pick the incident date from the calendar."
    try:
        dt = datetime.strptime(s, "%Y-%m-%d").date()
    except ValueError:
        return "Select a valid date from the calendar (YYYY-MM-DD)."
    if dt > now_ist().date():
        return "Incident date cannot be in the future."
    return None


def validate_incident_time(value):
    s = (value or "").strip()
    if not s:
        return None
    if has_script_or_html(s):
        return "Incident time cannot contain HTML or script code."
    parts = s.split(":")
    if len(parts) != 2 or len(parts[0]) != 2 or len(parts[1]) != 2:
        return "Use 24-hour HH:MM format (e.g. 09:30 or 18:45), or leave blank."
    if not (parts[0].isdigit() and parts[1].isdigit()):
        return "Time must contain digits in HH:MM format (e.g. 14:30)."
    hh, mm = int(parts[0]), int(parts[1])
    if hh < 0 or hh > 23 or mm < 0 or mm > 59:
        return "Hours must be 00-23 and minutes must be 00-59."
    return None


def validate_email(value, required=True):
    s = (value or "").strip()
    if has_script_or_html(s):
        return "Email cannot contain HTML or script code."
    if not s:
        return "Email address is required for case updates." if required else None
    if len(s) > 120:
        return "Email address is too long."
    if " " in s or s.count("@") != 1:
        return "Enter a valid email address (for example: name@example.com)."
    local, domain = s.split("@", 1)
    if not local or not domain or "." not in domain:
        return "Enter a valid email address with a domain (for example: name@example.com)."
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return "Enter a valid email domain."
    return None


def check_password_policy(password, full_name="", mobile=""):
    pw = password or ""
    errors = []
    if has_script_or_html(pw):
        errors.append("Password cannot contain HTML tags or script tokens (<, >).")
    if len(pw) < 10:
        errors.append("at least 10 characters")
    if len(pw) > 128:
        errors.append("no more than 128 characters")
    if not any(c.isupper() for c in pw):
        errors.append("an uppercase letter (A-Z)")
    if not any(c.islower() for c in pw):
        errors.append("a lowercase letter (a-z)")
    if not any(c.isdigit() for c in pw):
        errors.append("a number (0-9)")
    if not any(not c.isalnum() and not c.isspace() for c in pw):
        errors.append("a special symbol (!@#$%^&*)")
    if pw.lower() in COMMON_WEAK_PASSWORDS:
        return ["This password is too common. Choose a stronger, unique password."]
    if mobile and len(mobile.strip()) >= 6 and mobile.strip() in pw:
        return ["Password must not contain your phone number."]
    for part in (full_name or "").strip().split():
        if len(part) >= 4 and part.lower() in pw.lower():
            return ["Password must not contain your name."]

    if errors:
        return ["Password must include: " + ", ".join(errors) + "."]
    return []


def verify_magic_bytes(header_bytes, ext):
    if ext == ".pdf":
        return header_bytes.startswith(b"%PDF-")
    if ext == ".png":
        return header_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return header_bytes.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return (
            len(header_bytes) >= 12
            and header_bytes[:4] == b"RIFF"
            and header_bytes[8:12] == b"WEBP"
        )
    return False


def validate_evidence_file(file_storage):
    if file_storage is None or not (file_storage.filename or "").strip():
        return "Digital evidence attachment is mandatory (image or PDF, max 10 MB).", None

    raw_name = file_storage.filename.replace("\\", "/")
    if "\x00" in raw_name:
        return "Invalid characters detected in filename.", None

    base_name = os.path.basename(raw_name).strip()
    if not base_name or has_script_or_html(base_name):
        return "Filename contains unsafe characters or script tokens.", None

    dot_count = base_name.count(".")
    if dot_count == 0:
        return "File must include an allowed extension (.png, .jpg, .jpeg, .webp, or .pdf).", None
    if dot_count > 1:
        return (
            "Double extensions are blocked for security. Rename the file to have a single "
            "extension (for example: evidence.pdf or screenshot.png).",
            None,
        )

    stem, ext = os.path.splitext(base_name)
    ext = ext.lower()
    if not stem:
        return "Filename cannot be empty before the extension.", None
    if ext not in ALLOWED_EXTENSIONS:
        return (
            "Only image files (.png, .jpg, .jpeg, .webp) and PDF (.pdf) are allowed. "
            f"'{ext}' was rejected.",
            None,
        )

    file_bytes = file_storage.read(MAX_UPLOAD_BYTES + 1)
    file_size = len(file_bytes)
    if file_size == 0:
        return "Uploaded evidence file is empty.", None
    if file_size > MAX_UPLOAD_BYTES:
        return "File exceeds the 10 MB maximum size limit.", None

    if not verify_magic_bytes(file_bytes[:16], ext):
        return (
            f"File content does not match the '{ext}' format. "
            "Upload a genuine image (PNG/JPG/WEBP) or PDF file.",
            None,
        )

    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    return None, {
        "original_name": base_name,
        "ext": ext,
        "mime_type": EXT_TO_MIME[ext],
        "file_size": file_size,
        "sha256_hash": sha256_hash,
        "content": file_bytes,
    }


def neutralize_csv_cell(value):
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


# ---------------------------------------------------------------------------
# Sample Evidence File Builders (Valid Minimal PDF & PNG for Seed Data)
# ---------------------------------------------------------------------------
def make_sample_pdf(title_line, detail_line):
    def pdf_esc(txt):
        return txt.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream = (
        f"BT /F1 14 Tf 50 740 Td ({pdf_esc(title_line)}) Tj "
        f"0 -26 Td /F1 11 Tf ({pdf_esc(detail_line)}) Tj ET"
    ).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
        b"/MediaBox [0 0 612 792] /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode()
        + stream
        + b"\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(out)


def make_sample_png(r=14, g_val=124, b=155):
    def chunk(ctype, data):
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    width, height = 160, 90
    raw = b"".join(b"\x00" + bytes([r, g_val, b]) * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


# ---------------------------------------------------------------------------
# Email Dispatcher (Real SMTP + Local .eml Outbox & email_logs Audit Table)
# ---------------------------------------------------------------------------
def get_smtp_config(db=None):
    # Environment variables take precedence
    cfg = {
        "host": os.environ.get("SMTP_HOST", "").strip(),
        "port": os.environ.get("SMTP_PORT", "587").strip() or "587",
        "username": os.environ.get("SMTP_USER", "").strip(),
        "password": os.environ.get("SMTP_PASS", "").strip(),
        "from_email": os.environ.get("SMTP_FROM", "").strip(),
        "source": "environment",
    }
    if cfg["host"]:
        if not cfg["from_email"]:
            cfg["from_email"] = cfg["username"] or "noreply@cybercell.gov.in"
        return cfg

    if db is not None:
        row = db.execute("SELECT * FROM smtp_settings WHERE id = 1").fetchone()
        if row and row["smtp_host"]:
            return {
                "host": row["smtp_host"].strip(),
                "port": str(row["smtp_port"] or 587),
                "username": (row["smtp_user"] or "").strip(),
                "password": row["smtp_pass"] or "",
                "from_email": (row["smtp_from"] or row["smtp_user"] or "noreply@cybercell.gov.in").strip(),
                "source": "database",
            }
    return {
        "host": "",
        "port": "587",
        "username": "",
        "password": "",
        "from_email": "noreply@cybercell.gov.in",
        "source": "outbox",
    }


def build_email_html(subject, body_text):
    escaped_sub = html_lib.escape(subject)
    escaped_body = html_lib.escape(body_text).replace("\n", "<br>")
    return f"""<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; background:#f3f6fa; padding:24px; color:#142235;">
  <div style="max-width:600px; margin:0 auto; background:#ffffff; border:1px solid #dbe4ef; border-radius:10px; overflow:hidden;">
    <div style="background:#0c728f; color:#ffffff; padding:16px 22px;">
      <strong style="font-size:16px;">Cyber Cell Reporting Portal</strong>
    </div>
    <div style="padding:22px;">
      <h2 style="margin:0 0 12px; font-size:16px; color:#142235;">{escaped_sub}</h2>
      <p style="margin:0; line-height:1.65; font-size:14px; color:#334155;">{escaped_body}</p>
    </div>
    <div style="background:#f6f9fc; border-top:1px solid #dbe4ef; padding:12px 22px; font-size:12px; color:#64748b;">
      Automated notification &middot; Timestamps in Indian Standard Time (IST)
    </div>
  </div>
</body>
</html>"""


def send_case_email(db, recipient, subject, body, complaint_pk=None):
    """Send real multipart email via SMTP when configured; always write .eml to outbox/ and log to email_logs."""
    recipient = (recipient or "").strip()
    if not recipient:
        return "Skipped (no email provided)"

    cfg = get_smtp_config(db)
    sender = cfg["from_email"] or "noreply@cybercell.gov.in"
    timestamp_ist = format_ist()

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(body)
    msg.add_alternative(build_email_html(subject, body), subtype="html")

    eml_filename = f"{uuid.uuid4().hex[:12]}.eml"
    eml_path = os.path.join(OUTBOX_DIR, eml_filename)
    try:
        with open(eml_path, "wb") as fp:
            fp.write(bytes(msg))
    except OSError:
        eml_filename = ""

    delivery_status = ""
    if cfg["host"]:
        try:
            port_int = int(cfg["port"])
            with smtplib.SMTP(cfg["host"], port_int, timeout=10) as server:
                server.ehlo()
                if port_int == 587:
                    server.starttls()
                    server.ehlo()
                if cfg["username"] and cfg["password"]:
                    server.login(cfg["username"], cfg["password"])
                server.send_message(msg)
            delivery_status = f"Sent via SMTP to {recipient}"
        except Exception as exc:
            delivery_status = f"SMTP Error (saved in Outbox): {str(exc)[:100]}"
    else:
        delivery_status = f"Saved to Local Outbox for {recipient} (configure SMTP for live inbox)"

    db.execute(
        """
        INSERT INTO email_logs (
            complaint_pk, recipient_email, sender_email, subject,
            body_text, eml_file, delivery_status, sent_at_ist
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (complaint_pk, recipient, sender, subject, body, eml_filename, delivery_status, timestamp_ist),
    )
    return delivery_status


# ---------------------------------------------------------------------------
# Database Layer (Normalized: roles, users, complaints, attachments,
#                 complaint_status_history, email_logs, smtp_settings)
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _seed_sample_data(conn):
    base_now = now_ist()

    role_map = {
        r[1]: r[0]
        for r in conn.execute("SELECT id, role_key FROM roles").fetchall()
    }

    # Strictly ONE super_admin; others are admin (Admin Officer), authority (Officer in Charge), user (Citizen)
    seed_users = [
        ("9999999999", "Chief Super Admin", "superadmin@cybercell.gov.in", "Super@Cyber2026!", "super_admin"),
        ("9888888888", "Insp. Rajesh Kumar", "admin.officer@cybercell.gov.in", "Admin@Cyber2026!", "admin"),
        ("9800000001", "The Officer in Charge", "oic@cybercell.gov.in", "Chief@Cyber2026!", "authority"),
        ("9876543210", "Aarav Sharma", "aarav.sharma@example.com", "Aarav@2026!", "user"),
        ("8765432109", "Priya Nair", "priya.nair@example.com", "Priya@2026!", "user"),
        ("7654321098", "Rohan Verma", "rohan.verma@example.com", "Rohan@2026!", "user"),
        ("6543210987", "Meera Iyer", "meera.iyer@example.com", "Meera@2026!", "user"),
    ]

    users_by_mobile = {}
    for mobile, full_name, email, pw, role_key in seed_users:
        created = format_ist(base_now - timedelta(days=20))
        cur = conn.execute(
            """
            INSERT INTO users (mobile_number, full_name, email, password_hash, role_id, created_at_ist)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (mobile, full_name, email, generate_password_hash(pw), role_map[role_key], created),
        )
        users_by_mobile[mobile] = (cur.lastrowid, full_name, email)

    seed_cases = [
        {
            "cmp_id": "CMP-A104F2",
            "mobile": "9876543210",
            "days_ago": 1,
            "inc_time": "10:15",
            "category": "Financial / UPI Fraud",
            "severity": "Critical",
            "title": "Unauthorized UPI Collect Scam of Rs. 48,500",
            "ioc": "refund.helpdesk@okaxis / +91-9811223344",
            "desc": "Received an SMS pretending to be an electricity disconnection notice and lost Rs. 48,500 after approving a collect request.",
            "status": "Reported",
            "authority": "Unassigned",
            "note": "",
            "resolution": "",
            "file_name": "upi_debit_statement.pdf",
            "file_kind": "pdf",
        },
        {
            "cmp_id": "CMP-B209E4",
            "mobile": "8765432109",
            "days_ago": 3,
            "inc_time": "14:40",
            "category": "Phishing / Social Engineering",
            "severity": "High",
            "title": "Spoofed Income Tax Portal Harvesting Credentials",
            "ioc": "https://itax-efiling-verify.example.invalid",
            "desc": "Phishing email offered an immediate tax refund and redirected to a lookalike login page capturing PAN and netbanking credentials.",
            "status": "Under Investigation",
            "authority": "Cyber Police — Insp. R. Sharma (Triage Unit)",
            "note": "CYB-T-2026-118",
            "resolution": "Domain registrar takedown initiated; bank alerts issued.",
            "file_name": "phishing_email_capture.png",
            "file_kind": "png",
        },
        {
            "cmp_id": "CMP-C318D7",
            "mobile": "7654321098",
            "days_ago": 5,
            "inc_time": "08:05",
            "category": "Ransomware / Malware",
            "severity": "Critical",
            "title": "Office Accounting Server Encrypted with .locked Extension",
            "ioc": "198.51.100.44 / ransom-desk@onion.invalid",
            "desc": "Small business workstation and NAS share became inaccessible with a ransom note demanding 0.4 BTC within 48 hours.",
            "status": "Escalated to External Agency",
            "authority": "CERT-In — Incident Analyst K. Iyer",
            "note": "CERT-IN-INC-2026-441",
            "resolution": "Isolated affected subnet and handed disk images to CERT-In forensics.",
            "file_name": "ransom_note_snapshot.pdf",
            "file_kind": "pdf",
        },
        {
            "cmp_id": "CMP-D427C1",
            "mobile": "6543210987",
            "days_ago": 7,
            "inc_time": "",
            "category": "Unauthorized Access / Account Takeover",
            "severity": "High",
            "title": "WhatsApp and Instagram Account Hijacked via SIM Swap",
            "ioc": "unknown-device@mumbai-ip / 203.0.113.19",
            "desc": "Mobile network dropped abruptly for 3 hours, after which contacts received fraudulent money requests from my accounts.",
            "status": "Evidence Analysis",
            "authority": "Telecom Nodal — ISP Trace Specialist",
            "note": "TSP-REF-772",
            "resolution": "CDR and SIM reissue records requested from telecom nodal officer.",
            "file_name": "sim_swap_screenshot.png",
            "file_kind": "png",
        },
        {
            "cmp_id": "CMP-E536B9",
            "mobile": "9876543210",
            "days_ago": 9,
            "inc_time": "19:20",
            "category": "Identity Theft",
            "severity": "Medium",
            "title": "Instant Loan App Issued Using Misused PAN Copy",
            "ioc": "fastcredit-kyc@example.invalid",
            "desc": "CIBIL alert revealed a Rs. 25,000 micro-loan disbursed under my PAN without my consent or OTP verification.",
            "status": "Resolved / Closed",
            "authority": "FinCrime Desk — Banking Fraud Liaison",
            "note": "FIN-2026-089",
            "resolution": "Lender cancelled fraudulent loan entry and updated credit bureau records.",
            "file_name": "cibil_dispute_letter.pdf",
            "file_kind": "pdf",
        },
        {
            "cmp_id": "CMP-F645A3",
            "mobile": "8765432109",
            "days_ago": 11,
            "inc_time": "22:10",
            "category": "Cyberbullying / Harassment",
            "severity": "Medium",
            "title": "Impersonation Profile Posting Defamatory Content",
            "ioc": "@fake.priya.alerts",
            "desc": "Anonymous social account cloned my public photographs and began messaging workplace colleagues with fabricated statements.",
            "status": "Resolved / Closed",
            "authority": "Cyber Police — SI P. Nair (Digital Crime Desk)",
            "note": "ITACT-SEC66D-204",
            "resolution": "Platform removed impersonation account following legal notice.",
            "file_name": "profile_evidence.png",
            "file_kind": "png",
        },
        {
            "cmp_id": "CMP-G75498",
            "mobile": "7654321098",
            "days_ago": 13,
            "inc_time": "16:30",
            "category": "Data Breach",
            "severity": "Critical",
            "title": "Customer Export CSV Exposed on Misconfigured Cloud Bucket",
            "ioc": "https://storage-public-leak.example.invalid/customers.csv",
            "desc": "Third-party vendor misconfiguration left 1,200 customer invoices publicly readable before being reported by a security researcher.",
            "status": "Escalated to External Agency",
            "authority": "I4C — Nodal Officer A. Deshmukh",
            "note": "I4C-HQ-2026-309",
            "resolution": "Bucket restricted; forensic audit launched with Officer in Charge oversight.",
            "file_name": "breach_audit_summary.pdf",
            "file_kind": "pdf",
        },
        {
            "cmp_id": "CMP-H86382",
            "mobile": "6543210987",
            "days_ago": 15,
            "inc_time": "11:45",
            "category": "Other",
            "severity": "Low",
            "title": "Suspicious QR Code Sticker Placed Over Merchant Standee",
            "ioc": "merchant.clone@ybl",
            "desc": "Local shopkeeper discovered a sticker pasted over the legitimate payment QR code routing small payments to an unknown account.",
            "status": "Under Investigation",
            "authority": "The Officer in Charge — Cyber Cell HQ",
            "note": "OIC-MON-2026-12",
            "resolution": "Monitoring UPI beneficiary freeze request with nodal bank.",
            "file_name": "qr_sticker_photo.png",
            "file_kind": "png",
        },
    ]

    for idx, c in enumerate(seed_cases):
        uid, full_name, email = users_by_mobile[c["mobile"]]
        tracking_id = f"{c['mobile']}-{c['cmp_id']}"
        created_dt = base_now - timedelta(days=c["days_ago"], hours=idx % 5)
        created_date_ist = created_dt.strftime("%Y-%m-%d")
        created_at_ist = format_ist(created_dt)
        updated_dt = created_dt + timedelta(hours=6) if c["status"] != "Reported" else created_dt
        updated_at_ist = format_ist(updated_dt)
        inc_display = format_incident_datetime_ist(created_date_ist, c["inc_time"])

        cur = conn.execute(
            """
            INSERT INTO complaints (
                complaint_id, tracking_id, user_id, category, severity, title,
                description, ioc_details, incident_date_ist, update_email, status,
                assigned_authority, assigned_officer_note, resolution,
                created_date_ist, created_at_ist, updated_at_ist
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                c["cmp_id"],
                tracking_id,
                uid,
                c["category"],
                c["severity"],
                c["title"],
                c["desc"],
                c["ioc"],
                inc_display,
                email,
                c["status"],
                c["authority"],
                c["note"],
                c["resolution"],
                created_date_ist,
                created_at_ist,
                updated_at_ist,
            ),
        )
        complaint_pk = cur.lastrowid

        if c["file_kind"] == "pdf":
            content = make_sample_pdf(
                f"Evidence File — {tracking_id}",
                f"{c['category']} | {c['title'][:62]}",
            )
            ext, mime = ".pdf", "application/pdf"
        else:
            palette = [(12, 114, 143), (180, 83, 9), (153, 27, 27), (20, 122, 84)]
            content = make_sample_png(*palette[idx % len(palette)])
            ext, mime = ".png", "image/png"

        stored_name = f"seed_{c['cmp_id'].lower()}{ext}"
        with open(os.path.join(EVIDENCE_DIR, stored_name), "wb") as fp:
            fp.write(content)

        conn.execute(
            """
            INSERT INTO attachments (
                complaint_pk, original_name, stored_name, mime_type,
                file_size, sha256_hash, uploaded_at_ist
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                complaint_pk,
                c["file_name"],
                stored_name,
                mime,
                len(content),
                hashlib.sha256(content).hexdigest(),
                created_at_ist,
            ),
        )

        # Log initial submission & email record
        conn.execute(
            """
            INSERT INTO complaint_status_history (
                complaint_pk, old_status, new_status, assigned_authority,
                remarks, updated_by, notified_email, notification_status, changed_at_ist
            ) VALUES (?, '', 'Reported', 'Unassigned', ?, ?, ?, ?, ?)
            """,
            (
                complaint_pk,
                "Initial complaint filed with verified digital evidence.",
                f"{full_name} ({c['mobile']})",
                email,
                f"Saved to Local Outbox for {email}",
                created_at_ist,
            ),
        )

        if c["status"] != "Reported":
            actor = (
                "The Officer in Charge (9800000001)"
                if c["authority"].startswith("The Officer") or c["status"] == "Escalated to External Agency"
                else "Insp. Rajesh Kumar (9888888888)"
            )
            conn.execute(
                """
                INSERT INTO complaint_status_history (
                    complaint_pk, old_status, new_status, assigned_authority,
                    remarks, updated_by, notified_email, notification_status, changed_at_ist
                ) VALUES (?, 'Reported', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    complaint_pk,
                    c["status"],
                    c["authority"],
                    c["resolution"] or f"Assigned to {c['authority']}",
                    actor,
                    email,
                    f"Saved to Local Outbox for {email}",
                    updated_at_ist,
                ),
            )
            conn.execute(
                """
                INSERT INTO email_logs (
                    complaint_pk, recipient_email, sender_email, subject,
                    body_text, eml_file, delivery_status, sent_at_ist
                ) VALUES (?, ?, ?, ?, ?, '', ?, ?)
                """,
                (
                    complaint_pk,
                    email,
                    "noreply@cybercell.gov.in",
                    f"[Cyber Cell] Status Update — {tracking_id} ({c['status']})",
                    (
                        f"Dear {full_name},\n\nYour complaint {tracking_id} was updated to '{c['status']}'.\n"
                        f"Assigned Authority: {c['authority']}\nRemarks: {c['resolution']}"
                    ),
                    f"Saved to Local Outbox for {email} (configure SMTP for live inbox)",
                    updated_at_ist,
                ),
            )


def init_db():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    os.makedirs(OUTBOX_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")

    # 1. roles — normalized roles lookup table
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role_key TEXT UNIQUE NOT NULL,
            role_name TEXT UNIQUE NOT NULL,
            description TEXT NOT NULL,
            level INTEGER NOT NULL
        )
        """
    )

    seed_roles = [
        ("user", "Citizen User", "File complaints, upload evidence, track own cases, export reports", 1),
        ("admin", "Admin Officer", "Triage cases, assign authorities, update statuses, manage users & add admin officers", 2),
        ("authority", "Higher Authority", "The Officer in Charge — Executive graphs, all admin rights, org oversight", 3),
        ("super_admin", "Super Admin", "Strictly ONE account — Full system control including SMTP & all role governance", 4),
    ]
    for rk, rn, desc, lvl in seed_roles:
        conn.execute(
            """
            INSERT OR IGNORE INTO roles (role_key, role_name, description, level)
            VALUES (?, ?, ?, ?)
            """,
            (rk, rn, desc, lvl),
        )

    # 2. users — NO username column; login uses 10-digit mobile_number; separate full_name column
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mobile_number TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role_id INTEGER NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0,
            created_at_ist TEXT NOT NULL,
            FOREIGN KEY (role_id) REFERENCES roles (id)
        )
        """
    )

    # Enforce strictly ONE Super Admin at the SQLite database level
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_single_super_admin_insert
        BEFORE INSERT ON users
        WHEN NEW.role_id = (SELECT id FROM roles WHERE role_key = 'super_admin')
          AND (SELECT COUNT(*) FROM users WHERE role_id = (SELECT id FROM roles WHERE role_key = 'super_admin')) >= 1
        BEGIN
            SELECT RAISE(ABORT, 'Only one Super Admin account is allowed in the system.');
        END;
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_single_super_admin_update
        BEFORE UPDATE OF role_id ON users
        WHEN NEW.role_id = (SELECT id FROM roles WHERE role_key = 'super_admin')
          AND OLD.role_id != (SELECT id FROM roles WHERE role_key = 'super_admin')
          AND (SELECT COUNT(*) FROM users WHERE role_id = (SELECT id FROM roles WHERE role_key = 'super_admin')) >= 1
        BEGIN
            SELECT RAISE(ABORT, 'Only one Super Admin account is allowed in the system.');
        END;
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_protect_super_admin_demotion
        BEFORE UPDATE OF role_id ON users
        WHEN OLD.role_id = (SELECT id FROM roles WHERE role_key = 'super_admin')
          AND NEW.role_id != OLD.role_id
        BEGIN
            SELECT RAISE(ABORT, 'The single Super Admin account cannot be demoted.');
        END;
        """
    )

    # 3. complaints
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS complaints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id TEXT UNIQUE NOT NULL,
            tracking_id TEXT UNIQUE NOT NULL,
            user_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            ioc_details TEXT DEFAULT '',
            incident_date_ist TEXT NOT NULL,
            update_email TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Reported',
            assigned_authority TEXT NOT NULL DEFAULT 'Unassigned',
            assigned_officer_note TEXT DEFAULT '',
            resolution TEXT DEFAULT '',
            created_date_ist TEXT NOT NULL,
            created_at_ist TEXT NOT NULL,
            updated_at_ist TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    # 4. attachments
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_pk INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT UNIQUE NOT NULL,
            mime_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            uploaded_at_ist TEXT NOT NULL,
            FOREIGN KEY (complaint_pk) REFERENCES complaints (id) ON DELETE CASCADE
        )
        """
    )

    # 5. complaint_status_history
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS complaint_status_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_pk INTEGER NOT NULL,
            old_status TEXT DEFAULT '',
            new_status TEXT NOT NULL,
            assigned_authority TEXT DEFAULT '',
            remarks TEXT DEFAULT '',
            updated_by TEXT NOT NULL,
            notified_email TEXT DEFAULT '',
            notification_status TEXT DEFAULT '',
            changed_at_ist TEXT NOT NULL,
            FOREIGN KEY (complaint_pk) REFERENCES complaints (id) ON DELETE CASCADE
        )
        """
    )

    # 6. email_logs — audit log & local outbox for every email sent on updates
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS email_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_pk INTEGER,
            recipient_email TEXT NOT NULL,
            sender_email TEXT NOT NULL,
            subject TEXT NOT NULL,
            body_text TEXT NOT NULL,
            eml_file TEXT DEFAULT '',
            delivery_status TEXT NOT NULL,
            sent_at_ist TEXT NOT NULL,
            FOREIGN KEY (complaint_pk) REFERENCES complaints (id) ON DELETE SET NULL
        )
        """
    )

    # 7. smtp_settings — optional live SMTP settings editable by Super Admin only
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS smtp_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            smtp_host TEXT DEFAULT '',
            smtp_port INTEGER DEFAULT 587,
            smtp_user TEXT DEFAULT '',
            smtp_pass TEXT DEFAULT '',
            smtp_from TEXT DEFAULT '',
            updated_at_ist TEXT DEFAULT ''
        )
        """
    )

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        _seed_sample_data(conn)

    conn.commit()
    conn.close()


def generate_unique_complaint_id(db):
    while True:
        candidate = f"CMP-{secrets.token_hex(3).upper()}"
        if db.execute("SELECT 1 FROM complaints WHERE complaint_id = ?", (candidate,)).fetchone() is None:
            return candidate


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    return db.execute(
        """
        SELECT u.id, u.mobile_number, u.full_name, u.email, u.created_at_ist,
               r.id AS role_id, r.role_key AS role, r.role_name, r.level AS role_level
        FROM users u
        JOIN roles r ON u.role_id = r.id
        WHERE u.id = ?
        """,
        (uid,),
    ).fetchone()


def home_endpoint_for_role(role_key):
    if role_key in EXECUTIVE_ROLE_KEYS:
        return "authority_dashboard"
    if role_key == "admin":
        return "admin_panel"
    return "dashboard"


def is_privileged(user):
    return user is not None and user["role"] in PRIVILEGED_ROLE_KEYS


def is_executive(user):
    return user is not None and user["role"] in EXECUTIVE_ROLE_KEYS


# ---------------------------------------------------------------------------
# CSRF, Idle-Aware 10-Min Session Expiry & Security Headers
# ---------------------------------------------------------------------------
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf():
    session_token = session.get("csrf_token", "")
    form_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    return bool(session_token and form_token and hmac.compare_digest(session_token, form_token))


@app.context_processor
def inject_globals():
    expires_at = session.get("expires_at")
    remaining = max(0, int(expires_at - time.time())) if expires_at else 0
    return {
        "csrf_token": get_csrf_token,
        "session_remaining_seconds": remaining,
        "session_duration_seconds": SESSION_DURATION_SECONDS,
        "current_ist_time": format_ist(),
        "today_ist_iso": today_ist_iso(),
    }


@app.before_request
def enforce_session_expiry():
    if request.endpoint in ("static", "favicon"):
        return None

    uid = session.get("user_id")
    if uid:
        now_ts = time.time()
        expires_at = session.get("expires_at", 0)
        if not expires_at or now_ts > expires_at:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Session expired after 10 minutes of inactivity."}), 401
            flash("Your session expired after 10 minutes of inactivity. Please sign in again.", "info")
            return redirect(url_for("index"))

        if request.endpoint != "session_status":
            session["expires_at"] = now_ts + SESSION_DURATION_SECONDS

    if request.method == "POST":
        if not verify_csrf():
            if request.path.startswith("/api/"):
                return jsonify({"error": "Invalid CSRF token"}), 403
            flash("Security check failed (invalid or expired CSRF token). Please retry.", "error")
            return redirect(request.referrer or url_for("index"))
    return None


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    if session.get("user_id"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_err):
    flash("Upload rejected: evidence file exceeds the 10 MB maximum size limit.", "error")
    return redirect(url_for("dashboard"))


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please sign in to access that page.", "error")
            return redirect(url_for("index"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    """Allows Admin Officers, Higher Authority, and Super Admin."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            flash("Please sign in with an authorized account.", "error")
            return redirect(url_for("index"))
        if not is_privileged(user):
            flash("Admin Officer, Higher Authority, or Super Admin access is required.", "error")
            return redirect(url_for("dashboard"))
        return fn(*args, **kwargs)

    return wrapper


def executive_required(fn):
    """Allows Higher Authority (The Officer in Charge) and Super Admin."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            flash("Please sign in to access the Executive Dashboard.", "error")
            return redirect(url_for("index"))
        if not is_executive(user):
            flash("Executive Command Dashboard is reserved for Higher Authority and Super Admin.", "error")
            return redirect(url_for(home_endpoint_for_role(user["role"])))
        return fn(*args, **kwargs)

    return wrapper


def super_admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user["role"] != "super_admin":
            flash("Only the Super Admin can modify SMTP mail server settings.", "error")
            return redirect(url_for(home_endpoint_for_role(user["role"] if user else "user")))
        return fn(*args, **kwargs)

    return wrapper


def start_authenticated_session(user_row):
    session.clear()
    session.permanent = True
    now_ts = time.time()
    session["user_id"] = user_row["id"]
    session["full_name"] = user_row["full_name"]
    session["mobile_number"] = user_row["mobile_number"]
    session["role"] = user_row["role_key"]
    session["login_at"] = now_ts
    session["expires_at"] = now_ts + SESSION_DURATION_SECONDS
    session["csrf_token"] = secrets.token_hex(32)


def fetch_complaints_with_details(db, where_clause="", params=()):
    return db.execute(
        f"""
        SELECT c.*,
               u.full_name AS reporter_name,
               u.mobile_number AS reporter_mobile,
               a.id AS attachment_id,
               a.original_name AS attachment_name,
               a.mime_type AS attachment_mime,
               a.file_size AS attachment_size,
               a.sha256_hash AS attachment_hash
        FROM complaints c
        JOIN users u ON c.user_id = u.id
        LEFT JOIN attachments a ON a.complaint_pk = c.id
        {where_clause}
        ORDER BY c.id DESC
        """,
        params,
    ).fetchall()


def fetch_assignable_roles(db):
    return db.execute(
        "SELECT id, role_key, role_name, description, level FROM roles WHERE role_key IN ('user', 'admin', 'authority') ORDER BY level ASC"
    ).fetchall()


def fetch_all_roles(db):
    return db.execute(
        "SELECT id, role_key, role_name, description, level FROM roles ORDER BY level DESC"
    ).fetchall()


def fetch_directory(db):
    return db.execute(
        """
        SELECT u.id, u.mobile_number, u.full_name, u.email, u.created_at_ist,
               r.role_key, r.role_name, r.level,
               COUNT(c.id) AS case_count
        FROM users u
        JOIN roles r ON u.role_id = r.id
        LEFT JOIN complaints c ON c.user_id = u.id
        GROUP BY u.id
        ORDER BY r.level DESC, u.id ASC
        """
    ).fetchall()


def compute_analytics(db, cases):
    by_status = {s: 0 for s in STATUSES}
    by_severity = {s: 0 for s in SEVERITIES}
    by_category = {c: 0 for c in CATEGORIES}
    by_authority = {}
    by_date = {}

    for c in cases:
        by_status[c["status"]] = by_status.get(c["status"], 0) + 1
        by_severity[c["severity"]] = by_severity.get(c["severity"], 0) + 1
        by_category[c["category"]] = by_category.get(c["category"], 0) + 1
        auth = c["assigned_authority"] or "Unassigned"
        short_auth = auth.split("—")[0].strip() if "—" in auth else auth
        by_authority[short_auth] = by_authority.get(short_auth, 0) + 1
        by_date[c["created_date_ist"]] = by_date.get(c["created_date_ist"], 0) + 1

    total = len(cases)
    resolved = by_status.get("Resolved / Closed", 0)
    unassigned = sum(1 for c in cases if c["assigned_authority"] == "Unassigned")
    user_total = db.execute(
        "SELECT COUNT(*) FROM users u JOIN roles r ON u.role_id = r.id WHERE r.role_key = 'user'"
    ).fetchone()[0]
    admin_total = db.execute(
        "SELECT COUNT(*) FROM users u JOIN roles r ON u.role_id = r.id WHERE r.role_key = 'admin'"
    ).fetchone()[0]
    auth_total = db.execute(
        "SELECT COUNT(*) FROM users u JOIN roles r ON u.role_id = r.id WHERE r.role_key = 'authority'"
    ).fetchone()[0]

    return {
        "total": total,
        "reported": by_status.get("Reported", 0),
        "active": sum(
            by_status.get(k, 0)
            for k in ("Under Investigation", "Evidence Analysis", "Escalated to External Agency")
        ),
        "resolved": resolved,
        "critical": by_severity.get("Critical", 0),
        "unassigned": unassigned,
        "resolution_rate": round((resolved / total) * 100, 1) if total else 0.0,
        "user_total": user_total,
        "admin_total": admin_total,
        "authority_total": auth_total,
        "charts": {
            "status": [{"label": k, "value": v} for k, v in by_status.items() if v > 0],
            "severity": [{"label": k, "value": v} for k, v in by_severity.items() if v > 0],
            "category": sorted(
                [{"label": k, "value": v} for k, v in by_category.items() if v > 0],
                key=lambda x: -x["value"],
            ),
            "authority": sorted(
                [{"label": k, "value": v} for k, v in by_authority.items()],
                key=lambda x: -x["value"],
            ),
            "timeline": sorted(
                [{"label": k, "value": v} for k, v in by_date.items()],
                key=lambda x: x["label"],
            ),
        },
    }


def _grouped_histories(db):
    hist_rows = db.execute("SELECT * FROM complaint_status_history ORDER BY id DESC").fetchall()
    histories = {}
    for h in hist_rows:
        histories.setdefault(h["complaint_pk"], []).append(h)
    return histories


# ---------------------------------------------------------------------------
# Public, Phone-Only Auth, Heartbeat & Tracking
# ---------------------------------------------------------------------------
@app.route("/favicon.ico")
def favicon():
    return ("", 204)


@app.route("/")
def index():
    user = current_user()
    if user:
        return redirect(url_for(home_endpoint_for_role(user["role"])))
    return render_template("index.html", active_tab="login", field_errors={}, form_data={})


@app.route("/api/session-status")
def session_status():
    user = current_user()
    if not user:
        return jsonify({"authenticated": False, "remaining_seconds": 0})
    expires_at = session.get("expires_at", 0)
    return jsonify(
        {
            "authenticated": time.time() <= expires_at,
            "full_name": user["full_name"],
            "role": user["role"],
            "remaining_seconds": max(0, int(expires_at - time.time())),
        }
    )


@app.route("/api/session-heartbeat", methods=["POST"])
def session_heartbeat():
    user = current_user()
    if not user:
        return jsonify({"authenticated": False}), 401
    session["expires_at"] = time.time() + SESSION_DURATION_SECONDS
    return jsonify({"authenticated": True, "remaining_seconds": SESSION_DURATION_SECONDS})


@app.route("/register", methods=["POST"])
def register():
    full_name = (request.form.get("full_name") or "").strip()
    mobile_number = (request.form.get("mobile_number") or "").strip()
    email = (request.form.get("email") or "").strip()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    form_data = {
        "full_name": full_name,
        "mobile_number": mobile_number,
        "email": email,
    }
    errors = {}

    err = validate_full_name(full_name)
    if err:
        errors["reg_full_name"] = err

    err = validate_mobile_number(mobile_number)
    if err:
        errors["reg_mobile_number"] = err

    err = validate_email(email, required=True)
    if err:
        errors["reg_email"] = err

    pw_errors = check_password_policy(password, full_name=full_name, mobile=mobile_number)
    if pw_errors:
        errors["reg_password"] = pw_errors[0]

    if confirm_password != password:
        errors["reg_confirm_password"] = "Passwords do not match."
    elif not confirm_password:
        errors["reg_confirm_password"] = "Please confirm your password."

    db = get_db()
    if "reg_mobile_number" not in errors:
        if db.execute("SELECT 1 FROM users WHERE mobile_number = ?", (mobile_number,)).fetchone():
            errors["reg_mobile_number"] = "This phone number is already registered."

    if errors:
        flash("Please fix the highlighted registration fields below.", "error")
        return (
            render_template(
                "index.html",
                active_tab="register",
                field_errors=errors,
                form_data=form_data,
            ),
            400,
        )

    citizen_role_id = db.execute("SELECT id FROM roles WHERE role_key = 'user'").fetchone()[0]
    cursor = db.execute(
        """
        INSERT INTO users (mobile_number, full_name, email, password_hash, role_id, created_at_ist)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (mobile_number, full_name, email, generate_password_hash(password), citizen_role_id, format_ist()),
    )
    new_user = db.execute(
        """
        SELECT u.*, r.role_key FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?
        """,
        (cursor.lastrowid,),
    ).fetchone()
    send_case_email(
        db,
        email,
        "[Cyber Cell] Citizen Account Created",
        (
            f"Dear {full_name},\n\n"
            f"Your account has been registered.\n"
            f"Login Phone Number (Unique ID): {mobile_number}\n"
            f"Role: Citizen User\n"
            f"Registered At: {format_ist()}\n"
        ),
    )
    db.commit()

    start_authenticated_session(new_user)
    flash(f"Welcome, {full_name}! Login Phone ID: {mobile_number}.", "success")
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["POST"])
def login():
    mobile_number = (request.form.get("mobile_number") or "").strip()
    password = request.form.get("password") or ""

    form_data = {"login_mobile": mobile_number}
    errors = {}

    err = validate_mobile_number(mobile_number)
    if err:
        errors["login_mobile"] = err

    if has_script_or_html(password):
        errors["login_password"] = "Password cannot contain HTML tags or script code."
    elif not password:
        errors["login_password"] = "Password is required."

    if errors:
        flash("Please correct the sign-in fields below.", "error")
        return (
            render_template(
                "index.html",
                active_tab="login",
                field_errors=errors,
                form_data=form_data,
            ),
            400,
        )

    db = get_db()
    user = db.execute(
        """
        SELECT u.*, r.role_key, r.role_name
        FROM users u
        JOIN roles r ON u.role_id = r.id
        WHERE u.mobile_number = ?
        """,
        (mobile_number,),
    ).fetchone()

    now_ts = time.time()
    if user and user["locked_until"] and user["locked_until"] > now_ts:
        wait_mins = max(1, int((user["locked_until"] - now_ts + 59) // 60))
        errors["login_password"] = (
            f"Account locked after repeated failed attempts. Try again in {wait_mins} min."
        )
        flash("Account locked for security. Please wait before retrying.", "error")
        return (
            render_template(
                "index.html",
                active_tab="login",
                field_errors=errors,
                form_data=form_data,
            ),
            429,
        )

    if user is None or not check_password_hash(user["password_hash"], password):
        if user is not None:
            new_attempts = user["failed_attempts"] + 1
            locked_until = now_ts + LOGIN_LOCK_SECONDS if new_attempts >= MAX_LOGIN_ATTEMPTS else 0
            db.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (new_attempts, locked_until, user["id"]),
            )
            db.commit()
            remaining = max(0, MAX_LOGIN_ATTEMPTS - new_attempts)
            errors["login_password"] = (
                "Too many failed attempts. Account locked for 5 minutes."
                if remaining == 0
                else f"Invalid credentials ({remaining} attempt(s) left before 5-minute lock)."
            )
        else:
            errors["login_password"] = "Invalid phone number or password."

        flash("Sign-in failed. Verify your phone number and password.", "error")
        return (
            render_template(
                "index.html",
                active_tab="login",
                field_errors=errors,
                form_data=form_data,
            ),
            401,
        )

    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
        (user["id"],),
    )
    db.commit()

    start_authenticated_session(user)
    flash(f"Signed in as {user['full_name']} ({user['role_name']}).", "success")
    return redirect(url_for(home_endpoint_for_role(user["role_key"])))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out safely.", "info")
    return redirect(url_for("index"))


@app.route("/track")
def track_page():
    return render_template("track.html", user=current_user())


def parse_composite_tracking_id(raw_id):
    cleaned = (raw_id or "").strip().upper().replace(" ", "")
    if has_script_or_html(cleaned) or not cleaned or len(cleaned) < 16:
        return None, None
    mobile = cleaned[:10]
    if not mobile.isdigit() or mobile[0] not in "6789":
        return None, None
    remainder = cleaned[10:].lstrip("-")
    if not remainder.startswith("CMP-") or len(remainder) != 10:
        return None, None
    return mobile, remainder


@app.route("/api/track/<path:tracking_id>")
def track_case_api(tracking_id):
    if has_script_or_html(tracking_id):
        return jsonify({"error": "Invalid characters in Tracking ID."}), 400

    mobile, complaint_id = parse_composite_tracking_id(tracking_id)
    if not mobile or not complaint_id:
        return (
            jsonify(
                {
                    "error": (
                        "Tracking ID must start with your 10-digit phone number (6-9...) "
                        "followed by Complaint ID (format: 9876543210-CMP-A1B2C3)."
                    )
                }
            ),
            400,
        )

    db = get_db()
    row = db.execute(
        """
        SELECT c.id, c.complaint_id, c.tracking_id, c.category, c.severity,
               c.title, c.incident_date_ist, c.status, c.assigned_authority,
               c.assigned_officer_note, c.resolution, c.created_at_ist,
               c.updated_at_ist
        FROM complaints c
        JOIN users u ON c.user_id = u.id
        WHERE u.mobile_number = ? AND UPPER(c.complaint_id) = ?
        """,
        (mobile, complaint_id),
    ).fetchone()

    if row is None:
        return jsonify({"error": "No complaint found for that Phone Number + Complaint ID."}), 404

    history = db.execute(
        """
        SELECT old_status, new_status, assigned_authority, remarks,
               updated_by, changed_at_ist
        FROM complaint_status_history
        WHERE complaint_pk = ?
        ORDER BY id DESC
        """,
        (row["id"],),
    ).fetchall()

    return jsonify(
        {
            "tracking_id": row["tracking_id"],
            "complaint_id": row["complaint_id"],
            "category": row["category"],
            "severity": row["severity"],
            "title": row["title"],
            "status": row["status"],
            "assigned_authority": row["assigned_authority"],
            "assigned_officer_note": row["assigned_officer_note"],
            "resolution": row["resolution"],
            "incident_date_ist": row["incident_date_ist"],
            "created_at_ist": row["created_at_ist"],
            "updated_at_ist": row["updated_at_ist"],
            "history": [dict(h) for h in history],
        }
    )


# ---------------------------------------------------------------------------
# Citizen Dashboard & Complaint Submission
# ---------------------------------------------------------------------------
def _render_dashboard(user, field_errors=None, form_data=None, status_code=200):
    db = get_db()
    my_cases = fetch_complaints_with_details(db, "WHERE c.user_id = ?", (user["id"],))
    stats = {
        "total": len(my_cases),
        "reported": sum(1 for c in my_cases if c["status"] == "Reported"),
        "active": sum(
            1
            for c in my_cases
            if c["status"]
            in ("Under Investigation", "Evidence Analysis", "Escalated to External Agency")
        ),
        "resolved": sum(1 for c in my_cases if c["status"] == "Resolved / Closed"),
    }
    defaults = {"update_email": user["email"] or ""}
    if form_data:
        defaults.update(form_data)
    return (
        render_template(
            "dashboard.html",
            user=user,
            cases=my_cases,
            stats=stats,
            categories=CATEGORIES,
            severities=SEVERITIES,
            field_errors=field_errors or {},
            form_data=defaults,
        ),
        status_code,
    )


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if is_privileged(user):
        return redirect(url_for(home_endpoint_for_role(user["role"])))
    return _render_dashboard(user)


@app.route("/submit_case", methods=["POST"])
@login_required
def submit_case():
    user = current_user()
    if is_privileged(user):
        return redirect(url_for(home_endpoint_for_role(user["role"])))

    category = (request.form.get("category") or "").strip()
    severity = (request.form.get("severity") or "").strip()
    title = (request.form.get("title") or "").strip()
    incident_date = (request.form.get("incident_date") or "").strip()
    incident_time = (request.form.get("incident_time") or "").strip()
    ioc_details = (request.form.get("ioc_details") or "").strip()
    update_email = (request.form.get("update_email") or "").strip()
    description = (request.form.get("description") or "").strip()

    form_data = {
        "category": category,
        "severity": severity,
        "title": title,
        "incident_date": incident_date,
        "incident_time": incident_time,
        "ioc_details": ioc_details,
        "update_email": update_email,
        "description": description,
    }
    errors = {}

    if category not in CATEGORIES:
        errors["category"] = "Please select a valid complaint category."
    if severity not in SEVERITIES:
        errors["severity"] = "Please select a valid severity level."

    for field, val, label, req, mn, mx in (
        ("title", title, "Incident Title", True, 5, 140),
        ("ioc_details", ioc_details, "Suspect / IOC Details", False, 0, 300),
        ("description", description, "Description", True, 15, 4000),
    ):
        err = validate_safe_text(val, label, required=req, min_len=mn, max_len=mx)
        if err:
            errors[field] = err

    err = validate_incident_date(incident_date)
    if err:
        errors["incident_date"] = err
    err = validate_incident_time(incident_time)
    if err:
        errors["incident_time"] = err
    err = validate_email(update_email, required=True)
    if err:
        errors["update_email"] = err

    evidence_err, evidence_meta = validate_evidence_file(request.files.get("evidence"))
    if evidence_err:
        errors["evidence"] = evidence_err

    if errors:
        flash("Complaint not submitted. Please fix the highlighted fields below.", "error")
        return _render_dashboard(user, field_errors=errors, form_data=form_data, status_code=400)

    db = get_db()
    complaint_id = generate_unique_complaint_id(db)
    tracking_id = f"{user['mobile_number']}-{complaint_id}"
    timestamp_ist = format_ist()
    date_iso_ist = today_ist_iso()
    incident_date_ist = format_incident_datetime_ist(incident_date, incident_time)

    stored_name = f"{uuid.uuid4().hex}{evidence_meta['ext']}"
    with open(os.path.join(app.config["UPLOAD_FOLDER"], stored_name), "wb") as fp:
        fp.write(evidence_meta["content"])

    cursor = db.execute(
        """
        INSERT INTO complaints (
            complaint_id, tracking_id, user_id, category, severity, title,
            description, ioc_details, incident_date_ist, update_email, status,
            assigned_authority, assigned_officer_note, resolution,
            created_date_ist, created_at_ist, updated_at_ist
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Reported', 'Unassigned', '', '', ?, ?, ?)
        """,
        (
            complaint_id,
            tracking_id,
            user["id"],
            category,
            severity,
            title,
            description,
            ioc_details,
            incident_date_ist,
            update_email,
            date_iso_ist,
            timestamp_ist,
            timestamp_ist,
        ),
    )
    complaint_pk = cursor.lastrowid

    db.execute(
        """
        INSERT INTO attachments (
            complaint_pk, original_name, stored_name, mime_type,
            file_size, sha256_hash, uploaded_at_ist
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            complaint_pk,
            evidence_meta["original_name"],
            stored_name,
            evidence_meta["mime_type"],
            evidence_meta["file_size"],
            evidence_meta["sha256_hash"],
            timestamp_ist,
        ),
    )

    email_status = send_case_email(
        db,
        update_email,
        f"[Cyber Cell] Complaint Registered — {tracking_id}",
        (
            f"Dear {user['full_name']},\n\n"
            f"Your cybercrime complaint has been registered.\n"
            f"Tracking ID: {tracking_id}\n"
            f"Category: {category} | Severity: {severity}\n"
            f"Incident: {incident_date_ist}\n"
            f"Logged At: {timestamp_ist}\n\n"
            f"Track your complaint anytime using your Tracking ID on the Track Case page."
        ),
        complaint_pk=complaint_pk,
    )

    db.execute(
        """
        INSERT INTO complaint_status_history (
            complaint_pk, old_status, new_status, assigned_authority,
            remarks, updated_by, notified_email, notification_status, changed_at_ist
        ) VALUES (?, '', 'Reported', 'Unassigned', ?, ?, ?, ?, ?)
        """,
        (
            complaint_pk,
            "Initial complaint registered with verified digital evidence.",
            f"{user['full_name']} ({user['mobile_number']})",
            update_email,
            email_status,
            timestamp_ist,
        ),
    )
    db.commit()

    flash(f"Complaint filed! Tracking ID: {tracking_id} — Email: {email_status}", "success")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Attachment Download & Printable / CSV Reports
# ---------------------------------------------------------------------------
@app.route("/attachments/<int:attachment_id>")
@login_required
def download_attachment(attachment_id):
    user = current_user()
    db = get_db()
    att = db.execute(
        """
        SELECT a.original_name, a.stored_name, a.mime_type, c.user_id
        FROM attachments a
        JOIN complaints c ON a.complaint_pk = c.id
        WHERE a.id = ?
        """,
        (attachment_id,),
    ).fetchone()

    if att is None:
        return jsonify({"error": "Attachment not found."}), 404
    if not is_privileged(user) and att["user_id"] != user["id"]:
        return jsonify({"error": "Forbidden: you do not have permission to access this file."}), 403

    safe_stored = os.path.basename(att["stored_name"])
    target_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_stored)
    if not os.path.isfile(target_path):
        return jsonify({"error": "Evidence file missing on server."}), 404

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        safe_stored,
        as_attachment=True,
        download_name=att["original_name"],
        mimetype=att["mime_type"],
    )


@app.route("/complaints/<complaint_id>/report")
@login_required
def complaint_report(complaint_id):
    user = current_user()
    if has_script_or_html(complaint_id):
        flash("Invalid complaint identifier.", "error")
        return redirect(url_for(home_endpoint_for_role(user["role"])))

    db = get_db()
    rows = fetch_complaints_with_details(
        db, "WHERE UPPER(c.complaint_id) = UPPER(?)", (complaint_id.strip(),)
    )
    if not rows:
        flash("Complaint not found.", "error")
        return redirect(url_for(home_endpoint_for_role(user["role"])))

    case = rows[0]
    if not is_privileged(user) and case["user_id"] != user["id"]:
        flash("Access denied: you can only view reports for your own complaints.", "error")
        return redirect(url_for("dashboard"))

    history = db.execute(
        "SELECT * FROM complaint_status_history WHERE complaint_pk = ? ORDER BY id ASC",
        (case["id"],),
    ).fetchall()

    return render_template(
        "report.html",
        user=user,
        case=case,
        history=history,
        generated_at_ist=format_ist(),
    )


def build_csv_response(rows, filename):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Tracking ID",
            "Complaint ID",
            "Reporter Name",
            "Reporter Phone",
            "Update Email",
            "Category",
            "Severity",
            "Title",
            "IOC Details",
            "Incident Date (IST)",
            "Status",
            "Assigned Authority",
            "Officer Note",
            "Resolution",
            "Evidence File",
            "Evidence SHA-256",
            "Logged At (IST)",
            "Last Updated (IST)",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                neutralize_csv_cell(r["tracking_id"]),
                neutralize_csv_cell(r["complaint_id"]),
                neutralize_csv_cell(r["reporter_name"]),
                neutralize_csv_cell(r["reporter_mobile"]),
                neutralize_csv_cell(r["update_email"]),
                neutralize_csv_cell(r["category"]),
                neutralize_csv_cell(r["severity"]),
                neutralize_csv_cell(r["title"]),
                neutralize_csv_cell(r["ioc_details"]),
                neutralize_csv_cell(r["incident_date_ist"]),
                neutralize_csv_cell(r["status"]),
                neutralize_csv_cell(r["assigned_authority"]),
                neutralize_csv_cell(r["assigned_officer_note"]),
                neutralize_csv_cell(r["resolution"]),
                neutralize_csv_cell(r["attachment_name"] or ""),
                neutralize_csv_cell(r["attachment_hash"] or ""),
                neutralize_csv_cell(r["created_at_ist"]),
                neutralize_csv_cell(r["updated_at_ist"]),
            ]
        )

    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.route("/dashboard/report.csv")
@login_required
def citizen_csv_report():
    user = current_user()
    if is_privileged(user):
        return redirect(url_for("admin_csv_report"))
    db = get_db()
    rows = fetch_complaints_with_details(db, "WHERE c.user_id = ?", (user["id"],))
    return build_csv_response(rows, f"my_complaints_{today_ist_iso()}.csv")


# ---------------------------------------------------------------------------
# Admin Triage, Executive Analytics, Role Management & Add Admin Officer
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_panel():
    user = current_user()
    db = get_db()
    all_cases = fetch_complaints_with_details(db)
    stats = compute_analytics(db, all_cases)
    return render_template(
        "admin.html",
        user=user,
        cases=all_cases,
        histories=_grouped_histories(db),
        stats=stats,
        categories=CATEGORIES,
        severities=SEVERITIES,
        statuses=STATUSES,
        authority_groups=AUTHORITY_GROUPS,
    )


@app.route("/authority")
@executive_required
def authority_dashboard():
    """Executive Command Dashboard for Higher Authority & Super Admin."""
    user = current_user()
    db = get_db()
    all_cases = fetch_complaints_with_details(db)
    analytics = compute_analytics(db, all_cases)
    return render_template(
        "authority.html",
        user=user,
        cases=all_cases,
        histories=_grouped_histories(db),
        analytics=analytics,
        directory=fetch_directory(db),
        assignable_roles=fetch_assignable_roles(db),
        categories=CATEGORIES,
        severities=SEVERITIES,
        statuses=STATUSES,
        authority_groups=AUTHORITY_GROUPS,
    )


@app.route("/manage/users")
@admin_required
def manage_users():
    user = current_user()
    db = get_db()
    return render_template(
        "manage_users.html",
        user=user,
        directory=fetch_directory(db),
        roles=fetch_all_roles(db),
        assignable_roles=fetch_assignable_roles(db),
        field_errors={},
        form_data={},
    )


@app.route("/manage/users/create", methods=["POST"])
@admin_required
def create_staff_user():
    actor = current_user()
    full_name = (request.form.get("full_name") or "").strip()
    mobile_number = (request.form.get("mobile_number") or "").strip()
    email = (request.form.get("email") or "").strip()
    role_key = (request.form.get("role_key") or "admin").strip()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    form_data = {
        "full_name": full_name,
        "mobile_number": mobile_number,
        "email": email,
        "role_key": role_key,
    }
    errors = {}

    err = validate_full_name(full_name)
    if err:
        errors["new_full_name"] = err
    err = validate_mobile_number(mobile_number)
    if err:
        errors["new_mobile_number"] = err
    err = validate_email(email, required=True)
    if err:
        errors["new_email"] = err

    if role_key == "super_admin":
        errors["new_role_key"] = "Only ONE Super Admin is permitted in the system."
    elif role_key not in ASSIGNABLE_ROLE_KEYS:
        errors["new_role_key"] = "Select a valid role (Admin Officer, Higher Authority, or Citizen User)."

    pw_errors = check_password_policy(password, full_name=full_name, mobile=mobile_number)
    if pw_errors:
        errors["new_password"] = pw_errors[0]
    if confirm_password != password:
        errors["new_confirm_password"] = "Passwords do not match."

    db = get_db()
    if "new_mobile_number" not in errors:
        if db.execute("SELECT 1 FROM users WHERE mobile_number = ?", (mobile_number,)).fetchone():
            errors["new_mobile_number"] = "This phone number is already registered."

    if errors:
        flash("Account not created. Fix the highlighted fields below.", "error")
        return (
            render_template(
                "manage_users.html",
                user=actor,
                directory=fetch_directory(db),
                roles=fetch_all_roles(db),
                assignable_roles=fetch_assignable_roles(db),
                field_errors=errors,
                form_data=form_data,
            ),
            400,
        )

    role_row = db.execute("SELECT id, role_name FROM roles WHERE role_key = ?", (role_key,)).fetchone()
    db.execute(
        """
        INSERT INTO users (mobile_number, full_name, email, password_hash, role_id, created_at_ist)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (mobile_number, full_name, email, generate_password_hash(password), role_row["id"], format_ist()),
    )
    email_status = send_case_email(
        db,
        email,
        f"[Cyber Cell] Account Provisioned — {role_row['role_name']}",
        (
            f"Dear {full_name},\n\n"
            f"An account has been created for you by {actor['full_name']} ({actor['role_name']}).\n"
            f"Role: {role_row['role_name']}\n"
            f"Login Phone Number: {mobile_number}\n"
            f"Created At: {format_ist()}\n"
        ),
    )
    db.commit()

    flash(
        f"Created {role_row['role_name']} account for {full_name} ({mobile_number}). Email: {email_status}",
        "success",
    )
    return redirect(url_for("manage_users"))


@app.route("/manage/users/<int:target_user_id>/role", methods=["POST"])
@admin_required
def update_user_role(target_user_id):
    actor = current_user()
    new_role_key = (request.form.get("role_key") or "").strip()

    if new_role_key == "super_admin":
        flash("Blocked: Only ONE Super Admin is permitted in the system.", "error")
        return redirect(url_for("manage_users"))
    if new_role_key not in ASSIGNABLE_ROLE_KEYS:
        flash("Invalid target role selected.", "error")
        return redirect(url_for("manage_users"))

    db = get_db()
    target = db.execute(
        """
        SELECT u.id, u.full_name, u.mobile_number, u.email, r.role_key AS old_role_key, r.role_name AS old_role_name
        FROM users u
        JOIN roles r ON u.role_id = r.id
        WHERE u.id = ?
        """,
        (target_user_id,),
    ).fetchone()
    if target is None:
        flash("User not found.", "error")
        return redirect(url_for("manage_users"))

    if target["old_role_key"] == "super_admin":
        flash("Blocked: The single Super Admin account cannot be modified or demoted.", "error")
        return redirect(url_for("manage_users"))

    if target["id"] == actor["id"]:
        flash("You cannot change your own role while signed in.", "error")
        return redirect(url_for("manage_users"))

    new_role = db.execute(
        "SELECT id, role_name FROM roles WHERE role_key = ?", (new_role_key,)
    ).fetchone()

    try:
        db.execute("UPDATE users SET role_id = ? WHERE id = ?", (new_role["id"], target_user_id))
    except sqlite3.IntegrityError as exc:
        flash(f"Role update blocked by database policy: {exc}", "error")
        return redirect(url_for("manage_users"))

    email_status = send_case_email(
        db,
        target["email"],
        f"[Cyber Cell] Role Updated — {new_role['role_name']}",
        (
            f"Dear {target['full_name']},\n\n"
            f"Your portal access role has been updated by {actor['full_name']} ({actor['role_name']}).\n"
            f"Previous Role: {target['old_role_name']}\n"
            f"New Role: {new_role['role_name']}\n"
            f"Updated At: {format_ist()}\n"
        ),
    )
    db.commit()

    flash(
        f"Updated {target['full_name']} ({target['mobile_number']}) to {new_role['role_name']}. Email: {email_status}",
        "success",
    )
    return redirect(url_for("manage_users"))


@app.route("/admin/update/<int:complaint_pk>", methods=["POST"])
@admin_required
def admin_update_case(complaint_pk):
    user = current_user()
    return_to = request.form.get("return_to", "")
    redirect_target = (
        url_for("authority_dashboard")
        if return_to == "authority" and is_executive(user)
        else url_for("admin_panel")
    )

    assigned_authority = (request.form.get("assigned_authority") or "Unassigned").strip()
    assigned_officer_note = (request.form.get("assigned_officer_note") or "").strip()
    new_status = (request.form.get("status") or "Reported").strip()
    resolution = (request.form.get("resolution") or "").strip()

    errors = []
    if assigned_authority not in ALL_AUTHORITIES:
        errors.append("Please choose a valid authority from the list.")
    if new_status not in STATUSES:
        errors.append("Please select a valid case status.")
    note_err = validate_safe_text(assigned_officer_note, "Reference", required=False, max_len=140)
    if note_err:
        errors.append(note_err)
    res_err = validate_safe_text(resolution, "Resolution Remarks", required=False, max_len=2000)
    if res_err:
        errors.append(res_err)

    if errors:
        flash("Update blocked: " + " ".join(errors), "error")
        return redirect(redirect_target)

    db = get_db()
    row = db.execute("SELECT * FROM complaints WHERE id = ?", (complaint_pk,)).fetchone()
    if row is None:
        flash("Complaint not found.", "error")
        return redirect(redirect_target)

    old_status = row["status"]
    timestamp_ist = format_ist()

    db.execute(
        """
        UPDATE complaints
        SET assigned_authority = ?,
            assigned_officer_note = ?,
            status = ?,
            resolution = ?,
            updated_at_ist = ?
        WHERE id = ?
        """,
        (assigned_authority, assigned_officer_note, new_status, resolution, timestamp_ist, complaint_pk),
    )

    email_status = send_case_email(
        db,
        row["update_email"],
        f"[Cyber Cell] Case Update — {row['tracking_id']} ({new_status})",
        (
            f"Hello,\n\n"
            f"There is a new update on your complaint {row['tracking_id']}.\n"
            f"Previous Status: {old_status}\n"
            f"New Status: {new_status}\n"
            f"Assigned Authority: {assigned_authority}\n"
            f"Reference: {assigned_officer_note or 'N/A'}\n"
            f"Remarks: {resolution or 'No remarks yet.'}\n"
            f"Updated By: {user['full_name']} ({user['role_name']})\n"
            f"Updated At: {timestamp_ist}\n"
        ),
        complaint_pk=complaint_pk,
    )

    db.execute(
        """
        INSERT INTO complaint_status_history (
            complaint_pk, old_status, new_status, assigned_authority,
            remarks, updated_by, notified_email, notification_status, changed_at_ist
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            complaint_pk,
            old_status,
            new_status,
            assigned_authority,
            resolution or f"Assigned to {assigned_authority}",
            f"{user['full_name']} ({user['mobile_number']})",
            row["update_email"],
            email_status,
            timestamp_ist,
        ),
    )
    db.commit()

    flash(
        f"Updated {row['tracking_id']} to '{new_status}'. Email: {email_status}",
        "success",
    )
    return redirect(redirect_target)


# ---------------------------------------------------------------------------
# Email Outbox Viewer & Super Admin SMTP Settings
# ---------------------------------------------------------------------------
@app.route("/emails")
@admin_required
def email_outbox():
    user = current_user()
    db = get_db()
    logs = db.execute(
        """
        SELECT e.*, c.tracking_id
        FROM email_logs e
        LEFT JOIN complaints c ON e.complaint_pk = c.id
        ORDER BY e.id DESC
        """
    ).fetchall()
    smtp_row = db.execute("SELECT * FROM smtp_settings WHERE id = 1").fetchone()
    cfg = get_smtp_config(db)
    return render_template(
        "emails.html",
        user=user,
        logs=logs,
        smtp_row=smtp_row,
        smtp_active_source=cfg["source"],
        smtp_active_host=cfg["host"],
    )


@app.route("/emails/download/<filename>")
@admin_required
def download_eml(filename):
    safe_name = os.path.basename(filename.replace("\\", "/"))
    target = os.path.join(OUTBOX_DIR, safe_name)
    if not os.path.isfile(target) or not safe_name.endswith(".eml"):
        return jsonify({"error": "Email file not found"}), 404
    return send_from_directory(OUTBOX_DIR, safe_name, as_attachment=True)


@app.route("/emails/smtp-config", methods=["POST"])
@super_admin_required
def save_smtp_config():
    host = (request.form.get("smtp_host") or "").strip()
    port_raw = (request.form.get("smtp_port") or "587").strip()
    smtp_user = (request.form.get("smtp_user") or "").strip()
    smtp_pass = request.form.get("smtp_pass") or ""
    smtp_from = (request.form.get("smtp_from") or "").strip()

    for label, val in (("SMTP Host", host), ("SMTP User", smtp_user), ("From Email", smtp_from)):
        err = validate_safe_text(val, label, required=False, max_len=140)
        if err:
            flash(err, "error")
            return redirect(url_for("email_outbox"))

    if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
        flash("SMTP Port must be a number between 1 and 65535.", "error")
        return redirect(url_for("email_outbox"))

    db = get_db()
    existing = db.execute("SELECT smtp_pass FROM smtp_settings WHERE id = 1").fetchone()
    final_pass = smtp_pass if smtp_pass else (existing["smtp_pass"] if existing else "")

    db.execute(
        """
        INSERT INTO smtp_settings (id, smtp_host, smtp_port, smtp_user, smtp_pass, smtp_from, updated_at_ist)
        VALUES (1, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            smtp_host = excluded.smtp_host,
            smtp_port = excluded.smtp_port,
            smtp_user = excluded.smtp_user,
            smtp_pass = excluded.smtp_pass,
            smtp_from = excluded.smtp_from,
            updated_at_ist = excluded.updated_at_ist
        """,
        (host, int(port_raw), smtp_user, final_pass, smtp_from, format_ist()),
    )
    db.commit()
    flash("SMTP settings saved. Case update emails will now attempt live delivery.", "success")
    return redirect(url_for("email_outbox"))


@app.route("/emails/test", methods=["POST"])
@super_admin_required
def send_test_email():
    to_email = (request.form.get("test_email") or "").strip()
    err = validate_email(to_email, required=True)
    if err:
        flash(err, "error")
        return redirect(url_for("email_outbox"))

    db = get_db()
    status = send_case_email(
        db,
        to_email,
        "[Cyber Cell] SMTP Test Notification",
        f"This is a test email from the Cyber Cell Portal.\nSent At: {format_ist()}",
    )
    db.commit()
    flash(f"Test email triggered: {status}", "info")
    return redirect(url_for("email_outbox"))


# ---------------------------------------------------------------------------
# Filtered Admin Exports
# ---------------------------------------------------------------------------
def _filtered_admin_cases(db):
    q = (request.args.get("q") or "").strip().lower()
    cat = (request.args.get("category") or "").strip().lower()
    st = (request.args.get("status") or "").strip().lower()
    from_date = (request.args.get("from_date") or "").strip()
    to_date = (request.args.get("to_date") or "").strip()

    all_cases = fetch_complaints_with_details(db)
    filtered = []
    for c in all_cases:
        if q:
            haystack = " ".join(
                [
                    c["tracking_id"] or "",
                    c["complaint_id"] or "",
                    c["category"] or "",
                    c["ioc_details"] or "",
                    c["reporter_mobile"] or "",
                    c["reporter_name"] or "",
                ]
            ).lower()
            if q not in haystack:
                continue
        if cat and (c["category"] or "").lower() != cat:
            continue
        if st and (c["status"] or "").lower() != st:
            continue
        if from_date and (c["created_date_ist"] or "") < from_date:
            continue
        if to_date and (c["created_date_ist"] or "") > to_date:
            continue
        filtered.append(c)
    return filtered


@app.route("/admin/report.csv")
@admin_required
def admin_csv_report():
    return build_csv_response(_filtered_admin_cases(get_db()), f"cybercell_cases_{today_ist_iso()}.csv")


@app.route("/admin/report/summary")
@admin_required
def admin_summary_report():
    user = current_user()
    rows = _filtered_admin_cases(get_db())

    by_category, by_status, by_authority = {}, {}, {}
    for c in rows:
        by_category[c["category"]] = by_category.get(c["category"], 0) + 1
        by_status[c["status"]] = by_status.get(c["status"], 0) + 1
        by_authority[c["assigned_authority"]] = by_authority.get(c["assigned_authority"], 0) + 1

    return render_template(
        "admin_summary_report.html",
        user=user,
        cases=rows,
        by_category=sorted(by_category.items(), key=lambda x: -x[1]),
        by_status=sorted(by_status.items(), key=lambda x: -x[1]),
        by_authority=sorted(by_authority.items(), key=lambda x: -x[1]),
        filters={
            "q": request.args.get("q", ""),
            "category": request.args.get("category", ""),
            "status": request.args.get("status", ""),
            "from_date": request.args.get("from_date", ""),
            "to_date": request.args.get("to_date", ""),
        },
        generated_at_ist=format_ist(),
    )


def detect_lan_ip():
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Does not send packets; selects the outbound LAN interface IP
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            ip = "127.0.0.1"
    finally:
        s.close()
    return ip


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    lan_ip = detect_lan_ip()
    print("=" * 60)
    print("  Cybercrime Reporting & Case Management Portal")
    print("=" * 60)
    print(f"  Local Loopback URL : http://127.0.0.1:{port}")
    print(f"  Network (LAN) URL  : http://{lan_ip}:{port}")
    print("=" * 60)
    print("  Share the Network (LAN) URL with devices on the same Wi-Fi/LAN.")
    print("  Press CTRL+C to stop the server.")
    print("=" * 60)
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
