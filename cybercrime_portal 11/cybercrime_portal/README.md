# Cybercrime Reporting & Case Management Portal (v4)

A secure, ready-to-run Cybercrime Reporting & Case Management Portal built with **Python (Flask)**, **SQLite**, **HTML**, **CSS**, and **Vanilla JavaScript**.

## What's New in v4
1. **Phone-Number-Only Login + Separate Full Name Column:** Removed `username` completely from forms and the `users` table. Everyone registers with a separate **Full Name** (`full_name`) and signs in strictly using their **10-digit Phone Number** (`6–9`, strictly capped at 10 digits).
2. **Real Email Notification Engine & Outbox (`/emails`):** Sends multipart HTML + plain-text emails on complaint filing, status/authority updates, role promotions, and new Admin Officer creation. Uses live **SMTP** (env vars or Super Admin UI) when configured; always saves a real `.eml` file inside `outbox/` and logs every message in `email_logs` for immediate offline inspection.
3. **Normalized `roles` Table in SQLite:** Separate `roles` table linked by `users.role_id` foreign key with 4 hierarchy levels:
   - **Level 1 — Citizen User (`user`)**
   - **Level 2 — Admin Officer (`admin`)**
   - **Level 3 — Higher Authority (`authority` — The Officer in Charge)**
   - **Level 4 — Super Admin (`super_admin`)**
4. **Admin Rights to Promote/Assign Roles & Add New Admin Officers (`/manage/users`):** Admin Officers, Higher Authority, and the Super Admin can promote/update any non-Super-Admin user between `Citizen User`, `Admin Officer`, and `Higher Authority`, and create new Admin Officers with automatic email alerts.
5. **Strictly ONE Super Admin Only:** Enforced at **both** the Python layer **and** SQLite database triggers (`BEFORE INSERT`, `BEFORE UPDATE` blocking any 2nd Super Admin or demotion of the Super Admin).

## Pre-Generated Accounts (Login with 10-Digit Phone Number)

| Role | Full Name | Phone ID | Password |
| :--- | :--- | :--- | :--- |
| **Super Admin (ONLY ONE)** | Chief Super Admin | `9999999999` | `Super@Cyber2026!` |
| **Higher Authority** | The Officer in Charge | `9800000001` | `Chief@Cyber2026!` |
| **Admin Officer** | Insp. Rajesh Kumar | `9888888888` | `Admin@Cyber2026!` |
| **Citizen User** | Aarav Sharma | `9876543210` | `Aarav@2026!` |
| **Citizen User** | Priya Nair | `8765432109` | `Priya@2026!` |
| **Citizen User** | Rohan Verma | `7654321098` | `Rohan@2026!` |
| **Citizen User** | Meera Iyer | `6543210987` | `Meera@2026!` |

Sample Tracking ID for `/track`: **`9876543210-CMP-A104F2`**

## Quick Start

### Windows PowerShell
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

## Enabling Live Inbox Email Delivery (Optional)
Sign in as **Super Admin** (`9999999999` / `Super@Cyber2026!`) → open **Email Log** (`/emails`) → configure SMTP (for Gmail: host `smtp.gmail.com`, port `587`, your Gmail address, and a 16-char Google **App Password**) → click **Save SMTP Settings** and **Send Test Email**. Or set environment variables `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM`.

## Database Tables (`cybercrime.db`)
1. **`roles`** — `id`, `role_key` (UNIQUE), `role_name`, `description`, `level`
2. **`users`** — `id`, `mobile_number` (UNIQUE Login ID), `full_name`, `email`, `password_hash`, `role_id` (FK → `roles.id`), lockout fields, `created_at_ist`
3. **`complaints`** — `id`, `complaint_id`, `tracking_id` (`<phone>-<complaint_id>`), `user_id` (FK → `users.id`), category, severity, title, description, IOCs, `incident_date_ist`, `update_email`, status, `assigned_authority`, resolution, IST dates
4. **`attachments`** — `id`, `complaint_pk` (FK → `complaints.id`), original name, UUID `stored_name`, MIME, size (max 10 MB), SHA-256 hash, `uploaded_at_ist`
5. **`complaint_status_history`** — full IST audit log of status & authority changes
6. **`email_logs`** — every generated/sent email with recipient, subject, body, `.eml` file link, delivery status, and IST timestamp
7. **`smtp_settings`** — optional live SMTP config (Super Admin only)
