import hashlib, hmac, secrets, smtplib
from email.message import EmailMessage
from typing import Optional
from fastapi import HTTPException
from app.config import ALLOWED_ROLES, AUTH_SECRET, SMTP_FROM, SMTP_HOST, SMTP_PASS, SMTP_PORT, SMTP_USER

def normalize_role(role: Optional[str]) -> str:
    c = (role or "reviewer").strip().lower()
    m = {"senior qa compliance officer": "reviewer", "qa reviewer": "reviewer", "reviewer": "reviewer", "admin": "admin", "administrator": "admin", "analyst": "analyst", "qa analyst": "analyst"}
    r = m.get(c, c)
    return r if r in ALLOWED_ROLES else "reviewer"

def require_role(role: Optional[str], allowed: set[str], action_label: str) -> str:
    r = normalize_role(role)
    if r not in allowed:
        raise HTTPException(status_code=403, detail=f"Role {r} not allowed to {action_label}.")
    return r

def hash_password(p: str) -> str:
    s = secrets.token_hex(16)
    d = hashlib.pbkdf2_hmac("sha256", p.encode(), s.encode(), 120_000).hex()
    return f"{s}${d}"

def verify_password(p: str, h: str) -> bool:
    if not h or "$" not in h:
        return False
    s, exp = h.split("$", 1)
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", p.encode(), s.encode(), 120_000).hex(), exp)

def hash_otp(email: str, otp: str) -> str:
    return hashlib.sha256(f"{email.strip().lower()}:{otp}:{AUTH_SECRET}".encode()).hexdigest()

def validate_email_format(email: str) -> str:
    c = (email or "").strip().lower()
    if "@" not in c or "." not in c.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Invalid email.")
    return c

def normalize_actor(actor: Optional[str]) -> str:
    c = (actor or "").strip()
    return c if c else "qa.operator@certiverify.ai"

def send_otp_gmail(recipient_email: str, otp_code: str) -> None:
    if not SMTP_USER or not SMTP_PASS:
        raise HTTPException(status_code=503, detail="SMTP not configured.")
    msg = EmailMessage()
    msg["Subject"] = "CertiVerify AI — Password Reset OTP"
    msg["From"] = SMTP_FROM
    msg["To"] = recipient_email
    msg.set_content(f"Your CertiVerify AI password reset OTP is: {otp_code}")
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as srv:
            srv.starttls()
            srv.login(SMTP_USER, SMTP_PASS)
            srv.send_message(msg)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))
