import base64
import hashlib
import hmac
import json
import os
import re
import smtplib
import time
from typing import Iterable, Optional

from fastapi import Header, HTTPException
from sqlalchemy.orm import Session

from app.config import AUTH_SECRET, SMTP_HOST, SMTP_PASS, SMTP_PORT, SMTP_USER
from app.models import DBUserAccount

ALLOWED_ROLES = {"analyst", "reviewer", "admin"}


def normalize_org_key(org_name: Optional[str]) -> str:
    cleaned = re.sub(r"\s+", " ", (org_name or "").strip().lower())
    return cleaned if cleaned else "default"


def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, expected = stored_hash.split("$", 1)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(actual, expected)


def hash_otp(email: str, otp_code: str) -> str:
    msg = f"{email.strip().lower()}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(AUTH_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def validate_email_format(email: str) -> str:
    cleaned = (email or "").strip().lower()
    if not re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", cleaned):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    return cleaned


def normalize_role(role: Optional[str]) -> str:
    cleaned = (role or "analyst").strip().lower()
    if cleaned in ALLOWED_ROLES:
        return cleaned
    return "analyst"


def normalize_actor(actor: Optional[str]) -> str:
    cleaned = (actor or "").strip().lower()
    return cleaned if cleaned else "system@certiverify.ai"


def issue_access_token(
    email: str,
    role: str,
    company: str = "",
    org_key: Optional[str] = None,
    ttl_seconds: int = 86_400,
) -> str:
    resolved_org = normalize_org_key(org_key or company)
    payload = {
        "sub": email.strip().lower(),
        "role": normalize_role(role),
        "company": (company or "").strip(),
        "org_key": resolved_org,
        "exp": int(time.time()) + int(ttl_seconds),
    }
    raw = (
        base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def verify_bearer_token(token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    raw_token = token.strip()
    if raw_token.lower().startswith("bearer "):
        raw_token = raw_token[7:].strip()
    if "." not in raw_token:
        return None
    payload_b64, sig = raw_token.rsplit(".", 1)
    expected_sig = hmac.new(AUTH_SECRET.encode("utf-8"), payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid authentication token signature.")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed authentication token.") from exc
    if int(claims.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Authentication token has expired.")
    return claims


def resolve_org_key(
    explicit_org: Optional[str] = None,
    authorization: Optional[str] = None,
    actor_email: Optional[str] = None,
    db: Optional[Session] = None,
) -> str:
    claims = verify_bearer_token(authorization)
    if claims:
        email = (claims.get("sub") or "").strip().lower()
        if db and email:
            user = db.query(DBUserAccount).filter(DBUserAccount.email == email).first()
            if user:
                return normalize_org_key(user.org_key or user.company_or_college)
        if claims.get("org_key"):
            return normalize_org_key(claims.get("org_key"))
        if claims.get("company"):
            return normalize_org_key(claims.get("company"))
    if db and actor_email:
        user = db.query(DBUserAccount).filter(DBUserAccount.email == actor_email.strip().lower()).first()
        if user:
            return normalize_org_key(user.org_key or user.company_or_college)
    return normalize_org_key(explicit_org)


def resolve_role(
    explicit_role: Optional[str] = None,
    authorization: Optional[str] = None,
    actor_email: Optional[str] = None,
    db: Optional[Session] = None,
) -> str:
    claims = verify_bearer_token(authorization)
    if claims:
        email = (claims.get("sub") or "").strip().lower()
        if db and email:
            user = db.query(DBUserAccount).filter(DBUserAccount.email == email).first()
            if user:
                return normalize_role(user.role)
        return normalize_role(claims.get("role"))
    if db and actor_email:
        user = db.query(DBUserAccount).filter(DBUserAccount.email == actor_email.strip().lower()).first()
        if user:
            return normalize_role(user.role)
    return normalize_role(explicit_role)


def require_role(role: Optional[str], allowed_roles: Iterable[str], action_label: str) -> str:
    resolved = normalize_role(role)
    allowed = {r.strip().lower() for r in allowed_roles}
    if resolved not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Role '{resolved}' is not authorized to {action_label}. Required: {', '.join(sorted(allowed))}.",
        )
    return resolved


def get_bearer_header(authorization: Optional[str] = Header(default=None)) -> Optional[str]:
    return authorization


def send_otp_gmail(recipient_email: str, otp_code: str) -> None:
    if not SMTP_HOST or not SMTP_USER or not SMTP_PASS:
        return
    msg = (
        f"Subject: CertiVerify Password Reset OTP\r\n"
        f"From: {SMTP_USER}\r\n"
        f"To: {recipient_email}\r\n\r\n"
        f"Your CertiVerify verification code is: {otp_code}\r\n"
        f"This code expires in 10 minutes.\r\n"
    )
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, [recipient_email], msg.encode("utf-8"))