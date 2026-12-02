from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DBUserAccount(Base):
    __tablename__ = "user_accounts"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    email = Column(String(160), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    company_or_college = Column(String(160), nullable=False)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    role = Column(String(30), nullable=False, default="analyst")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBPasswordOTP(Base):
    __tablename__ = "password_otps"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(160), nullable=False, index=True)
    otp_hash = Column(String(128), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBSpecRule(Base):
    __tablename__ = "spec_rules"

    id = Column(Integer, primary_key=True, index=True)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    standard = Column(String(80), nullable=False, index=True)
    material_keyword = Column(String(120), nullable=False, default="*")
    parameter_name = Column(String(120), nullable=False)
    min_value = Column(Float, nullable=True)
    max_value = Column(Float, nullable=True)
    unit = Column(String(40), nullable=False, default="")
    active = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBBatchRecord(Base):
    __tablename__ = "batch_records"

    id = Column(Integer, primary_key=True, index=True)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    batch_id = Column(String(80), unique=True, nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    supplier = Column(String(160), nullable=False, default="Unknown")
    material_name = Column(String(160), nullable=False, default="Material")
    status = Column(String(40), nullable=False, index=True)
    verdict = Column(String(255), nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    confidence_score = Column(Integer, nullable=False, default=0)
    parameters_json = Column(Text, nullable=False, default="[]")
    deviations_json = Column(Text, nullable=False, default="[]")
    capa_json = Column(Text, nullable=False, default="[]")
    sha256_hash = Column(String(128), nullable=False)
    timestamp = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBBatchAlert(Base):
    __tablename__ = "batch_alerts"

    id = Column(Integer, primary_key=True, index=True)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    batch_id = Column(String(80), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="MEDIUM")
    message = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="OPEN")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBBatchSignature(Base):
    __tablename__ = "batch_signatures"

    id = Column(Integer, primary_key=True, index=True)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    batch_id = Column(String(80), nullable=False, index=True)
    sha256_hash = Column(String(128), nullable=False)
    decision = Column(String(30), nullable=False)
    reason = Column(Text, nullable=False)
    signer_email = Column(String(160), nullable=False)
    signer_name = Column(String(120), nullable=False)
    signer_role = Column(String(30), nullable=False)
    signed_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DBAuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    org_key = Column(String(160), nullable=False, default="default", index=True)
    user_email = Column(String(160), nullable=False, index=True)
    action_type = Column(String(80), nullable=False, index=True)
    details = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=_utcnow, nullable=False)