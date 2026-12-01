from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Float
from app.database import Base

class DBUserAccount(Base):
    __tablename__ = 'user_accounts'
    id = Column(Integer, primary_key=True, index=True); username = Column(String, unique=True, index=True); name = Column(String); email = Column(String, unique=True, index=True); password_hash = Column(String); company_or_college = Column(String); role = Column(String, default='reviewer'); created_at = Column(DateTime, default=datetime.utcnow)

class DBPasswordOTP(Base):
    __tablename__ = 'password_otps'
    id = Column(Integer, primary_key=True, index=True); email = Column(String, index=True); otp_hash = Column(String); expires_at = Column(DateTime); used = Column(Integer, default=0); created_at = Column(DateTime, default=datetime.utcnow)

class DBAuditLog(Base):
    __tablename__ = 'audit_logs'
    id = Column(Integer, primary_key=True, index=True); timestamp = Column(DateTime, default=datetime.utcnow); user_email = Column(String, index=True); action_type = Column(String); details = Column(Text); ip_address = Column(String, nullable=True)

class DBBatchRecord(Base):
    __tablename__ = 'batch_records'
    id = Column(Integer, primary_key=True, index=True); batch_id = Column(String, unique=True, index=True); filename = Column(String); supplier = Column(String); material_name = Column(String); status = Column(String); verdict = Column(String); risk_score = Column(Integer); confidence_score = Column(Float); parameters_json = Column(Text); deviations_json = Column(Text); capa_json = Column(Text); sha256_hash = Column(String); timestamp = Column(DateTime, default=datetime.utcnow)

class DBBatchSignature(Base):
    __tablename__ = 'batch_signatures'
    id = Column(Integer, primary_key=True, index=True); batch_id = Column(String, index=True); sha256_hash = Column(String); decision = Column(String); reason = Column(Text); signer_email = Column(String); signer_name = Column(String); signer_role = Column(String); signed_at = Column(DateTime, default=datetime.utcnow)

class DBSpecRule(Base):
    __tablename__ = 'spec_rules'
    id = Column(Integer, primary_key=True, index=True); standard = Column(String, index=True); material_keyword = Column(String, default='*'); parameter_name = Column(String); min_value = Column(Float, nullable=True); max_value = Column(Float, nullable=True); unit = Column(String, default=''); active = Column(Integer, default=1)

class DBBatchAlert(Base):
    __tablename__ = 'batch_alerts'
    id = Column(Integer, primary_key=True, index=True); batch_id = Column(String, index=True); severity = Column(String, default='HIGH'); message = Column(Text); status = Column(String, default='OPEN'); created_at = Column(DateTime, default=datetime.utcnow)

