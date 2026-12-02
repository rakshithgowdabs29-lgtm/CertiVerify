from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session
import hmac, json, re, secrets, uuid
from datetime import datetime, timedelta
from typing import Optional
from app.compliance import analyze_coa_with_gemini, inspect_pdf_tamper_signals, load_pdf_text_with_ocr_fallback, seed_default_spec_rules
from app.database import ensure_schema_upgrades, get_db
from app.models import DBAuditLog, DBBatchAlert, DBBatchRecord, DBBatchSignature, DBPasswordOTP, DBSpecRule, DBUserAccount
from app.schemas import BatchSignRequest, LoginRequest, RegisterRequest, ResetPasswordRequest, SendOtpRequest, SpecRuleCreateRequest
from app.security import hash_otp, hash_password, normalize_actor, normalize_role, require_role, send_otp_gmail, validate_email_format, verify_password

router = APIRouter()

def _serialize_signature(sig: Optional[DBBatchSignature]) -> Optional[dict]:
    if not sig:
        return None
    return {"id": sig.id, "batch_id": sig.batch_id, "sha256_hash": sig.sha256_hash, "decision": sig.decision, "reason": sig.reason, "signer_email": sig.signer_email, "signer_name": sig.signer_name, "signer_role": sig.signer_role, "signed_at": sig.signed_at.strftime("%Y-%m-%d %H:%M:%S UTC")}

@router.get("/health")
def health_check():
    return {"status": "healthy", "service": "CertiVerify Enterprise AI Backend"}

@router.get("/")
def root(db: Session = Depends(get_db)):
    ensure_schema_upgrades()
    seed_default_spec_rules(db)
    return {"status": "online", "service": "CertiVerify Enterprise AI Backend"}

@router.get("/api/v1/specs")
def list_spec_rules(db: Session = Depends(get_db)):
    seed_default_spec_rules(db)
    rules = db.query(DBSpecRule).order_by(DBSpecRule.id.asc()).all()
    return [{"id": r.id, "standard": r.standard, "material_keyword": r.material_keyword, "parameter_name": r.parameter_name, "min_value": r.min_value, "max_value": r.max_value, "unit": r.unit, "active": bool(r.active)} for r in rules]

@router.post("/api/v1/specs")
def create_spec_rule(payload: SpecRuleCreateRequest, role: Optional[str] = Query(None), db: Session = Depends(get_db)):
    actor_role = require_role(role, {"reviewer", "admin"}, "add specification rules")
    rule = DBSpecRule(standard=payload.standard.strip(), material_keyword=(payload.material_keyword or "*").strip(), parameter_name=payload.parameter_name.strip(), min_value=payload.min_value, max_value=payload.max_value, unit=(payload.unit or "").strip(), active=1)
    db.add(rule)
    db.add(DBAuditLog(user_email=normalize_actor(payload.actor), action_type="SPEC_RULE_CREATED", details=f"Added [{rule.standard}] {rule.parameter_name} by {actor_role}."))
    db.commit()
    db.refresh(rule)
    return {"created": True, "id": rule.id, "standard": rule.standard, "parameter_name": rule.parameter_name}

@router.post("/api/v1/ledger/{batch_id}/sign")
def sign_batch_decision(batch_id: str, payload: BatchSignRequest, db: Session = Depends(get_db)):
    signer_role = require_role(payload.role, {"reviewer", "admin"}, "record QA batch sign-offs")
    record = db.query(DBBatchRecord).filter(DBBatchRecord.batch_id == batch_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Batch record not found.")
    signer_email = normalize_actor(payload.actor)
    user_row = db.query(DBUserAccount).filter(DBUserAccount.email == signer_email).first()
    signer_name = user_row.name if user_row else signer_email
    sig = DBBatchSignature(batch_id=record.batch_id, sha256_hash=record.sha256_hash, decision=payload.decision, reason=payload.reason.strip(), signer_email=signer_email, signer_name=signer_name, signer_role=signer_role)
    db.add(sig)
    if payload.decision == "APPROVED" and record.status == "COMPLIANT":
        record.verdict = f"QA APPROVED - {payload.reason.strip()}"
    elif payload.decision == "HOLD":
        record.status = "NON-COMPLIANT"
        record.verdict = f"QA HOLD - {payload.reason.strip()}"
    db.add(DBAuditLog(user_email=signer_email, action_type=f"BATCH_ESIGN_{payload.decision}", details=f"Batch {record.batch_id} signed {payload.decision} by {signer_name} ({signer_role})."))
    db.commit()
    db.refresh(sig)
    return {"signed": True, "signature": _serialize_signature(sig), "status": record.status, "verdict": record.verdict}
