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

@router.post("/api/v1/auth/register")
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)):
    ensure_schema_upgrades()
    clean_username = payload.username.strip().lower()
    clean_email = validate_email_format(payload.email)
    clean_role = normalize_role(payload.role)
    if not re.match(r"^[a-z0-9_.-]+$", clean_username):
        raise HTTPException(status_code=400, detail="Invalid username.")
    if db.query(DBUserAccount).filter((DBUserAccount.email == clean_email) | (DBUserAccount.username == clean_username)).first():
        raise HTTPException(status_code=400, detail="Account already exists.")
    db.add(DBUserAccount(username=clean_username, name=payload.name.strip(), email=clean_email, password_hash=hash_password(payload.password), company_or_college=payload.company_or_college.strip(), role=clean_role))
    db.add(DBAuditLog(user_email=clean_email, action_type="USER_REGISTERED", details=f"Registered @{clean_username} ({clean_role})."))
    db.commit()
    return {"registered": True, "message": "Account created."}

@router.post("/api/v1/auth/login")
def login_user_secure(payload: LoginRequest, db: Session = Depends(get_db)):
    ensure_schema_upgrades()
    ident = payload.identifier.strip().lower()
    user = db.query(DBUserAccount).filter((DBUserAccount.email == ident) | (DBUserAccount.username == ident)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    role_val = normalize_role(user.role)
    db.add(DBAuditLog(user_email=user.email, action_type="USER_LOGIN_SUCCESS", details=f"@{user.username} [{role_val}] signed in."))
    db.commit()
    return {"authenticated": True, "user": {"username": user.username, "name": user.name, "email": user.email, "company": user.company_or_college, "role": role_val}, "token": f"cv-secure-token-{uuid.uuid4().hex[:12]}"}

@router.post("/api/v1/auth/send-otp")
def send_password_otp(payload: SendOtpRequest, db: Session = Depends(get_db)):
    clean_email = validate_email_format(payload.email)
    user = db.query(DBUserAccount).filter(DBUserAccount.email == clean_email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    db.query(DBPasswordOTP).filter(DBPasswordOTP.email == clean_email, DBPasswordOTP.used == 0).update({"used": 1})
    db.add(DBPasswordOTP(email=clean_email, otp_hash=hash_otp(clean_email, otp_code), expires_at=datetime.utcnow() + timedelta(minutes=10), used=0))
    db.commit()
    send_otp_gmail(clean_email, otp_code)
    return {"sent": True, "message": "OTP sent."}

@router.post("/api/v1/auth/reset-password")
def reset_password_with_otp(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    clean_email = validate_email_format(payload.email)
    user = db.query(DBUserAccount).filter(DBUserAccount.email == clean_email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    otp_row = db.query(DBPasswordOTP).filter(DBPasswordOTP.email == clean_email, DBPasswordOTP.used == 0, DBPasswordOTP.expires_at >= datetime.utcnow()).order_by(DBPasswordOTP.id.desc()).first()
    if not otp_row or not hmac.compare_digest(otp_row.otp_hash, hash_otp(clean_email, payload.otp.strip())):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP.")
    otp_row.used = 1
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"reset": True, "message": "Password reset successful."}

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

@router.get("/api/v1/ledger")
def get_ledger(db: Session = Depends(get_db)):
    records = db.query(DBBatchRecord).order_by(DBBatchRecord.id.desc()).all()
    out = []
    for r in records:
        capas = json.loads(r.capa_json or "[]")
        suspicious = [c.replace("Suspicious / Tamper Finding: ", "") for c in capas if str(c).startswith("Suspicious / Tamper Finding: ")]
        alerts_db = db.query(DBBatchAlert).filter(DBBatchAlert.batch_id == r.batch_id).order_by(DBBatchAlert.id.asc()).all()
        alerts = [a.message for a in alerts_db] if alerts_db else [f"ALERT: {s}" for s in suspicious]
        latest_sig = db.query(DBBatchSignature).filter(DBBatchSignature.batch_id == r.batch_id).order_by(DBBatchSignature.id.desc()).first()
        out.append({"batch_id": r.batch_id, "filename": r.filename, "supplier": r.supplier, "material_name": r.material_name, "status": r.status, "verdict": r.verdict, "risk_score": r.risk_score, "confidence_score": r.confidence_score, "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"), "parameters": json.loads(r.parameters_json or "[]"), "deviations": json.loads(r.deviations_json or "[]"), "capa_recommendations": capas, "suspicious_reasons": suspicious, "alerts": alerts, "alert_count": len(alerts), "signature": _serialize_signature(latest_sig), "summary": f"Batch {r.batch_id} verified against regulatory monographs.", "sha256_hash": r.sha256_hash, "ai_engine": "CertiVerify 5-Pillar Research Engine"})
    return out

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

@router.delete("/api/v1/ledger/{batch_id}")
def delete_single_batch(batch_id: str, actor: Optional[str] = Query(None), role: Optional[str] = Query("reviewer"), db: Session = Depends(get_db)):
    actor_role = require_role(role, {"reviewer", "admin"}, "delete batch records")
    record = db.query(DBBatchRecord).filter(DBBatchRecord.batch_id == batch_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Batch record not found.")
    db.query(DBBatchAlert).filter(DBBatchAlert.batch_id == batch_id).delete()
    db.delete(record)
    db.add(DBAuditLog(user_email=normalize_actor(actor), action_type="BATCH_DELETED", details=f"Deleted batch {batch_id} ({actor_role})."))
    db.commit()
    return {"deleted": True, "batch_id": batch_id}

@router.delete("/api/v1/ledger")
def clear_all_batch_history(actor: Optional[str] = Query(None), role: Optional[str] = Query("admin"), db: Session = Depends(get_db)):
    actor_role = require_role(role, {"admin"}, "clear all batch ledger history")
    db.query(DBBatchAlert).delete()
    deleted_count = db.query(DBBatchRecord).delete()
    db.add(DBAuditLog(user_email=normalize_actor(actor), action_type="ALL_BATCH_HISTORY_CLEARED", details=f"Cleared {deleted_count} records by {actor_role}."))
    db.commit()
    return {"cleared": True, "deleted_count": deleted_count}

@router.post("/api/v1/extract-coa")
async def extract_coa(file: UploadFile = File(...), po_file: Optional[UploadFile] = File(None), actor: Optional[str] = Form(None), db: Session = Depends(get_db)):
    try:
        seed_default_spec_rules(db)
        actor_email = normalize_actor(actor)
        coa_bytes = await file.read()
        coa_text, used_ocr, ocr_error = load_pdf_text_with_ocr_fallback(coa_bytes, doc_label="Certificate of Analysis PDF")
        tamper_signals = inspect_pdf_tamper_signals(coa_bytes, coa_text)
        po_text = ""
        if po_file:
            po_bytes = await po_file.read()
            po_text, _, _ = load_pdf_text_with_ocr_fallback(po_bytes, doc_label="Purchase Order / Invoice PDF")
        result = analyze_coa_with_gemini(coa_text, po_text, file.filename or "CoA.pdf", db_session=db, used_ocr=used_ocr, tamper_signals=tamper_signals, ocr_error=ocr_error)
        base_batch_id = str(result.get("batch_id") or "").strip() or f"BATCH-ENT-{uuid.uuid4().hex[:6].upper()}"
        candidate_batch_id = f"{base_batch_id}-{uuid.uuid4().hex[:4].upper()}" if db.query(DBBatchRecord).filter(DBBatchRecord.batch_id == base_batch_id).first() else base_batch_id
        result["batch_id"] = candidate_batch_id
        db.add(DBBatchRecord(batch_id=result["batch_id"], filename=result["filename"], supplier=result["supplier"], material_name=result["material_name"], status=result["status"], verdict=result["verdict"], risk_score=result["risk_score"], confidence_score=result["confidence_score"], parameters_json=json.dumps(result["parameters"]), deviations_json=json.dumps(result["deviations"]), capa_json=json.dumps(result["capa_recommendations"]), sha256_hash=result["sha256_hash"]))
        for alert_msg in result.get("alerts") or []:
            db.add(DBBatchAlert(batch_id=result["batch_id"], severity="HIGH" if result["status"] == "NON-COMPLIANT" else "MEDIUM", message=alert_msg, status="OPEN"))
        db.add(DBAuditLog(user_email=actor_email, action_type="COA_AI_AUDIT_EXECUTED", details=f"Audited {file.filename}, Batch {result['batch_id']}, Result: {result['status']}"))
        db.commit()
        return result
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/api/v1/audit-trail")
def get_audit_trail(db: Session = Depends(get_db)):
    logs = db.query(DBAuditLog).order_by(DBAuditLog.id.desc()).limit(50).all()
    return [{"id": l.id, "timestamp": l.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"), "user": l.user_email, "action": l.action_type, "details": l.details} for l in logs]
