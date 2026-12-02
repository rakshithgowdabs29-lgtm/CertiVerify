from datetime import datetime, timedelta, timezone
import hmac
import json
import re
import secrets
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Response, UploadFile
from sqlalchemy.orm import Session

from app.compliance import (
    analyze_coa_with_gemini,
    inspect_pdf_tamper_signals,
    load_pdf_text_with_ocr_fallback,
    seed_default_spec_rules,
)
from app.database import ensure_schema_upgrades, get_db
from app.models import (
    DBAuditLog,
    DBBatchAlert,
    DBBatchRecord,
    DBBatchSignature,
    DBPasswordOTP,
    DBSpecRule,
    DBUserAccount,
)
from app.schemas import (
    BatchSignRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    RoleUpdateRequest,
    SendOtpRequest,
    SpecRuleCreateRequest,
)
from app.security import (
    hash_otp,
    hash_password,
    issue_access_token,
    normalize_actor,
    normalize_org_key,
    normalize_role,
    require_role,
    resolve_org_key,
    resolve_role,
    send_otp_gmail,
    validate_email_format,
    verify_password,
)

router = APIRouter()


def _serialize_signature(sig: Optional[DBBatchSignature]) -> Optional[dict]:
    if not sig:
        return None
    return {
        "id": sig.id,
        "batch_id": sig.batch_id,
        "sha256_hash": sig.sha256_hash,
        "decision": sig.decision,
        "reason": sig.reason,
        "signer_email": sig.signer_email,
        "signer_name": sig.signer_name,
        "signer_role": sig.signer_role,
        "signed_at": sig.signed_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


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
    clean_company = payload.company_or_college.strip()
    org_key = normalize_org_key(clean_company)

    if not re.match(r"^[a-z0-9_.-]+$", clean_username):
        raise HTTPException(status_code=400, detail="Invalid username format.")

    existing = (
        db.query(DBUserAccount)
        .filter((DBUserAccount.email == clean_email) | (DBUserAccount.username == clean_username))
        .first()
    )
    if existing:
        raise HTTPException(status_code=400, detail="Account with this email or username already exists.")

    existing_org_users = (
        db.query(DBUserAccount)
        .filter(DBUserAccount.org_key == org_key)
        .count()
    )
    assigned_role = "admin" if existing_org_users == 0 else "analyst"

    user = DBUserAccount(
        username=clean_username,
        name=payload.name.strip(),
        email=clean_email,
        password_hash=hash_password(payload.password),
        company_or_college=clean_company,
        org_key=org_key,
        role=assigned_role,
    )
    db.add(user)
    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=clean_email,
            action_type="USER_REGISTERED",
            details=f"Registered @{clean_username} for '{clean_company}' with role '{assigned_role}'.",
        )
    )
    db.commit()
    return {
        "registered": True,
        "role": assigned_role,
        "org_key": org_key,
        "message": "Admin workspace account created." if assigned_role == "admin" else "Worker account created.",
    }


@router.post("/api/v1/auth/login")
def login_user_secure(payload: LoginRequest, db: Session = Depends(get_db)):
    ensure_schema_upgrades()
    ident = payload.identifier.strip().lower()
    user = (
        db.query(DBUserAccount)
        .filter((DBUserAccount.email == ident) | (DBUserAccount.username == ident))
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    role_val = normalize_role(user.role)
    org_key = normalize_org_key(user.org_key or user.company_or_college)
    if user.org_key != org_key:
        user.org_key = org_key

    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=user.email,
            action_type="USER_LOGIN_SUCCESS",
            details=f"@{user.username} [{role_val}] signed in to workspace '{org_key}'.",
        )
    )
    db.commit()
    token = issue_access_token(
        email=user.email,
        role=role_val,
        company=user.company_or_college,
        org_key=org_key,
    )
    return {
        "authenticated": True,
        "user": {
            "username": user.username,
            "name": user.name,
            "email": user.email,
            "company": user.company_or_college,
            "org_key": org_key,
            "role": role_val,
        },
        "token": token,
    }


@router.post("/api/v1/auth/users/role")
def update_user_role(
    payload: RoleUpdateRequest,
    role: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    actor_email = normalize_actor(payload.actor)
    effective_role = resolve_role(role, authorization, actor_email, db)
    actor_role = require_role(effective_role, {"admin"}, "assign team member roles")
    actor_org = resolve_org_key(None, authorization, actor_email, db)

    target_email = validate_email_format(payload.target_email)
    new_role = normalize_role(payload.role)

    target_user = db.query(DBUserAccount).filter(DBUserAccount.email == target_email).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="Target user not found.")

    target_org = normalize_org_key(target_user.org_key or target_user.company_or_college)
    if target_org != actor_org:
        raise HTTPException(status_code=403, detail="Cannot modify users outside your organization.")

    target_user.role = new_role
    db.add(
        DBAuditLog(
            org_key=actor_org,
            user_email=actor_email,
            action_type="USER_ROLE_UPDATED",
            details=f"Updated {target_email} role to '{new_role}' by {actor_role}.",
        )
    )
    db.commit()
    return {
        "updated": True,
        "email": target_user.email,
        "org_key": actor_org,
        "role": new_role,
    }


@router.post("/api/v1/auth/send-otp")
def send_password_otp(payload: SendOtpRequest, db: Session = Depends(get_db)):
    clean_email = validate_email_format(payload.email)
    user = db.query(DBUserAccount).filter(DBUserAccount.email == clean_email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    db.query(DBPasswordOTP).filter(DBPasswordOTP.email == clean_email, DBPasswordOTP.used == 0).update({"used": 1})
    db.add(
        DBPasswordOTP(
            email=clean_email,
            otp_hash=hash_otp(clean_email, otp_code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            used=0,
        )
    )
    db.commit()
    send_otp_gmail(clean_email, otp_code)
    return {"sent": True, "message": "OTP sent."}


@router.post("/api/v1/auth/reset-password")
def reset_password_with_otp(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    clean_email = validate_email_format(payload.email)
    user = db.query(DBUserAccount).filter(DBUserAccount.email == clean_email).first()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    otp_row = (
        db.query(DBPasswordOTP)
        .filter(
            DBPasswordOTP.email == clean_email,
            DBPasswordOTP.used == 0,
            DBPasswordOTP.expires_at >= datetime.now(timezone.utc),
        )
        .order_by(DBPasswordOTP.id.desc())
        .first()
    )
    if not otp_row or not hmac.compare_digest(otp_row.otp_hash, hash_otp(clean_email, payload.otp.strip())):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP.")
    otp_row.used = 1
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"reset": True, "message": "Password reset successful."}


@router.get("/api/v1/specs")
def list_spec_rules(
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    seed_default_spec_rules(db)
    org_key = resolve_org_key(org, authorization, None, db)
    rules = (
        db.query(DBSpecRule)
        .filter((DBSpecRule.org_key == org_key) | (DBSpecRule.org_key == "default"))
        .order_by(DBSpecRule.id.asc())
        .all()
    )
    return [
        {
            "id": r.id,
            "org_key": r.org_key,
            "standard": r.standard,
            "material_keyword": r.material_keyword,
            "parameter_name": r.parameter_name,
            "min_value": r.min_value,
            "max_value": r.max_value,
            "unit": r.unit,
            "active": bool(r.active),
        }
        for r in rules
    ]


@router.post("/api/v1/specs")
def create_spec_rule(
    payload: SpecRuleCreateRequest,
    role: Optional[str] = Query(None),
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    actor_email = normalize_actor(payload.actor)
    effective_role = resolve_role(role, authorization, actor_email, db)
    actor_role = require_role(effective_role, {"reviewer", "admin"}, "add specification rules")
    org_key = resolve_org_key(org, authorization, actor_email, db)

    rule = DBSpecRule(
        org_key=org_key,
        standard=payload.standard.strip(),
        material_keyword=(payload.material_keyword or "*").strip(),
        parameter_name=payload.parameter_name.strip(),
        min_value=payload.min_value,
        max_value=payload.max_value,
        unit=(payload.unit or "").strip(),
        active=1,
    )
    db.add(rule)
    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=actor_email,
            action_type="SPEC_RULE_CREATED",
            details=f"Added [{rule.standard}] {rule.parameter_name} for '{org_key}' by {actor_role}.",
        )
    )
    db.commit()
    db.refresh(rule)
    return {
        "created": True,
        "id": rule.id,
        "org_key": org_key,
        "standard": rule.standard,
        "parameter_name": rule.parameter_name,
    }


@router.get("/api/v1/ledger")
def get_ledger(
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    org_key = resolve_org_key(org, authorization, None, db)
    records = (
        db.query(DBBatchRecord)
        .filter(DBBatchRecord.org_key == org_key)
        .order_by(DBBatchRecord.id.desc())
        .all()
    )
    out = []
    for r in records:
        capas = json.loads(r.capa_json or "[]")
        suspicious = [
            c.replace("Suspicious / Tamper Finding: ", "")
            for c in capas
            if str(c).startswith("Suspicious / Tamper Finding: ")
        ]
        alerts_db = (
            db.query(DBBatchAlert)
            .filter(DBBatchAlert.batch_id == r.batch_id, DBBatchAlert.org_key == org_key)
            .order_by(DBBatchAlert.id.asc())
            .all()
        )
        alerts = [a.message for a in alerts_db] if alerts_db else [f"ALERT: {s}" for s in suspicious]
        latest_sig = (
            db.query(DBBatchSignature)
            .filter(DBBatchSignature.batch_id == r.batch_id, DBBatchSignature.org_key == org_key)
            .order_by(DBBatchSignature.id.desc())
            .first()
        )
        out.append(
            {
                "batch_id": r.batch_id,
                "org_key": r.org_key,
                "filename": r.filename,
                "supplier": r.supplier,
                "material_name": r.material_name,
                "status": r.status,
                "verdict": r.verdict,
                "risk_score": r.risk_score,
                "confidence_score": r.confidence_score,
                "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "parameters": json.loads(r.parameters_json or "[]"),
                "deviations": json.loads(r.deviations_json or "[]"),
                "capa_recommendations": capas,
                "suspicious_reasons": suspicious,
                "alerts": alerts,
                "alert_count": len(alerts),
                "signature": _serialize_signature(latest_sig),
                "summary": f"Batch {r.batch_id} verified against regulatory monographs.",
                "sha256_hash": r.sha256_hash,
                "ai_engine": "CertiVerify 5-Pillar Research Engine",
            }
        )
    return out


@router.get("/api/v1/ledger/{batch_id}/report")
def download_batch_verification_report(
    batch_id: str,
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    org_key = resolve_org_key(org, authorization, None, db)
    record = (
        db.query(DBBatchRecord)
        .filter(DBBatchRecord.batch_id == batch_id, DBBatchRecord.org_key == org_key)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Batch record not found.")

    latest_sig = (
        db.query(DBBatchSignature)
        .filter(DBBatchSignature.batch_id == record.batch_id, DBBatchSignature.org_key == org_key)
        .order_by(DBBatchSignature.id.desc())
        .first()
    )
    params = json.loads(record.parameters_json or "[]")
    deviations = json.loads(record.deviations_json or "[]")
    capas = json.loads(record.capa_json or "[]")

    lines = [
        "CERTIVERIFY COMPLIANCE & QA AUDIT CERTIFICATE",
        "===========================================",
        f"Organization : {record.org_key}",
        f"Batch ID     : {record.batch_id}",
        f"Material     : {record.material_name}",
        f"Supplier     : {record.supplier}",
        f"Source File  : {record.filename}",
        f"Status       : {record.status}",
        f"Verdict      : {record.verdict}",
        f"Risk Score   : {record.risk_score}",
        f"Confidence   : {record.confidence_score}%",
        f"SHA-256 Hash : {record.sha256_hash}",
        f"Audited At   : {record.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "PARAMETERS",
        "----------",
    ]
    if params:
        for p in params:
            lines.append(f"- {json.dumps(p)}")
    else:
        lines.append("- None recorded")

    lines.extend(["", "DEVIATIONS", "----------"])
    if deviations:
        for d in deviations:
            lines.append(f"- {json.dumps(d)}")
    else:
        lines.append("- None")

    lines.extend(["", "CAPA & FINDINGS", "---------------"])
    if capas:
        for c in capas:
            lines.append(f"- {c}")
    else:
        lines.append("- None")

    lines.extend(["", "QA E-SIGNATURE", "--------------"])
    if latest_sig:
        lines.extend(
            [
                f"Decision     : {latest_sig.decision}",
                f"Signer       : {latest_sig.signer_name} <{latest_sig.signer_email}> ({latest_sig.signer_role})",
                f"Reason       : {latest_sig.reason}",
                f"Signed At    : {latest_sig.signed_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            ]
        )
    else:
        lines.append("Pending QA Reviewer E-Signature")

    report_body = "\n".join(lines) + "\n"
    safe_batch = re.sub(r"[^A-Za-z0-9_-]", "_", record.batch_id)
    return Response(
        content=report_body,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_batch}_verification_report.txt"'},
    )


@router.post("/api/v1/ledger/{batch_id}/sign")
def sign_batch_decision(
    batch_id: str,
    payload: BatchSignRequest,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    signer_email = normalize_actor(payload.actor)
    effective_role = resolve_role(payload.role, authorization, signer_email, db)
    signer_role = require_role(effective_role, {"reviewer", "admin"}, "record QA batch sign-offs")
    org_key = resolve_org_key(None, authorization, signer_email, db)

    record = (
        db.query(DBBatchRecord)
        .filter(DBBatchRecord.batch_id == batch_id, DBBatchRecord.org_key == org_key)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Batch record not found.")

    user_row = db.query(DBUserAccount).filter(DBUserAccount.email == signer_email).first()
    signer_name = user_row.name if user_row else signer_email
    sig = DBBatchSignature(
        org_key=org_key,
        batch_id=record.batch_id,
        sha256_hash=record.sha256_hash,
        decision=payload.decision,
        reason=payload.reason.strip(),
        signer_email=signer_email,
        signer_name=signer_name,
        signer_role=signer_role,
    )
    db.add(sig)
    if payload.decision == "APPROVED" and record.status == "COMPLIANT":
        record.verdict = f"QA APPROVED - {payload.reason.strip()}"
    elif payload.decision == "HOLD":
        record.status = "NON-COMPLIANT"
        record.verdict = f"QA HOLD - {payload.reason.strip()}"
    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=signer_email,
            action_type=f"BATCH_ESIGN_{payload.decision}",
            details=f"Batch {record.batch_id} signed {payload.decision} by {signer_name} ({signer_role}).",
        )
    )
    db.commit()
    db.refresh(sig)
    return {
        "signed": True,
        "signature": _serialize_signature(sig),
        "status": record.status,
        "verdict": record.verdict,
    }


@router.delete("/api/v1/ledger/{batch_id}")
def delete_single_batch(
    batch_id: str,
    actor: Optional[str] = Query(None),
    role: Optional[str] = Query("reviewer"),
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    actor_email = normalize_actor(actor)
    effective_role = resolve_role(role, authorization, actor_email, db)
    actor_role = require_role(effective_role, {"reviewer", "admin"}, "delete batch records")
    org_key = resolve_org_key(org, authorization, actor_email, db)

    record = (
        db.query(DBBatchRecord)
        .filter(DBBatchRecord.batch_id == batch_id, DBBatchRecord.org_key == org_key)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Batch record not found.")

    db.query(DBBatchAlert).filter(
        DBBatchAlert.batch_id == batch_id, DBBatchAlert.org_key == org_key
    ).delete()
    db.query(DBBatchSignature).filter(
        DBBatchSignature.batch_id == batch_id, DBBatchSignature.org_key == org_key
    ).delete()
    db.delete(record)
    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=actor_email,
            action_type="BATCH_DELETED",
            details=f"Deleted batch {batch_id} ({actor_role}).",
        )
    )
    db.commit()
    return {"deleted": True, "batch_id": batch_id}


@router.delete("/api/v1/ledger")
def clear_all_batch_history(
    actor: Optional[str] = Query(None),
    role: Optional[str] = Query("admin"),
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    actor_email = normalize_actor(actor)
    effective_role = resolve_role(role, authorization, actor_email, db)
    actor_role = require_role(effective_role, {"admin"}, "clear all batch ledger history")
    org_key = resolve_org_key(org, authorization, actor_email, db)

    db.query(DBBatchAlert).filter(DBBatchAlert.org_key == org_key).delete()
    db.query(DBBatchSignature).filter(DBBatchSignature.org_key == org_key).delete()
    deleted_count = db.query(DBBatchRecord).filter(DBBatchRecord.org_key == org_key).delete()
    db.add(
        DBAuditLog(
            org_key=org_key,
            user_email=actor_email,
            action_type="ALL_BATCH_HISTORY_CLEARED",
            details=f"Cleared {deleted_count} records in '{org_key}' by {actor_role}.",
        )
    )
    db.commit()
    return {"cleared": True, "deleted_count": deleted_count}


@router.post("/api/v1/extract-coa")
async def extract_coa(
    file: UploadFile = File(...),
    po_file: Optional[UploadFile] = File(None),
    actor: Optional[str] = Form(None),
    org: Optional[str] = Form(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    try:
        seed_default_spec_rules(db)
        actor_email = normalize_actor(actor)
        org_key = resolve_org_key(org, authorization, actor_email, db)
        coa_bytes = await file.read()
        coa_text, used_ocr, ocr_error = load_pdf_text_with_ocr_fallback(
            coa_bytes, doc_label="Certificate of Analysis PDF"
        )
        tamper_signals = inspect_pdf_tamper_signals(coa_bytes, coa_text)
        po_text = ""
        if po_file:
            po_bytes = await po_file.read()
            po_text, _, _ = load_pdf_text_with_ocr_fallback(
                po_bytes, doc_label="Purchase Order / Invoice PDF"
            )
        result = analyze_coa_with_gemini(
            coa_text,
            po_text,
            file.filename or "CoA.pdf",
            db_session=db,
            used_ocr=used_ocr,
            tamper_signals=tamper_signals,
            ocr_error=ocr_error,
        )
        base_batch_id = (
            str(result.get("batch_id") or "").strip()
            or f"BATCH-ENT-{uuid.uuid4().hex[:6].upper()}"
        )
        candidate_batch_id = (
            f"{base_batch_id}-{uuid.uuid4().hex[:4].upper()}"
            if db.query(DBBatchRecord).filter(DBBatchRecord.batch_id == base_batch_id).first()
            else base_batch_id
        )
        result["batch_id"] = candidate_batch_id
        result["org_key"] = org_key
        db.add(
            DBBatchRecord(
                org_key=org_key,
                batch_id=result["batch_id"],
                filename=result["filename"],
                supplier=result["supplier"],
                material_name=result["material_name"],
                status=result["status"],
                verdict=result["verdict"],
                risk_score=result["risk_score"],
                confidence_score=result["confidence_score"],
                parameters_json=json.dumps(result["parameters"]),
                deviations_json=json.dumps(result["deviations"]),
                capa_json=json.dumps(result["capa_recommendations"]),
                sha256_hash=result["sha256_hash"],
            )
        )
        for alert_msg in result.get("alerts") or []:
            db.add(
                DBBatchAlert(
                    org_key=org_key,
                    batch_id=result["batch_id"],
                    severity="HIGH" if result["status"] == "NON-COMPLIANT" else "MEDIUM",
                    message=alert_msg,
                    status="OPEN",
                )
            )
        db.add(
            DBAuditLog(
                org_key=org_key,
                user_email=actor_email,
                action_type="COA_AI_AUDIT_EXECUTED",
                details=f"Audited {file.filename}, Batch {result['batch_id']}, Result: {result['status']}",
            )
        )
        db.commit()
        return result
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/api/v1/audit-trail")
def get_audit_trail(
    org: Optional[str] = Query(None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    org_key = resolve_org_key(org, authorization, None, db)
    logs = (
        db.query(DBAuditLog)
        .filter(DBAuditLog.org_key == org_key)
        .order_by(DBAuditLog.id.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": l.id,
            "org_key": l.org_key,
            "timestamp": l.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "user": l.user_email,
            "action": l.action_type,
            "details": l.details,
        }
        for l in logs
    ]