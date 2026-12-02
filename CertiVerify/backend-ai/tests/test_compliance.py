import io
import os
import tempfile

tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
tmp_db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{tmp_db.name}"

from fastapi.testclient import TestClient
from app.compliance import analyze_coa_locally
from app.database import Base, engine
import app.models  # noqa: F401
from main import app

Base.metadata.create_all(bind=engine)
client = TestClient(app)


def _pdf(txt: str) -> bytes:
    s = txt.replace("(", "").replace(")", "")
    c = f"BT /F1 12 Tf 50 750 Td ({s}) Tj ET".encode("latin-1", errors="ignore")
    return (
        b"%PDF-1.4\n"
        b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj\n"
        b"4 0 obj<</Length " + str(len(c)).encode() + b">>stream\n" + c + b"\nendstream endobj\n"
        b"5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n"
        b"xref\n0 6\n0000000000 65535 f \n"
        b"0000000009 00000 n \n"
        b"0000000058 00000 n \n"
        b"0000000115 00000 n \n"
        b"0000000241 00000 n \n"
        b"0000000339 00000 n \n"
        b"trailer<</Size 6/Root 1 0 R>>\nstartxref\n409\n%%EOF"
    )


def test_health_and_specs():
    assert client.get("/health").status_code == 200
    assert len(client.get("/api/v1/specs").json()) >= 1


def test_rbac_and_sign():
    r = client.post(
        "/api/v1/extract-coa",
        files={
            "file": ("coa.pdf", io.BytesIO(_pdf("Certificate of Analysis Batch BATCH-1 Assay 99.4% USP")), "application/pdf"),
            "po_file": ("po.pdf", io.BytesIO(_pdf("Purchase Order Batch BATCH-2")), "application/pdf"),
        },
        data={"actor": "qa@certiverify.ai"},
    )
    assert r.status_code == 200
    bid = r.json()["batch_id"]
    assert client.post(
        f"/api/v1/ledger/{bid}/sign",
        json={"decision": "APPROVED", "reason": "Test", "actor": "a@certiverify.ai", "role": "analyst"},
    ).status_code == 403
    ok = client.post(
        f"/api/v1/ledger/{bid}/sign",
        json={"decision": "HOLD", "reason": "Mismatch", "actor": "r@certiverify.ai", "role": "reviewer"},
    )
    assert ok.status_code == 200 and ok.json()["signed"] is True


def test_non_coa():
    out = analyze_coa_locally("Exam Hall Ticket USN Semester 3", "", "hall.pdf")
    assert out["status"] == "NON-COMPLIANT"
