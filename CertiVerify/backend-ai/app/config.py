import os
from google import genai


def get_database_url() -> str:
    url = os.environ.get("DATABASE_URL", "sqlite:///./certiverify_enterprise.db")
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql://", 1)
    return url


def get_auth_secret() -> str:
    return os.environ.get("AUTH_SECRET", "certiverify-secret-change-in-env")


def get_gemini_api_key() -> str:
    return (os.environ.get("GEMINI_API_KEY") or "").strip()


def get_allowed_origins() -> list[str]:
    raw = (os.environ.get("ALLOWED_ORIGINS") or "*").strip()
    if not raw or raw == "*":
        return ["*"]
    return [o.strip() for o in raw.split(",") if o.strip()]


def build_genai_client():
    api_key = get_gemini_api_key()
    return genai.Client(api_key=api_key) if api_key else None


DATABASE_URL = get_database_url()
AUTH_SECRET = get_auth_secret()
GEMINI_API_KEY = get_gemini_api_key()
ALLOWED_ORIGINS = get_allowed_origins()
GENAI_CLIENT = build_genai_client()
CANDIDATE_MODELS = ["gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-3.6-flash"]

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASS = os.environ.get("SMTP_PASS", "").strip()
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER).strip()

ALLOWED_ROLES = {"analyst", "reviewer", "admin"}
