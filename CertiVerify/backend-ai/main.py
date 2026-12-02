from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import ALLOWED_ORIGINS
from app.database import Base, engine, ensure_schema_upgrades
import app.models  # noqa: F401
from app.routes import router

Base.metadata.create_all(bind=engine)
ensure_schema_upgrades()

app = FastAPI(title="CertiVerify Enterprise AI Backend", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)
