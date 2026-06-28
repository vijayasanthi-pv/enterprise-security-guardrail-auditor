from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from app.config import APP_TITLE, APP_VERSION
from app.database import engine, Base
import app.models  # noqa: F401 — ensure models are registered before create_all
from app.api.scans import router as scans_router
from app.api.dashboard import router as dashboard_router

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=APP_TITLE,
    version=APP_VERSION,
    description="Audit Terraform and CloudFormation files against a security baseline.",
)

app.include_router(scans_router, prefix="/api")
app.include_router(dashboard_router)


@app.get("/health", tags=["health"])
def health():
    return {"status": "ok", "version": APP_VERSION}
