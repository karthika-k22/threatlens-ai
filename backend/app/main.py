
from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.files import router as files_router


app = FastAPI(
    title="ThreatLens AI",
    description=(
        "AI-Powered Malware Classification "
        "and Cybersecurity Threat Intelligence Platform"
    ),
    version="1.0.0",
)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(files_router)


@app.get("/")
def root():
    return {
        "project": "ThreatLens AI",
        "status": "running",
        "message": "Cybersecurity intelligence platform is online.",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "ThreatLens AI Backend",
    }
