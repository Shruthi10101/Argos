from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from schemas import LogRequest, ArgosResponse
from orchestrator import analyze_incident

app = FastAPI(
    title="Argos API",
    description="Multi-agent AI incident response system",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "Argos"
    }


@app.post("/analyze", response_model=ArgosResponse)
def analyze(request: LogRequest):
    return analyze_incident(request.logs)