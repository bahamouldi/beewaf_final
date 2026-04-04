"""Standalone API server for Zero-Day Detection Engine."""

from fastapi import FastAPI
from pydantic import BaseModel
import sys

sys.path.insert(0, "/app")
from waf.zero_day_detector import get_detector

app = FastAPI(title="BeeWAF Zero-Day Detector", version="1.0")


class AnalysisRequest(BaseModel):
    url: str = ""
    body: str = ""
    headers: dict = {}
    query_string: str = ""


class AnalysisResponse(BaseModel):
    is_anomaly: bool
    score: float
    scores: dict
    details: list
    action: str
    reason: str | None


@app.on_event("startup")
def startup():
    d = get_detector()
    print("Zero-Day Detector initialized")
    print(f"  anomaly_threshold: {d.config.anomaly_threshold}")
    print(f"  challenge_threshold: {d.config.challenge_threshold}")
    print(f"  log_threshold: {d.config.log_threshold}")
    print(f"  normal ngrams: {len(d._normal_ngrams)}")
    print(f"  shellcode byte patterns: {len(d._shellcode_byte_patterns)}")
    print(f"  shellcode text patterns: {len(d._shellcode_text_patterns)}")
    print(f"  family patterns: {len(d._family_patterns)}")


@app.get("/health")
def health():
    d = get_detector()
    return {
        "status": "ok",
        "anomaly_threshold": d.config.anomaly_threshold,
        "challenge_threshold": d.config.challenge_threshold,
        "log_threshold": d.config.log_threshold,
        "stats": d.get_stats(),
    }


@app.post("/analyze", response_model=AnalysisResponse)
def analyze(req: AnalysisRequest):
    d = get_detector()
    result = d.analyze_payload(req.url, req.body, req.headers, req.query_string)
    return AnalysisResponse(
        is_anomaly=result.get("is_anomaly", False),
        score=result.get("score", 0.0),
        scores=result.get("scores", {}),
        details=result.get("details", []),
        action=result.get("action", "allow"),
        reason=result.get("reason"),
    )


@app.get("/stats")
def stats():
    d = get_detector()
    return {
        "anomaly_threshold": d.config.anomaly_threshold,
        "stats": d.get_stats(),
    }
