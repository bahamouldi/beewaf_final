from fastapi import FastAPI
from pydantic import BaseModel
from waf import ml_engine

app = FastAPI(title="BeeWAF ML Engine", version="1.0")


class PredictionRequest(BaseModel):
    url: str = ""
    body: str = ""
    headers: dict = {}
    method: str = "GET"


class PredictionResponse(BaseModel):
    is_attack: bool
    attack_score: float
    attack_type: str
    model_scores: dict
    engine_status: str


@app.on_event("startup")
def startup():
    loaded = ml_engine.load_engine("/app/models/ml_engine.pkl")
    e = ml_engine.get_engine()
    print(f"ML Engine loaded: {loaded}")
    print(f"  is_trained: {e.is_trained}")
    print(f"  RF: {e.random_forest is not None}")
    print(f"  GB: {e.gradient_boosting is not None}")
    print(f"  IF: {e.isolation_forest is not None}")
    print(f"  weights: {e.weights}")
    print(f"  threshold: {e.attack_threshold}")


@app.get("/health")
def health():
    e = ml_engine.get_engine()
    return {
        "status": "ok",
        "is_trained": e.is_trained,
        "models": {
            "isolation_forest": e.isolation_forest is not None,
            "random_forest": e.random_forest is not None,
            "gradient_boosting": e.gradient_boosting is not None,
        },
        "threshold": e.attack_threshold,
        "weights": e.weights,
    }


@app.post("/predict", response_model=PredictionResponse)
def predict(req: PredictionRequest):
    e = ml_engine.get_engine()
    result = e.predict(req.url, req.body, req.headers, req.method)
    raw_scores = result.get("model_scores", {})
    clean_scores = {}
    for k, v in raw_scores.items():
        try:
            clean_scores[k] = float(v)
        except (ValueError, TypeError):
            clean_scores[k] = 0.0
    return PredictionResponse(
        is_attack=result.get("is_attack", False),
        attack_score=float(result.get("attack_score", 0.0)),
        attack_type=str(result.get("attack_type", "unknown")),
        model_scores=clean_scores,
        engine_status="trained" if e.is_trained else "not_trained",
    )


@app.get("/stats")
def stats():
    e = ml_engine.get_engine()
    return {
        "is_trained": e.is_trained,
        "training_stats": e.training_stats,
        "weights": e.weights,
        "threshold": e.attack_threshold,
    }
