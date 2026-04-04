FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: \
    fastapi uvicorn 'numpy<2' scipy scikit-learn joblib

COPY waf/ ./waf/
COPY train_ml_models.py ./train_ml_models.py
COPY ml_server.py ./ml_server.py
COPY data/csic_database.csv ./data/csic_database.csv

RUN mkdir -p /app/models && \
    python train_ml_models.py \
      --data data/csic_database.csv \
      --save models/ml_engine.pkl

ENV PYTHONUNBUFFERED=1

EXPOSE 8000

CMD ["uvicorn", "ml_server:app", "--host", "0.0.0.0", "--port", "8000"]
