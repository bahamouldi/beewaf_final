# BeeWAF — Configurations Déploiement & Infrastructure

## Dockerfiles

### Dockerfile.k8s (PRODUCTION)
```dockerfile
FROM python:3.11-slim
WORKDIR /app
# Runtime only: libgomp1 + curl
# PAS de build-essential (économie 433MB)
RUN apt-get update && apt-get install -y libgomp1 curl

# Python packages (binary wheels only)
COPY requirements.txt ./
RUN pip install --no-cache-dir -U pip setuptools wheel && \
    pip install --no-cache-dir --only-binary=:all: 'numpy<2.0.0' && \
    pip install --no-cache-dir fastapi uvicorn scipy scikit-learn joblib \
    python-json-logger prometheus-client

# ML TRAINING PENDANT LE BUILD
COPY data/csic_database.csv /app/static/csic_database.csv
RUN python train_ml_models.py --data data/csic_database.csv \
    --save models/ml_engine.pkl

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8000/health
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Dockerfile.ml (Standalone ML Engine)
```dockerfile
FROM python:3.11-slim
WORKDIR /app
RUN pip install fastapi uvicorn 'numpy<2' scipy scikit-learn joblib
COPY waf/ train_ml_models.py ml_server.py data/csic_database.csv ./
RUN python train_ml_models.py --data data/csic_database.csv \
    --save models/ml_engine.pkl
CMD ["uvicorn", "ml_server:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Dockerfile.zd (Standalone Zero-Day Detector)
```dockerfile
FROM python:3.11-slim
WORKDIR /app
RUN pip install fastapi uvicorn
COPY waf/zero_day_detector.py zd_server.py ./
CMD ["uvicorn", "zd_server:app", "--host", "0.0.0.0", "--port", "8002"]
```

## K8s Manifests

### Deployment (`k8s/deployment.yaml`)
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: beewaf
  namespace: beewaf
  labels:
    app: beewaf
    version: v8.26
spec:
  replicas: 1
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  selector:
    matchLabels:
      app: beewaf
  template:
    spec:
      nodeAffinity:
        preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 100
          preference:
            matchExpressions:
            - key: kubernetes.io/hostname
              operator: In
              values: [testhamaster1]
      imagePullSecrets:
        - name: harbor-dev-secret
      tolerations:
      - key: "node-role.kubernetes.io/control-plane"
        operator: "Exists"
        effect: "NoSchedule"
      containers:
      - name: beewaf
        image: depot.dpc.com.tn:8443/dev/beewaf:V-8.26
        command: ["uvicorn"]
        args: ["app.main:app", "--host", "0.0.0.0", "--port", "8000"]
        ports:
        - containerPort: 8000
          protocol: TCP
        env:
        - name: BEEWAF_MODEL_PATH
          value: "/app/data/model.pkl"
        - name: BEEWAF_ML_MODE
          value: "advanced"
        - name: BEEWAF_ML_LIFECYCLE
          value: "observation"
        - name: BEEWAF_ML_ENGINE_PATH
          value: "/app/data/ml_engine.pkl"
        - name: BEEWAF_ML_DATASET_PATH
          value: "/app/data/ml_collected.jsonl"
        - name: BEEWAF_PROJECTS_DIR
          value: "/opt/beewaf-projects"
        - name: BEEWAF_RATE_LIMIT_MAX
          value: "500"
        - name: BEEWAF_RATE_LIMIT_WINDOW
          value: "60"
        - name: BEEWAF_DDOS_RPM_LIMIT
          value: "3000"
        - name: BEEWAF_DDOS_THROTTLE_MODE
          value: "delay"
        - name: BACKEND_URL
          value: "http://idts-back.idts-test.svc.cluster.local:80"
        - name: BACKEND_MAP
          value: '{"dev.idts.dpc.com.tn":"http://idts-front-service...","idts.back.dpc.com.tn":"http://idts-back...","front.kairos.dpc.com.tn":"http://kairos-front...","dev.kairos.dpc.com.tn":"http://kairos-back-dev..."}'
        - name: BEEWAF_API_KEY
          valueFrom:
            secretKeyRef:
              name: beewaf-secrets
              key: BEEWAF_API_KEY
        resources:
          requests:
            cpu: "200m"
            memory: "512Mi"
          limits:
            cpu: "1000m"
            memory: "2Gi"
        livenessProbe:
          httpGet:
            path: /health
            port: 8000
          initialDelaySeconds: 60
          periodSeconds: 15
        readinessProbe:
          httpGet:
            path: /health
            port: 8000
          initialDelaySeconds: 30
          periodSeconds: 5
        volumeMounts:
        - name: beewaf-projects
          mountPath: /opt/beewaf-projects
          readOnly: true
        - name: beewaf-data
          mountPath: /app/data
      volumes:
      - name: beewaf-projects
        hostPath:
          path: /opt/beewaf-projects
          type: Directory
      - name: beewaf-data
        persistentVolumeClaim:
          claimName: beewaf-data
```

### Service (`k8s/service.yaml`)
```yaml
kind: Service
metadata:
  name: beewaf-svc
  namespace: beewaf
spec:
  selector:
    app: beewaf
  ports:
    - name: http
      port: 80
      targetPort: 8000
  type: ClusterIP
```

### Ingress (`k8s/ingress.yaml`)
```yaml
kind: Ingress
metadata:
  name: beewaf-ingress
  namespace: beewaf
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/backend-protocol: "HTTP"
    nginx.ingress.kubernetes.io/proxy-body-size: "10m"
spec:
  ingressClassName: nginx
  tls:
  - hosts: [beewaf.dpc.com.tn]
    secretName: beewaf-tls-secret
  rules:
  - host: beewaf.dpc.com.tn
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: beewaf-svc
            port:
              number: 80
```

### PVC (`k8s/pvc.yaml`)
```yaml
kind: PersistentVolumeClaim
metadata:
  name: beewaf-data
  namespace: beewaf
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 2Gi
```

### Secrets (`k8s/secrets.yaml`)
```yaml
kind: Secret
metadata:
  name: beewaf-secrets
  namespace: beewaf
type: Opaque
stringData:
  BEEWAF_API_KEY: "aw9iNhDsr7ULhnj9A20lXHI4_sPXogpuLxBSmmhtPShtTomwmgR-Aw"
```

### Kustomize

**Base** (`k8s/kustomization.yaml`):
```yaml
resources:
  - secrets.yaml
  - deployment.yaml
  - service.yaml
```

**Dev overlay** (`k8s/overlays/dev/kustomization.yaml`):
- Namespace: beewaf-dev
- Replicas: 1, CPU: 100m/500m, RAM: 256Mi/1Gi
- Tag: develop
- Log level: DEBUG

**Prod overlay** (`k8s/overlays/prod/kustomization.yaml`):
- Namespace: beewaf
- Replicas: 3 (HPA 3-10), CPU: 200m/1000m, RAM: 512Mi/2Gi
- Tag: latest
- Pod anti-affinity, topology spread constraints
- cert-manager letsencrypt-prod
- HPA: CPU 70%, Memory 80%

## Docker Compose

### Minimal (`docker-compose.yaml`)
```yaml
services:
  beewaf:
    image: beewaf:sklearn
    ports: ["8000:8000"]
  nginx:
    image: nginx:alpine
    ports: ["80:80", "443:443"]
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./k8s/tls:/etc/nginx/ssl:ro
```

### Complet ELK (`docker-compose-elk.yaml`)
- beewaf + nginx + elasticsearch + logstash + kibana + filebeat
- Elasticsearch 8.11.0 single-node, 1GB heap
- Logstash pipeline de parsing JSON
- Kibana dashboard pré-configuré

## Nginx (`nginx.conf`)
```nginx
upstream beewaf { server beewaf_sklearn:8000; }
server {
    listen 80; return 301 https://$host$request_uri;
    listen 443 ssl;
    ssl_certificate /etc/nginx/ssl/tls.crt;
    ssl_certificate_key /etc/nginx/ssl/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://beewaf;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

## ELK Stack

### Logstash Pipeline (`elk/logstash/pipeline/beewaf.conf`)
```
input { beats { port => 5044 } }
filter {
  # Drop non-beewaf logs
  if [container][name] != "beewaf_sklearn" { drop {} }
  # Parse JSON log
  json { source => "message" target => "beewaf" }
  # Enrich blocked events
  if [beewaf][event] == "blocked" {
    if [beewaf][reason] == "regex-sqli" {
      mutate { add_field => { "attack_type" => "SQL Injection" } }
    }
  }
}
output {
  elasticsearch { hosts => ["elasticsearch:9200"]
    index => "beewaf-logs-%{+YYYY.MM.dd}" }
}
```

### Filebeat (`elk/filebeat/filebeat.yml`)
```yaml
filebeat.inputs:
  - type: container
    paths: ['/var/lib/docker/containers/*/*.log']
    processors:
      - add_docker_metadata: {}
      - drop_event:
          when:
            not: { equals: { container.name: "beewaf_sklearn" } }
output.logstash:
  hosts: ["logstash:5044"]
```

## Monitoring

### Prometheus (`monitoring/prometheus/prometheus.yml`)
```yaml
global:
  scrape_interval: 5s
scrape_configs:
  - job_name: beewaf
    static_configs:
      - targets: [beewaf-mock:8500]
    metrics_path: /metrics
```

### Grafana Dashboard
26 panels, 6 sections:
- Vue d'ensemble (8 panels)
- Trafic & Blocage (5 panels)
- Performance & Latence (2 panels)
- Analyse HTTP (3 panels)
- Modules WAF (2 panels)
- FP & Apprentissage (6 panels)

### Grafana Datasource (`monitoring/grafana/provisioning/datasources/prometheus.yml`)
```yaml
apiVersion: 1
datasources:
  - name: Prometheus
    type: prometheus
    url: http://prometheus:9090
```

## ArgoCD

### Application (`argocd/beewaf-app.yaml`)
```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: beewaf
  namespace: argocd
spec:
  project: default
  source:
    repoURL: https://gitlab.dpc.com.tn/DPCProject/beewaf.git
    targetRevision: main
    path: k8s
  destination:
    server: https://kubernetes.default.svc
    namespace: beewaf
  syncPolicy:
    automated:
      prune: false
      selfHeal: true
    syncOptions:
      - CreateNamespace=false
      - ApplyOutOfSyncOnly=true
```

## Jenkins Pipeline (`Jenkinsfile`)

8 Stages:
1. **Checkout**: Git clone + commit hash
2. **Install**: venv + pip install -r requirements.txt
3. **Unit Tests**: pytest tests/ -v
4. **Security Scan**: pip-audit (dependencies) + bandit (static analysis) — parallèle
5. **Build Docker Image**: Dockerfile.k8s
6. **Integration Tests**: Container + curl (SQLi, XSS, CMDi, Path Traversal)
7. **Deploy via ArgoCD**: argocd login + sync + wait
8. **Verify Deployment**: kubectl get pods/services/health

## Scripts de déploiement

### `build-and-deploy.sh`
- Build Docker image avec Dockerfile.k8s
- Compression en tar.gz
- Transfert 3-hop SCP: Kali → passrelle → haproxystage → K8s master
- Import containerd: `sudo ctr -n k8s.io images import`
- Rollout restart: `kubectl rollout restart deployment/beewaf`

### `scripts/deploy-manual.sh`
Alternative manuelle sans CI/CD:
```bash
docker build -f Dockerfile.k8s -t beewaf:${TAG} .
sudo ctr -n k8s.io images import /tmp/beewaf.tar.gz
kubectl apply -k k8s/overlays/${ENV}
kubectl rollout status deployment/beewaf -n beewaf
```

### `scripts/setup-cicd.sh`
Installation complète CI/CD:
- Jenkins via Helm chart (plugins: kubernetes, git, docker, pipeline)
- ArgoCD via kubectl apply install.yaml
- Ingress ArgoCD: argocd.dpc.com.tn
- CLI ArgoCD + AppProject + Applications

## Monitoring Docker Compose (`monitoring/docker-compose.monitoring.yml`)
Stack monitoring standalone: Prometheus + Grafana pré-provisionnée.
