# BeeWAF — Scripts, Tests & Documentation

## Scripts

### `scripts/scrape_backend_routes.py` (411 lignes)
Extraction automatique des routes depuis le code source des applications:
- **Spring Boot Java**: Parse les fichiers `*Controller.java` pour les annotations `@RequestMapping`, `@GetMapping`, `@PostMapping`, etc.
- **Angular**: Parse les fichiers `*routing*.ts` et `*module*.ts` pour les routes `RouterModule`
- **Output**: `waf/route_database.json` (base de données de routes pour FP management)

### `scripts/populate_fp_exceptions.py` (266 lignes)
Génération automatique d'exceptions FP à partir des routes scrapées:
- Crée des exceptions dans le FP Manager pour chaque route connue
- Catégories bypassées: regex-rce, regex-injection, regex-encoding_evasion, regex-idor_access
- Mots-clés upload: "uploadanalyse", "uploadanaly", "upload" → RCE bypass complet
- Mode dry-run: `--dry-run`, Force: `--force`

### `build-and-deploy.sh` (204 lignes)
Pipeline de build+deploy :
1. Build Docker `Dockerfile.k8s` avec ML pré-entraîné
2. Sauvegarde + compression `docker save | gzip`
3. Validation: démarrage container, health check, test SQLi/XSS/CMDi
4. Transfert 3-hop SCP vers le cluster DPC
5. Import containerd + rollout restart

### `scripts/deploy-manual.sh` (127 lignes)
Déploiement manuel avec kustomize:
```bash
docker build -f Dockerfile.k8s -t beewaf:$TAG .
sudo ctr -n k8s.io images import /tmp/beewaf.tar.gz
kustomize build $OVERLAY | kubectl apply -f -
kubectl rollout status deployment/beewaf -n beewaf
```

### `scripts/setup-cicd.sh` (304 lignes)
Installation complète Jenkins + ArgoCD:
```bash
# Jenkins via Helm
helm install jenkins jenkins/jenkins --namespace jenkins

# ArgoCD via manifest
kubectl apply -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml

# Configuration apps
kubectl apply -f argocd/appproject.yaml
kubectl apply -f argocd/application-dev.yaml
kubectl apply -f argocd/application-prod.yaml
```

### `scripts/deploy-to-cluster.sh`
Script de déploiement vers le cluster via SCP.

### `scripts/cluster-info.sh`
Informations sur le cluster K8s (pods, services, nœuds).

### `scripts/explore-idts.sh`
Exploration des applications IDTS sur le cluster.

### `scripts/monitor-tunnel.sh`
Tunnel SSH pour monitoring distant.

### `scripts/create_ssh_credential.groovy`
Script Groovy pour créer des credentials SSH dans Jenkins.

### `scripts/install-jenkins.sh`
Script d'installation de Jenkins simplifié.

### `scripts/beewaff_config.xml` / `scripts/beewaff_scm_config.xml`
Configurations Jenkins XML pour le pipeline BeeWAF (format Jenkinsfile alternatif).

## Scripts Python principaux

### `train_ml_models.py` (330 lignes)
Entraînement des modèles ML:
```bash
python train_ml_models.py --data data/csic_database.csv --save models/ml_engine.pkl
python train_ml_models.py --load models/ml_engine.pkl --test "/api/users?id=1 OR 1=1--"
```
Support multi-dataset: `--httpparams`, `--yangyang`, `--augment`

### `ml_server.py` (80 lignes)
Serveur ML standalone (utilisé par Dockerfile.ml):
- `/health`: Status du ML Engine
- `/predict`: Prédiction (url, body, headers, method)
- `/stats`: Statistiques d'entraînement

### `debug_regex.py` (estimation ~50 lignes)
Outil de debug pour tester les patterns regex.

### `test_regex_rules_temp.py`
Tests temporaires pour les règles regex.

### `dump_all_files.sh`
Script pour dumper tout le code source (utile pour backup/audit).

## Tests

### `tests/run_tests.py` (19 lignes)
Tests pytest de base:
```
health -> {'status': 'ok'}
echo benign -> 200 "hello world"
echo sqli -> 403 {'blocked': True, 'reason': 'regex-sqli'}
echo xss -> 403 {'blocked': True, 'reason': 'regex-xss'}
```

### `tests/test_waf.sh` (11 lignes)
Tests shell:
```bash
#!/bin/bash
BASE=http://127.0.0.1:8000
curl -s $BASE/health
curl -s -X POST $BASE/echo -d 'hello world'
curl -s -X POST $BASE/echo -d "1 OR 1=1; DROP TABLE users;"
curl -s -X POST $BASE/echo -d "<script>alert(1)</script>"
```

### `tests/test_rate_limit.py` (24 lignes)
Test du rate limiting:
```python
def test_rate_limit():
    headers = {'X-Real-IP': '1.2.3.4'}
    for i in range(65):
        r = client.post('/echo', data='ping', headers=headers)
        if r.status_code == 200:
            allowed += 1
        else:
            assert r.status_code == 429
    assert allowed <= 60
```

### `tests/test_admin_rules.py` (19 lignes)
Test des endpoints admin:
```python
def test_health_and_rules():
    r = client.get('/health')
    assert r.status_code == 200
    r2 = client.get('/admin/rules')
    assert r2.status_code == 200
    assert 'rules' in r2.json()
```

### `test_demo.sh` (33 lignes)
Script de démonstration complet:
```bash
TARGET="https://dev.idts.dpc.com.tn/login"
# 1. Normal GET → 200
# 2. SQLi POST → 403
# 3. XSS POST → 403
# 4. Path Traversal GET → 403
# 5. Evasion (Double URL Encode XSS) → 403
# 6. Scanner Bot (Nikto UA) → 403
# 7. Zero-Day Entropy → 403
# 8. Log4Shell (Virtual Patch) → 403
```

## Documentation

### `REQUETES_DEMO_BEEWAF.md` (174 lignes)
Guide de démonstration pour la soutenance avec curl commands pour:
- Trafic légitime (GET login, POST auth normal)
- Attaques classiques (SQLi, XSS, CMDi, Path Traversal)
- Évasions (double URL encode, hex/octal, SQL comments)
- Patches virtuels (Log4Shell, SSTI)
- Threat Intelligence (Nikto, sqlmap)
- Zero-Day / IA (haute entropie, polyglotte)

### `MANUAL_TESTING.md` (254 lignes)
Guide de test manuel complet:
- Endpoints de base (health, index, admin/rules)
- SQLi classique, XSS, CMDi, Path Traversal
- Tests de password reset
- Tests de fichiers sensibles
- Tests d'authentification
- Log4j, SSRF, SSTI
- Bypass NoSQL
- Tests ML (anomaly detector)

### `fp_dashboard_guide.md` (dans docs/)
Guide d'utilisation du FP Dashboard avec les workflows:
1. Analyse des violations
2. Marquage FP/Attack
3. Création d'exceptions
4. Auto-Tuning
5. Route Discovery

## Structure des tests

```
tests/
├── run_tests.py              # Tests pytest de base
├── test_waf.sh               # Tests shell
├── test_rate_limit.py        # Test rate limiting
└── test_admin_rules.py       # Test admin endpoints
```

Les tests couvrent:
- ✅ Health check
- ✅ Requête normale (echo)
- ✅ SQL Injection bloquée
- ✅ XSS bloqué
- ✅ Rate limiting (max 60 req/min)
- ✅ Admin rules endpoint
