# 🐝 BeeWAF — Analyse Complète du Projet de Fin d'Études

## 1. APERÇU GÉNÉRAL

**BeeWAF** est un Web Application Firewall (WAF) middleware Python/FastAPI développé par Mouldi Baha pour la DPC Tunisie. Il s'intercale en reverse proxy transparent devant les applications web d'entreprise (IDTS, Kairos) et inspecte chaque requête HTTP entrante via 27 modules de sécurité, 9824 règles regex et un moteur ML ensemble (Random Forest + Gradient Boosting).

- **Version déployée**: V-8.26
- **Cluster**: K8s v1.29.15, 5 nœuds (3 masters HA + 2 workers), Ubuntu 22.04, containerd 2.2.1, Calico CNI
- **Domaine**: beewaf.dpc.com.tn
- **Repo GitLab**: https://gitlab.dpc.com.tn/DPCProject/beewaf.git (branche main)
- **Accuracy ML**: 98.26% | F1: 94.74% | ROC AUC: 0.9995

---

## 2. ARCHITECTURE DE DÉPLOIEMENT

### Flux de trafic
```
Internet (Client)
    │ HTTPS (port 443)
    ▼
HAProxy (207.180.211.157) — Load Balancer externe, terminaison PROXY Protocol v2
    │ PROXY Protocol v2
    ▼
Nginx Ingress Controller (testhaworker2, 192.168.230.165)
    │ Namespace: ingress-nginx | TLS terminé ici
    │ Routing par Virtual Host:
    │   dev.idts.dpc.com.tn      → Service beewaf-proxy → BeeWAF
    │   idts.back.dpc.com.tn     → Service beewaf-proxy → BeeWAF
    │   front.kairos.dpc.com.tn  → Service beewaf-proxy → BeeWAF
    │   dev.kairos.dpc.com.tn    → Service beewaf-proxy → BeeWAF
    │   beewaf.dpc.com.tn        → Service beewaf-svc   → BeeWAF UI
    │   argocd.dpc.com.tn        → Service argocd-server
    ▼
BeeWAF Pod (testhamaster1, 192.168.2.62)
    │ Namespace: beewaf
    │ Image: depot.dpc.com.tn:8443/dev/beewaf:V-8.26
    │ Service ClusterIP: beewaf-svc (port 80 → 8000)
    │ [INSPECTION WAF — 27 modules, 9824 règles]
    │
    ├── BLOQUÉE → 403 renvoyé au client
    │
    ▼ PROPRE → forward vers backend
Applications Backend protégées:
    ├── dev.idts.dpc.com.tn    → idts-front (Angular SPA, testhaworker2)
    ├── idts.back.dpc.com.tn   → idts-back (Spring Boot 2.4, testhaworker2)
    ├── front.kairos.dpc.com.tn → kairos-front (Angular SPA, testhaworker2)
    └── dev.kairos.dpc.com.tn  → kairos-back-dev (Spring Boot 2.4, testhaworker1)
```

### Nœuds du Cluster

| Nœud | IP | Rôle |
|------|----|------|
| testhamaster1 | 192.168.90.10 | Control plane + BeeWAF pod (taint toléré) |
| testhamaster2 | 192.168.90.20 | Control plane + etcd |
| testhamaster3 | 192.168.90.30 | Control plane + etcd + CoreDNS |
| testhaworker1 | 192.168.90.40 | ArgoCD, Grafana/kube-stack, Kairos-back |
| testhaworker2 | 192.168.90.50 | Nginx Ingress, Apps front/back, Prometheus |

### Namespaces K8s
- **beewaf**: BeeWAF WAF engine + Elasticsearch
- **idts-test**: IDTS front/back + Service ExternalName → BeeWAF
- **kairos-test**: Kairos front/back + Service ExternalName → BeeWAF
- **ingress-nginx**: Nginx Ingress Controller
- **argocd**: ArgoCD (7 composants, GitOps CD)
- **cert-manager**: Let's Encrypt auto TLS
- **grafana**: kube-prometheus-stack
- **monitoring**: Grafana custom dashboard BeeWAF

---

## 3. PIPELINE D'INSPECTION WAF (27 modules, ordre d'exécution)

Chaque requête HTTP traverse les modules dans cet ordre impératif:

```
0.  Trusted IPs bypass — IPs de confiance passent directement
1.  IP Blacklist / Disallowed IPs
2.  Path Traversal (basique — ../ et encodages)
3.  Host Header Injection
4.  Sensitive Path Protection (.git, .env, wp-admin, etc.)
5.  XFF Spoof Detection
6.  Business Logic Validation
7.  HTTP Smuggling Detection (CL.TE, TE.CL)
8.  Range Header Abuse
9.  Brute Force Protection
10. DDoS Protection (rate limiting + slow-rate)
11. Protocol Validation (méthodes, headers, Content-Type, etc.)
12. Geo-blocking (Tor, VPN, pays, datacenter)
13. Bot Detection (basique + avancé JS challenges)
14. Threat Intelligence (CVE, C2, APT, IP reputation)
15. Session Protection (JWT, CSRF, fixation, replay)
16. API Rate Limiting / API Security
17. Virtual Patching (80+ CVE)
18. Cookie Security (tampering, flags manquants)
19. WebSocket Inspection
20. Payload Analyzer (DLP)
21. Evasion Detector (18 couches de désobfuscation)
22. Regex Rules Engine (9824 règles)
23. ML Engine (Random Forest + Gradient Boosting)
24. Zero-Day Detector (9 analyses heuristiques)
25. Adaptive Learning / Correlation Engine
26. Policy Manager (FP Manager — style F5 ASM)
```

### Hits des modules (observé sur 1h)

| Module | Hits/h | Rôle |
|--------|--------|------|
| ip-blacklist | 49 835 | Vérification liste noire auto |
| brute-force | 49 571 | Protection brute force |
| ddos | 49 571 | DDoS / rate limiting |
| geo-block | 3 489 | Blocage géographique |
| advanced-bot | 3 489 | Bots avancés |
| session | 3 488 | Protection session |
| api-security | 3 487 | Sécurité API |
| virtual-patching | 276 | Patches virtuels CVE |
| cookie-security | 276 | Sécurité cookies |
| evasion | 275 | Détection évasion |
| regex | 273 | Moteur règles |
| ml-engine | actif | ML ensemble mode active |

---

## 4. MOTEUR DE RÈGLES REGEX (9824 règles)

### Architecture des fichiers de règles

| Fichier | Règles | Catégories |
|---------|--------|-------------|
| `waf/rules.py` | 72 patterns | SQLi, XSS, CMDI, Path Traversal, SSRF, XXE, LDAP, NoSQL, JNDI, PHP Filter, SSTI, JSP, LFI, Python, JAR, GraphQL, Deser, Proto Pollution, JWT, Hex, Brute |
| `waf/rules_extended.py` | 589 | 26 catégories: SQLI_EXT, XSS_EXT, CRLF, OPEN_REDIRECT, REQUEST_SMUGGLING, CACHE_POISONING, WEBSOCKET, CORS_BYPASS, EL_INJECTION, RCE, INFO_DISCLOSURE, AUTH_BYPASS, SCANNER_PROBE, ENCODING_EVASION, WAF_BYPASS, LOG_INJECTION, EMAIL_INJECTION, XPATH, CSV_INJECTION, WORDPRESS, PHP_EXT, JAVA_SPRING, DOTNET, NODEJS, RUBY_RAILS, CVE |
| `waf/rules_advanced.py` | 426 | 13 catégories v4.0: API_SECURITY, CLOUD_ATTACKS, CONTAINER_K8S, OAUTH_SAML, FILE_UPLOAD, HTTP2_HTTP3, DESERIALIZATION, SSRF, RACE_CONDITION, BUSINESS_LOGIC, DRUPAL, JOOMLA, CVE_2024 |
| `waf/rules_v5.py` | 1209 | 17 catégories v5.0 |
| `waf/rules_mega_1.py` | 1120 | SQLI(300), XSS(250), CMDI(200), PATH_TRAV(150), SSRF(200), XXE_XSLT(100), SSTI(150), DESER(200) |
| `waf/rules_mega_2.py` | 540 | LDAP, XPATH, GRAPHQL, WEBSOCKET, CORS, EMAIL, LOG_INJECTION, HPP, OPEN_REDIRECT, SCANNER, WORDPRESS, CMS_OTHER, BRUTE_FORCE, CRYPTO |
| `waf/rules_mega_3.py` | 412 | PHP, JAVA_SPRING, NODEJS, DOTNET, CLOUD_INFRA, CONTAINER_K8S, CICD, DATA_EXFIL, IOT, AI_SUPPLY_CHAIN |
| `waf/rules_mega_4.py` | 287 | WAF_EVASION, SESSION_AUTH, RACE_BUSINESS, GRPC_PROTO, WEB_CACHE, HOST_HEADER, PRIVESC, LATERAL_PERSIST |
| `waf/rules_mega_5.py` | 313 | SQLI(400), XSS(350), CMDI(300), PATH_TRAV(250), SSRF(250), AUTH_BYPASS(250) |
| `waf/rules_mega_6.py` | 214 | ENCODING_EVASION, DB_PROTOCOL, FRAMEWORK, API_ABUSE, INFRA_CLOUD, NETWORK, SENSITIVE_DATA |
| `waf/rules_mega_7.py` | 1091 | SQL_KEYWORDS, XSS_EVENTS, SHELL_COMMANDS, SENSITIVE_PATHS, SCANNER, SSTI, DESER |
| `waf/rules_mega_8.py` | 1117 | WORDPRESS, CMS_OTHER, XXE, INJECTION, HTTP_ABUSE, API_ENDPOINT, WINDOWS |
| `waf/rules_mega_9.py` | 888 | PHP, JAVA, SCRIPTING, CLOUD_CONTAINER, INJECT_MISC, REDOS |
| `waf/rules_mega_10.py` | 777 | CVE, WAF_BYPASS, FILE_ATTACKS, CICD, SECRETS, MOBILE_IOT |
| `waf/rules_mega_11.py` | 576 | HTTP_SPLIT, DNS_SSRF, RACE_TIMING, IDOR, SHELL, SENSITIVE_FILES, XSS, SQLI |
| `waf/rules_mega_12.py` | 152 | ENCODING, REGEX_ATTACKS, API_PROTOCOL |

### Système de détection en 6 étapes
1. **High-Severity Check**: 14 patterns critiques (SQLi, XSS, RCE) — toujours bloqués même sur ALLOW_PATHS
2. **Malicious Header Check**: 9 patterns de headers malicieux
3. **Domain-Specific Allowlist**: par host (IDTS back/front, Kairos back/front)
4. **Safe Request Filter**: pré-filtre rapide pour requêtes évidentes
5. **URL Decoding**: `unquote()` et `unquote_plus()` pour détecter attaques encodées
6. **Full Regex Scan**: 9824 règles sur path + body + headers

---

## 5. MOTEUR ML (Machine Learning)

### Architecture 3 modèles ensemble (mode advanced)

| Modèle | Type | Poids | Performance |
|--------|------|-------|-------------|
| IsolationForest | Non-supervisé | 0.0 (désactivé) | Accuracy ~77% (cause FP) |
| RandomForest | Supervisé | 0.45 | F1 ~0.95 |
| GradientBoosting | Supervisé | 0.55 | F1 ~0.95 |
| **Ensemble** | Pondéré | - | **F1: 0.927** |

### Métriques production
- Accuracy: 98.26% | Precision: 95% | Recall: 93% | F1: 94.74% | ROC AUC: 0.9995
- Seuil de blocage: 0.70
- Dataset d'entraînement: CSIC 2010 (61 065 samples) + trafic collecté (572 samples)
- Features: 35 (longueur, distribution caractères, mots-clés, encodage, structure, contexte)

### Top 10 features importantes
1. uppercase_ratio (16.9%)
2. entropy (8.9%)
3. special_char_ratio (8.6%)
4. url_encoding_count (8.1%)
5. special_char_count (8.0%)
6. cmd_keyword_count (7.2%)
7. dangerous_char_score (6.8%)
8. digit_ratio (6.5%)
9. url_length (4.0%)
10. body_length (3.6%)

### Lifecycle mode
- **observation**: ML collecte du traffic, ne bloque jamais (défaut en production)
- **active**: ML bloque les requêtes avec attack_score >= threshold

### Auto-retraining
- Déclenché à 500 échantillons, puis tous les 1000
- Mixe les nouveaux échantillons avec une baseline (5:1) pour ne pas perdre la connaissance initiale
- Sauvegarde atomique: écriture dans `.tmp` puis `os.replace()`

### DataLoaders
- **CSICDataLoader**: Dataset CSIC 2010 (61K samples)
- **HttpParamsDataLoader**: Morzeux/HttpParamsDataset (SQLi, XSS, CMDI, path-traversal)
- **YangYangDataLoader**: ~270K attack samples from HuggingFace
- **ModernAttackSynthesizer**: SSRF, NoSQL, SSTI, Log4Shell, XXE, proto pollution, etc.

---

## 6. MODULES DÉTAILLÉS

### waf/protocol_validator.py (537 lignes)
- Validation HTTP RFC 7230-7235
- Request smuggling (CL.TE, TE.CL, TE.TE)
- Content-Type enforcement, taille limites (URL 8192, headers 100, cookie 4096)
- Null byte injection, unicode homoglyph, HTTP Parameter Pollution
- 11 checks: URL length, header count, CRLF, méthodes HTTP, Content-Length mismatch

### waf/geo_block.py (381 lignes)
- Blocage Tor exit nodes (40+ pré-chargés + mise à jour dynamique/h)
- VPN/Proxy ranges (NordVPN, Mullvad, ExpressVPN, CyberGhost)
- Datacenter ranges (AWS, GCP, Azure, Cloudflare, DigitalOcean, etc.)
- Pays à haut risque (KP, CN, RU, IR, SY)
- Scoring géographique 0-1

### waf/bot_detector.py (767 lignes)
- 50+ signatures d'outils d'attaque (nikto, sqlmap, nmap, gobuster, metasploit, etc.)
- Bots connus autorisés (Googlebot, Bingbot, etc.)
- Behavioral analysis (timing, patterns)
- Browser fingerprinting (Accept, Accept-Language, Sec-Ch-Ua)
- Honeypot traps (/.env, /.git, /wp-admin, /actuator, etc.)
- Score pondéré 0-1, seuil de blocage 0.85

### waf/ddos_protection.py (629 lignes)
- ConnectionTracker: détection flood par IP
- SlowRateDetector: Slowloris, Slow POST, Slow Read
- HTTP Flood mitigation
- Amplification Attack detection (response >> request)
- Auto-escalation progressive (warn → captcha → throttle → block)
- Config: RPM_LIMIT=3000, mode=delay (par défaut) ou block

### waf/threat_intel.py (928 lignes)
- 25+ CVEs détectées (Log4Shell, Spring4Shell, Shellshock, ProxyShell, etc.)
- 8 APT signatures (SolarWinds, Cobalt Strike, Lazarus, Emotet, etc.)
- Domaines C2/Callback (burpcollaborator, interactsh, dnslog, etc.)
- Paths de reconnaissance (/.env, /actuator, /swagger-ui, /jenkins, etc.)
- MITRE ATT&CK mapping
- IP reputation scoring dynamique

### waf/session_protection.py (726 lignes)
- Session fixation detection (ID dans URL/Referer)
- Session tracking avec binding IP/User-Agent
- JWT validation (alg:none, weak HMAC, embedded JWK, JKU, X5U, expiration)
- Cookie security analysis (Secure, HttpOnly, SameSite)
- CSRF detection, concurrent session detection, replay attack detection
- Max concurrent sessions: 5, timeout: 3600s

### waf/api_security.py (699 lignes)
- JSON depth validation (max 20 niveaux, 500 keys, 5MB)
- XML Bomb prevention (Billion Laughs)
- GraphQL depth limiting
- REST method enforcement
- API Key pattern validation
- BOLA/IDOR detection
- Rate limiting per endpoint

### waf/evasion_detector.py (804 lignes)
- 18 couches de désobfuscation successives:
  1. URL Decoding simple
  2. Double URL Decoding
  3. Triple URL Decoding
  4. HTML Entity Decoding (named, numeric, hex)
  5. Unicode Normalization (NFKC + homoglyphes)
  6. UTF-8 Overlong Encoding (%c0%ae, %e0%80%ae)
  7. Base64 Decoding (seuil 16+ chars)
  8. Hex Decoding (\xNN, 0xNN)
  8b. Raw Hex Decoding (27204f5220 → ' OR ')
  9. Octal Decoding
  10. JavaScript Unicode Escape (\uNNNN)
  11. CSS Escape Sequences
  12. Mixed Encoding (combinaisons)
  13. Null Byte Removal
  14. Whitespace Normalization
  15. Comment Stripping (SQL, JS, HTML)
  16. Case Normalization + Homoglyphs
  17. Path Canonicalization
  18. JSON/XML Entity Decoding

### waf/virtual_patching.py (663 lignes)
- 80+ CVE-specific virtual patches
- CVE-2021-44228 (Log4Shell), CVE-2022-22965 (Spring4Shell), CVE-2023-34362 (MOVEit)
- CVE-2023-4966 (Citrix Bleed), CVE-2017-5638 (Struts), CVE-2021-34473 (ProxyShell)
- CVE-2021-26855 (ProxyLogon), CVE-2022-26134 (Confluence OGNL), CVE-2022-1388 (F5 BIG-IP)
- CVE-2024-4577 (PHP-CGI), CVE-2024-21887 (Ivanti), CVE-2014-6271 (Shellshock)
- CVE-2018-20062 (ThinkPHP), CVE-2021-21972 (VMware vCenter)
- Support regex, header, path, body matching
- Auto-expiry, hot-reload, enable/disable individuel

### waf/cookie_security.py (367 lignes)
- HMAC SHA-256 cookie signing
- Cookie encryption (AES-GCM via Fernet)
- Cookie jar analysis (Secure, HttpOnly, SameSite manquants)
- Cookie injection/poisoning detection
- Duplicate cookie detection, cookie bomb protection
- 15+ patterns sensibles (session, auth, jwt, csrf, api_key, etc.)

### waf/zero_day_detector.py (1003 lignes)
- 9 analyses heuristiques: entropie Shannon, densité chars spéciaux, profondeur d'encodage, N-gram anomaly, control chars, shellcode, polyglot, length anomaly, repetition analysis
- Canonicalization pipeline (URL, HTML, Unicode, hex, base64)
- Actions graduées: allow → log → challenge → block
- Seuil block: 0.78, challenge: 0.58, log: 0.35
- Positive recognition: JWT (-0.18), JSON body (-0.08), UUID (-0.04), hash (-0.05)
- Baseline adaptative par endpoint avec online learning

### waf/fp_manager.py (1724 lignes) — F5 ASM-style Policy Manager
- **SecurityPolicy**: blocking/transparent/learning modes
- **AttackSignature**: staging/enabled/disabled avec FP rate tracking
- **SignatureSet**: grouped signatures
- **PolicyException**: granular scope (URL, URL_WILDCARD, parameter, header, cookie, IP, method, global)
- **Violation**: avec feedback (FP/Attack/Undecided), backfill
- **BlockingSettings**: per-violation alarm/block/learn
- **TrafficLearning**: auto-learn URLs/parameters/headers
- **PolicyBuilder**: auto-suggest exceptions
- **Trusted/Disallowed IPs**: with expiry
- **AutoTuning**: ajuste automatiquement les seuils ML par signature
- **Policy Import/Export**: avec versioning
- Persistence: /app/data/policy/security_policy.json (PVC 2Gi)
- FP Rate actuel: ~31% (382 violations pending review)

### waf/route_registry.py (515 lignes)
- Centralized FP management — remplace les allowlists fragmentées
- Scraping automatique des routes des applications IDTS + Kairos
- Génération automatique d'exceptions FP
- Route database: waf/route_database.json
- Host → Project mapping (4 applications)

### waf/correlation_engine.py (520 lignes)
- Multi-phase attack chain detection (recon → weaponization → delivery → exploitation → installation → C2 → actions)
- Lockheed Martin Cyber Kill Chain mapping
- Cross-IP campaign correlation
- Temporal pattern analysis
- Threat scoring escalation (seuil block: 80+)

### waf/adaptive_learning.py (436 lignes)
- Positive security model (allow only known-good)
- EndpointProfile: known_params, param_value_patterns, content_types, body_size, response_codes
- Auto-learn endpoints from clean traffic
- Modes: learning (observe), detect (alarm), enforce (block)

### Autres modules
- **waf/dlp.py**: Data Leak Prevention — scan des réponses pour données sensibles
- **waf/response_cloaking.py**: Suppression des fingerprints serveur + masquage d'erreurs
- **waf/websocket_inspector.py**: Inspection profonde des messages WebSocket
- **waf/payload_analyzer.py**: Analyse de contenu (file uploads, JSON, XML)
- **waf/compliance_engine.py**: Scoring OWASP Top 10 & PCI DSS
- **waf/compliance_engine_v5.py**: 7 frameworks (OWASP/PCI/GDPR/SOC2/NIST/ISO/HIPAA)
- **waf/ratelimit.py**: Rate limiter sliding window + IP blocklist auto
- **waf/clamav_scanner.py**: Scan antivirus via ClamAV des uploads
- **waf/api_discovery.py**: Shadow API detection, GraphQL security, OpenAPI enforcement
- **waf/threat_feed.py**: MITRE ATT&CK mapping, C2/TOR/APT tracking, IOC management
- **waf/bot_manager_advanced.py**: JS challenges, device fingerprint, TLS JA3, credential stuffing
- **waf/performance_engine.py**: Regex cache, Bloom filter, request dedup, pipeline profiler
- **waf/cluster_manager.py**: Leader election, distributed rate limiting, config sync
- **waf/auto_allowlist.py**: Auto-allowlist basé sur feedback FP

---

## 7. MÉTRIQUES PROMETHEUS (19 métriques)

| Métrique | Type | Description |
|----------|------|-------------|
| `beewaf_requests_total` | Counter | Requêtes totales (method, endpoint, status) |
| `beewaf_blocked_total` | Counter | Requêtes bloquées (reason) |
| `beewaf_active_requests` | Gauge | Requêtes en cours |
| `beewaf_request_latency_seconds` | Histogram | Latence par requête |
| `beewaf_module_hits_total` | Counter | Hits par module WAF |
| `beewaf_fp_rate` | Gauge | Taux de faux positifs instantané |
| `beewaf_fp_total` | Counter | FP confirmés (reason) |
| `beewaf_attack_confirmed_total` | Counter | Attaques confirmées (reason) |
| `beewaf_violations_pending` | Gauge | Violations en attente de review |
| `beewaf_allowlist_size` | Gauge | Taille allowlist dynamique |
| `beewaf_rules_count` | Gauge | Nombre de règles actives (9824) |
| `beewaf_model_loaded` | Gauge | ML chargé (1/0) |

### Grafana Dashboard
- 26 panels, 6 sections: Vue d'ensemble (8), Trafic/Blocage (5), Performance/Latence (2), HTTP Analysis (3), Modules WAF (2), FP/Learning (6)
- URL: https://beewaf.dpc.com.tn/grafana/
- Grafana v11.2.0

### ELK Stack
- Filebeat → Logstash → Elasticsearch → Kibana
- 8 visualisations: pie charts (attacks by reason, attack types, HTTP status codes), line chart (over time), table (top IPs), metrics (total blocked, total requests), bar chart (by method)
- Index: beewaf-logs-{YYYY.MM.dd}

---

## 8. CI/CD — GITOPS AVEC ARGOCD

### Pipeline Jenkins
1. Checkout code depuis GitLab
2. Install dependencies (venv + pip)
3. Unit Tests (pytest)
4. Security Scan (pip-audit + bandit)
5. Build Docker Image (Dockerfile.k8s)
6. Integration Tests (container + curl tests)
7. Deploy via ArgoCD (sync)
8. Verify Deployment (pods + services + health)

### Workflow de déploiement
```
1. git push develop → corrections dev
2. git merge develop→main
3. ArgoCD détecte le changement sur main
4. docker build -f Dockerfile.k8s (ML pré-entraîné)
5. docker push V-8.x → depot.dpc.com.tn:8443/dev/beewaf
6. ctr import → containerd de testhamaster1
7. kubectl rollout restart → ArgoCD ou manuel
```

### Transport d'image (3-hop SCP)
```
Kali → passrelle.dpc.com.tn:258 → haproxystage.dpc.com.tn:8520 → K8s master (192.168.90.10)
```

### Apps ArgoCD
- beewaf (Healthy), idts (Progressing), idts-front-dev, kairos-back-dev, kairos-front-dev

---

## 9. TLS & CERTIFICATS

- Let's Encrypt Production via cert-manager
- ClusterIssuer: letsencrypt-prod
- Renouvellement automatique ACME
- Domaines: beewaf.dpc.com.tn, dev.idts.dpc.com.tn, idts.back.dpc.com.tn, dev.kairos.dpc.com.tn, front.kairos.dpc.com.tn, argocd.dpc.com.tn

---

## 10. STOCKAGE PERSISTANT

| PVC | Taille | Chemin | Contenu |
|-----|--------|--------|---------|
| beewaf-data | 2Gi | /app/data | security_policy.json, ml_collected.jsonl, ml_engine.pkl |
| hostPath | - | /opt/beewaf-projects | Code source applications (read-only) |

---

## 11. BACKEND_MAP (routage par Host header)

```json
{
  "dev.idts.dpc.com.tn": "http://idts-front-service.idts-test.svc.cluster.local:80",
  "idts.back.dpc.com.tn": "http://idts-back.idts-test.svc.cluster.local:80",
  "front.kairos.dpc.com.tn": "http://kairos-front-service.kairos-test.svc.cluster.local:80",
  "dev.kairos.dpc.com.tn": "http://kairos-back-dev.kairos-test.svc.cluster.local:80"
}
```

---

## 12. FICHIERS DE CONFIGURATION CLÉS

### Dockerfiles
- `Dockerfile`: Base avec ClamAV
- `Dockerfile.k8s`: PRODUCTION, single-stage, ML pré-entraîné pendant le build
- `Dockerfile.ml`: Standalone ML engine
- `Dockerfile.zd`: Standalone zero-day detector
- `Dockerfile.full`: Full avec build-essential
- `Dockerfile.runtime`: Runtime minimal
- `Dockerfile.final`: Final sans ML training

### K8s Manifests
- `k8s/deployment.yaml`: Deployment avec probes, resources, env vars, volumes
- `k8s/service.yaml`: ClusterIP port 80
- `k8s/ingress.yaml`: Ingress Nginx avec TLS
- `k8s/pvc.yaml`: 2Gi persistent volume
- `k8s/secrets.yaml`: Template secrets (API key)
- `k8s/namespace.yaml`: Namespace beewaf

### Docker Compose
- `docker-compose.yaml`: WAF + Nginx (minimal)
- `docker-compose-elk.yaml`: WAF + Nginx + ELK (complet)
- `docker-compose-elk.ddos-test.yaml`: ELK avec test DDoS
- `docker-compose-dvwa-demo.yaml`: WAF + DVWA

### Monitoring
- `monitoring/prometheus/prometheus.yml`: Scrape config
- `monitoring/grafana/dashboards/beewaf-overview.json`: Dashboard 26 panels
- `monitoring/grafana/provisioning/datasources/prometheus.yml`: Datasource
- `monitoring/docker-compose.monitoring.yml`: Stack monitoring

### ELK
- `elk/logstash/pipeline/beewaf.conf`: Pipeline Logstash (parse JSON → enrich blocked events)
- `elk/filebeat/filebeat.yml`: Filebeat container logs → Logstash
- `elk/logstash/config/logstash.yml`: Logstash config

### ArgoCD
- `argocd/beewaf-app.yaml`: Application ArgoCD (repo, syncPolicy, ignoreDifferences)
- `argocd/namespace.yaml`: Namespace argocd

### Scripts
- `build-and-deploy.sh`: Build + SCP 3-hop + ctr import
- `scripts/deploy-manual.sh`: Déploiement manuel avec kustomize
- `scripts/setup-cicd.sh`: Installation Jenkins + ArgoCD
- `scripts/scrape_backend_routes.py`: Scrape routes des apps Spring Boot + Angular
- `scripts/populate_fp_exceptions.py`: Auto-génération d'exceptions FP
- `scripts/cluster-info.sh`: Info cluster
- `scripts/explore-idts.sh`: Exploration des apps IDTS
- `train_ml_models.py`: Entraînement ML offline
- `test_demo.sh`: Tests de démonstration
- `debug_regex.py`: Debug regex

### Tests
- `tests/run_tests.py`: Tests de base (health, echo, sqli, xss)
- `tests/test_waf.sh`: Tests shell (health, benign, sqli, xss)
- `tests/test_rate_limit.py`: Test rate limiting
- `tests/test_admin_rules.py`: Test admin endpoints

### Environnement (variables)
```ini
BEEWAF_API_KEY=aw9iNhDsr7ULhnj9A20lXHI4_sPXogpuLxBSmmhtPShtTomwmgR-Aw
BEEWAF_MODEL_PATH=/app/data/model.pkl
BEEWAF_ML_ENGINE_PATH=/app/data/ml_engine.pkl
BEEWAF_ML_MODE=advanced
BEEWAF_ML_LIFECYCLE=observation
BEEWAF_RATE_LIMIT_MAX=500
BEEWAF_RATE_LIMIT_WINDOW=60
BEEWAF_DDOS_RPM_LIMIT=3000
BEEWAF_DDOS_THROTTLE_MODE=delay
BACKEND_URL=http://idts-back.idts-test.svc.cluster.local:80
BACKEND_MAP={"dev.idts.dpc.com.tn":"http://idts-front-service...","idts.back.dpc.com.tn":"http://idts-back...",...}
BEEWAF_PROJECTS_DIR=/opt/beewaf-projects
```

---

## 13. DATASETS D'ENTRAÎNEMENT

| Fichier | Description |
|---------|-------------|
| `data/csic_database.csv` | CSIC 2010 HTTP Dataset (61K samples) |
| `data/httpparams_full.csv` | Morzeux/HttpParamsDataset |
| `data/yangyang_web_attacks.csv` | YangYang-Research HFF dataset (~270K attack samples) |
| `data/train_demo.csv` | Dataset démo |
| `data/train_synthetic.csv` | Dataset synthétique |
| `data/train_kaggle.csv` | Dataset Kaggle |

### Modèles ML entraînés
- `models/ml_engine.pkl`: Modèle ensemble (RF + GB) complet
- `models/model.pkl`: Legacy anomaly model

---

## 14. INTERFACES D'ACCÈS

| Interface | URL | Auth |
|-----------|-----|------|
| BeeWAF FP Dashboard | https://beewaf.dpc.com.tn/fp-dashboard/ | X-FP-API-Key |
| Grafana BeeWAF | https://beewaf.dpc.com.tn/grafana/ | admin / CHANGE_ME |
| ArgoCD UI | https://argocd.dpc.com.tn | admin / (secret) |
| Kibana | https://kibana.dpc.com.tn | - |
| Admin API | https://beewaf.dpc.com.tn/admin/* | X-API-Key |
| IDTS App | https://dev.idts.dpc.com.tn | - |
| Kairos App | https://dev.kairos.dpc.com.tn | - |

---

## 15. HISTORIQUE DES CORRECTIONS (depuis déploiement)

| Version | Fix |
|---------|-----|
| v8.10 | Version initiale déployée |
| v8.10+ | Calico ipipMode Always→CrossSubnet (ArgoCD TLS timeout) |
| v8.11 | Fix NoSQL injection bypass sur routes allowlistées |
| v8.12 | Fix HIGH_SEVERITY allowlist bypass + patterns SSTI/deserialisation |
| v8.13 | Trusted IPs bypass DDoS auto-blocklist |
| v8.14 | Fix REQUESTS_TOTAL sur 33 chemins de blocage + FP rate formula + Dashboard Grafana fixes |
| v8.15 | Dataset CSIC dans /app/static/ (fix PVC masquage) + entraînement ML async |
| v8.26 | Version actuelle — nombreux fixes bypass et améliorations ML |

---

## 16. STRUCTURE COMPLÈTE DU PROJET

```
beewaf/
├── app/
│   ├── main.py              # Application FastAPI principale (3123 lignes)
│   ├── fp_dashboard.py      # Dashboard FP Manager (style F5 ASM)
│   └── admin_ui.html        # UI Admin (vide)
├── waf/
│   ├── __init__.py           # Module init + version
│   ├── rules.py              # Règles regex base (72 patterns)
│   ├── rules_extended.py     # Règles étendues (589 patterns)
│   ├── rules_advanced.py     # Règles avancées v4.0 (426 patterns)
│   ├── rules_v5.py           # Règles v5.0 (1209 patterns)
│   ├── rules_mega_1..12.py   # Règles méga base de données (~7000 patterns)
│   ├── ml_engine.py          # Moteur ML (2589 lignes)
│   ├── fp_manager.py         # Policy Manager F5 ASM-style (1724 lignes)
│   ├── ratelimit.py          # Rate limiter + IP blocklist
│   ├── protocol_validator.py # Validation HTTP (537 lignes)
│   ├── geo_block.py          # Geo-blocking (381 lignes)
│   ├── bot_detector.py       # Bot detection (767 lignes)
│   ├── bot_manager_advanced.py # Bot avancé (JS challenges, credential stuffing)
│   ├── ddos_protection.py    # DDoS protection (629 lignes)
│   ├── threat_intel.py       # Threat intelligence (928 lignes)
│   ├── threat_feed.py        # Threat feed MITRE ATT&CK
│   ├── session_protection.py # Session protection (726 lignes)
│   ├── api_security.py       # API security (699 lignes)
│   ├── api_discovery.py      # API discovery (shadow APIs)
│   ├── evasion_detector.py   # Evasion detector 18 couches (804 lignes)
│   ├── virtual_patching.py   # Virtual patching 80+ CVE (663 lignes)
│   ├── cookie_security.py    # Cookie security (367 lignes)
│   ├── zero_day_detector.py  # Zero-day detection (1003 lignes)
│   ├── correlation_engine.py # Correlation engine (520 lignes)
│   ├── adaptive_learning.py  # Adaptive learning (436 lignes)
│   ├── route_registry.py     # Route registry (515 lignes)
│   ├── auto_allowlist.py     # Auto-allowlist
│   ├── clamav_scanner.py     # ClamAV scanner
│   ├── compliance_engine.py  # Compliance OWASP/PCI DSS
│   ├── compliance_engine_v5.py # Compliance 7 frameworks
│   ├── dlp.py                # Data leak prevention
│   ├── payload_analyzer.py   # Payload analyzer
│   ├── response_cloaking.py  # Response cloaking
│   ├── websocket_inspector.py # WebSocket inspector
│   ├── performance_engine.py # Performance engine (cache, bloom filter)
│   ├── cluster_manager.py    # Cluster manager (leader election)
│   ├── route_database.json   # Base de données des routes
│   └── anomaly.py            # Legacy anomaly detection
├── data/
│   ├── csic_database.csv     # CSIC 2010 dataset
│   ├── httpparams_full.csv   # HttpParams dataset
│   ├── yangyang_web_attacks.csv # YangYang dataset
│   ├── train_demo.csv        # Training démo
│   ├── train_kaggle.csv      # Training Kaggle
│   └── train_synthetic.csv   # Training synthétique
├── models/
│   ├── ml_engine.pkl         # Modèle ML entraîné
│   └── model.pkl             # Legacy model
├── k8s/
│   ├── deployment.yaml       # Déploiement K8s
│   ├── service.yaml          # Service K8s
│   ├── ingress.yaml          # Ingress Nginx
│   ├── pvc.yaml              # PersistentVolumeClaim
│   ├── secrets.yaml          # Secrets template
│   ├── namespace.yaml        # Namespace
│   ├── kustomization.yaml    # Kustomize
│   ├── base/                 # Kustomize base overlays
│   └── tls/                  # Certificats TLS
├── argocd/
│   ├── beewaf-app.yaml       # ArgoCD Application
│   ├── application-dev.yaml  # Application dev
│   ├── application-prod.yaml # Application prod
│   ├── appproject.yaml       # AppProject ArgoCD
│   └── namespace.yaml        # Namespace argocd
├── elk/
│   ├── logstash/config/logstash.yml
│   ├── logstash/pipeline/beewaf.conf
│   └── filebeat/filebeat.yml
├── monitoring/
│   ├── grafana/dashboards/beewaf-overview.json
│   ├── grafana/provisioning/datasources/prometheus.yml
│   ├── prometheus/prometheus.yml
│   └── docker-compose.monitoring.yml
├── scripts/
│   ├── scrape_backend_routes.py    # Scrape routes Spring Boot + Angular
│   ├── populate_fp_exceptions.py   # Auto FP exceptions
│   ├── deploy-manual.sh            # Déploiement manuel
│   ├── deploy-to-cluster.sh        # Déploiement cluster
│   ├── setup-cicd.sh               # Setup CI/CD
│   ├── install-jenkins.sh          # Install Jenkins
│   ├── cluster-info.sh             # Info cluster
│   ├── explore-idts.sh             # Explore IDTS
│   ├── monitor-tunnel.sh           # Tunnel monitoring
│   ├── create_ssh_credential.groovy # Credential Jenkins
│   ├── beewaff_config.xml          # Config Jenkins XML
│   └── beewaff_scm_config.xml      # SCM config XML
├── tests/
│   ├── run_tests.py            # Tests pytest base
│   ├── test_waf.sh             # Tests shell
│   ├── test_rate_limit.py      # Test rate limit
│   └── test_admin_rules.py     # Test admin rules
├── docs/
│   └── fp_dashboard_guide.md   # Guide du dashboard FP
├── Dockerfile                  # Base avec ClamAV
├── Dockerfile.k8s              # PRODUCTION (ML pré-entraîné)
├── Dockerfile.ml               # ML standalone
├── Dockerfile.zd               # Zero-day standalone
├── Dockerfile.full             # Full avec build-essential
├── Dockerfile.runtime          # Runtime minimal
├── Dockerfile.final            # Final
├── docker-compose.yaml         # Stack minimal
├── docker-compose-elk.yaml     # Stack complet avec ELK
├── docker-compose-elk.ddos-test.yaml # ELK + DDoS test
├── docker-compose-dvwa-demo.yaml     # WAF + DVWA
├── nginx.conf                  # Nginx reverse proxy config
├── Jenkinsfile                 # Pipeline Jenkins CI/CD
├── requirements.txt            # Dépendances Python
├── train_ml_models.py          # Script entraînement ML
├── ml_server.py                # Serveur ML standalone
├── test_demo.sh                # Tests démo
├── debug_regex.py              # Debug regex
├── build-and-deploy.sh         # Build + déploiement
├── ARCHITECTURE.md             # Architecture détaillée
├── CARACTERISTIQUES_MODULES.md # Analyse détaillée des modules
├── REQUETES_DEMO_BEEWAF.md     # Requêtes de démonstration
├── MANUAL_TESTING.md           # Guide de test manuel
├── README.md                   # README principal
└── pfe.md                      # CE FICHIER — analyse complète
```

---

## 17. STATISTIQUES CLÉS

| Métrique | Valeur |
|----------|--------|
| Règles Regex | 9 824 (après déduplication de 262 patterns) |
| Catégories d'Attaques | 19+ |
| Modules WAF | 27 |
| Containers Docker (stack complet) | 6 |
| Datasets Training | 126 184+ lignes |
| Taille Modèle ML | ~387 KB |
| Visualisations Kibana | 8 |
| Panneaux Grafana | 26 |
| Accuracy ML | 98.26% |
| F1 Score ML | 94.74% |
| ROC AUC | 0.9995 |
| Nœuds Cluster | 5 (3 masters + 2 workers) |
| PVC | 2Gi |
| FP Rate | ~31% (en cours d'amélioration) |
| Violations en attente | 382 |
| Signatures actives | 56 |
| Exceptions | 302 |
| IPs Disallowed | 8 |
| IPs Trusted | configurable |
| Versions déployées | V-8.10 → V-8.26 |

---

## 18. APPLICATIONS PROTÉGÉES

### IDTS (Identification et Traçabilité des Salariés)
- Frontend: Angular SPA → dev.idts.dpc.com.tn
- Backend: Spring Boot 2.4 → idts.back.dpc.com.tn
- GitLab: https://gitlab.dpc.com.tn/DPCProject/idts_back.git (branche `securite`)
- Endpoints API: /api/auth/*, /api/chantiers, /api/clients, /api/factures, /api/pointage, /api/taches, /api/salaires, /api/notifications, etc.

### Kairos (Gestion RH / pointage)
- Frontend: Angular SPA → front.kairos.dpc.com.tn
- Backend: Spring Boot 2.4 → dev.kairos.dpc.com.tn
- Endpoints API: /auth, /contact, /api/basic_Material, /api/PrimaryMatrial, /api/PackagingAll, /api/lot, /api/Customer, /api/bcclient, etc.

---

## 19. CORRECTIONS RESTANTES (Vulnérabilités non corrigées)

| # | Vulnérabilité | Module | Priorité |
|---|--------------|--------|----------|
| 1 | IP blocklist trop agressif (seuil=20) | Core | Medium |
| 2 | Liste Tor non mise à jour dynamiquement (fallback statique) | Geo/IP | Medium |
| 3 | DVWA mode codé en dur | Session | Medium |
| 4 | ML dataset sans variantes encodées | ML | High |
| 5 | Content-Type invalide non bloquant | Protocol/API | Medium |
| 6 | python-requests/curl non bloqués | Bot | Medium |
| 7 | JWT expiré non bloquant | Session | Medium |
