# BeeWAF — Structure Complète du Projet

```
beewaf/
├── app/                                # Application FastAPI principale
│   ├── main.py                         # 3123 lignes — Application FastAPI + middleware WAF
│   ├── fp_dashboard.py                 # 674+ lignes — Dashboard FP Manager (F5 ASM-style)
│   └── admin_ui.html                   # Template UI admin (vide)
│
├── waf/                                # Modules WAF (27 modules)
│   ├── __init__.py                     # 91 lignes — Init module + version
│   │
│   │   # MOTEUR DE RÈGLES (9824 patterns)
│   ├── rules.py                        # 1519 lignes — 72 patterns base + compilation
│   ├── rules_extended.py               # 1064 lignes — 589 patterns étendus
│   ├── rules_advanced.py               # 749 lignes — 426 patterns avancés v4
│   ├── rules_v5.py                     # 1026+ lignes — 1209 patterns v5
│   ├── rules_mega_1.py                 # 1136+ lignes — 1120 patterns méga #1
│   ├── rules_mega_2.py                 # règles méga #2 (540 patterns)
│   ├── rules_mega_3.py                 # règles méga #3 (412 patterns)
│   ├── rules_mega_4.py                 # règles méga #4 (287 patterns)
│   ├── rules_mega_5.py                 # règles méga #5 (313 patterns)
│   ├── rules_mega_6.py                 # règles méga #6 (214 patterns)
│   ├── rules_mega_7.py                 # règles méga #7 (1091 patterns)
│   ├── rules_mega_8.py                 # règles méga #8 (1117 patterns)
│   ├── rules_mega_9.py                 # règles méga #9 (888 patterns)
│   ├── rules_mega_10.py                # règles méga #10 (777 patterns)
│   ├── rules_mega_11.py                # règles méga #11 (576 patterns)
│   └── rules_mega_12.py                # 196 lignes — 152 patterns méga #12
│   │
│   │   # MOTEUR ML
│   ├── ml_engine.py                    # 2589 lignes — RF + GB + dataset management
│   │
│   │   # MANAGEMENT DES POLITIQUES
│   ├── fp_manager.py                   # 1724 lignes — Policy Manager F5 ASM-style
│   ├── route_registry.py               # 515 lignes — Centralized FP management
│   ├── auto_allowlist.py               # Auto-allowlist basée feedback
│   │
│   │   # MODULES DE SÉCURITÉ
│   ├── protocol_validator.py           # 537 lignes — Validation HTTP
│   ├── geo_block.py                    # 381 lignes — Geo-blocking
│   ├── bot_detector.py                 # 767 lignes — Bot detection
│   ├── bot_manager_advanced.py         # Bot avancé (JS challenges)
│   ├── ddos_protection.py              # 629 lignes — DDoS protection
│   ├── threat_intel.py                 # 928 lignes — Threat intelligence
│   ├── threat_feed.py                  # MITRE ATT&CK
│   ├── session_protection.py           # 726 lignes — Session protection
│   ├── api_security.py                 # 699 lignes — API security
│   ├── api_discovery.py                # Shadow API detection
│   ├── evasion_detector.py             # 804 lignes — 18 couches désobfuscation
│   ├── virtual_patching.py             # 663 lignes — 80+ CVE patches
│   ├── cookie_security.py              # 367 lignes — Cookie security
│   ├── zero_day_detector.py            # 1003 lignes — 9 analyses heuristiques
│   ├── correlation_engine.py           # 520 lignes — Correlation + kill chain
│   ├── adaptive_learning.py            # 436 lignes — Positive security model
│   ├── dlp.py                          # 392 lignes — Data leak prevention
│   ├── response_cloaking.py            # Masquage fingerprints
│   ├── websocket_inspector.py          # WebSocket inspection
│   ├── payload_analyzer.py             # Analyse de contenu
│   ├── clamav_scanner.py               # Scan antivirus ClamAV
│   ├── compliance_engine.py            # OWASP/PCI DSS
│   ├── compliance_engine_v5.py         # 7 frameworks compliance
│   │
│   │   # MODULES D'INFRASTRUCTURE
│   ├── ratelimit.py                    # 128 lignes — Rate limiter + IP blocklist
│   ├── performance_engine.py           # Cache regex, Bloom filter
│   ├── cluster_manager.py              # Leader election, sync
│   ├── anomaly.py                      # Legacy anomaly detection
│   └── route_database.json             # Base routes scrapées
│
├── data/                               # Datasets d'entraînement
│   ├── csic_database.csv               # CSIC 2010 (61K samples)
│   ├── httpparams_full.csv             # HttpParams dataset
│   ├── yangyang_web_attacks.csv        # YangYang dataset (~270K attacks)
│   ├── train_demo.csv                  # Dataset démo
│   ├── train_kaggle.csv                # Dataset Kaggle
│   └── train_synthetic.csv             # Dataset synthétique
│
├── models/                             # Modèles ML entraînés
│   ├── ml_engine.pkl                   # Modèle ensemble RF+GB (387KB)
│   └── model.pkl                       # Legacy anomaly model
│
├── k8s/                                # Manifests Kubernetes
│   ├── deployment.yaml                 # Déploiement principal (v8.26)
│   ├── deployment-current.yaml         # Déploiement actuel (dump)
│   ├── service.yaml                    # Service ClusterIP
│   ├── ingress.yaml                    # Ingress Nginx
│   ├── pvc.yaml                        # PersistentVolumeClaim 2Gi
│   ├── secrets.yaml                    # Secrets template
│   ├── namespace.yaml                  # Namespace beewaf
│   ├── kustomization.yaml              # Kustomize base
│   ├── tls-secret.yaml                 # Secret TLS template
│   ├── beewaf-proxy-deployment.yaml   # Config reverse proxy
│   ├── deadlock-fix-configmap.yaml     # Fix deadlock ConfigMap
│   ├── base/                           # Kustomize base overlays
│   ├── overlays/dev/                   # Dev overlay (kustomize)
│   ├── overlays/prod/                  # Prod overlay (kustomize)
│   ├── elk/                            # ELK stack manifests
│   │   ├── elasticsearch.yaml
│   │   ├── logstash.yaml
│   │   ├── kibana.yaml
│   │   └── filebeat.yaml
│   ├── tls/                            # Certificats TLS
│   │   ├── tls.crt
│   │   └── tls.key
│   ├── grafana-deploy.yaml             # Déploiement Grafana
│   ├── grafana-dashboard-beewaf.json   # Dashboard JSON
│   ├── elk-stack.yaml                  # Stack ELK complet
│   ├── deploy.sh                       # Script déploiement
│   ├── deploy-elk.sh                   # Déploiement ELK
│   ├── deploy-beewaf-proxy.sh          # Déploiement proxy
│   └── test-waf.sh                     # Test WAF shell
│
├── argocd/                             # Configuration ArgoCD
│   ├── beewaf-app.yaml                 # Application ArgoCD
│   ├── application-dev.yaml            # App dev
│   ├── application-prod.yaml           # App prod
│   ├── appproject.yaml                 # ArgoCD Project
│   └── namespace.yaml                  # Namespace argocd
│
├── elk/                                # Configuration ELK Stack
│   ├── logstash/
│   │   ├── config/logstash.yml
│   │   └── pipeline/beewaf.conf        # Pipeline Logstash parsing
│   └── filebeat/
│       └── filebeat.yml                # Filebeat container logs
│
├── monitoring/                         # Configuration Monitoring
│   ├── prometheus/
│   │   └── prometheus.yml              # Scrape config
│   ├── grafana/
│   │   ├── dashboards/
│   │   │   └── beewaf-overview.json    # Dashboard 26 panels (1940 lignes)
│   │   └── provisioning/
│   │       ├── datasources/prometheus.yml
│   │       └── dashboards/beewaf.yml
│   └── docker-compose.monitoring.yml
│
├── scripts/                            # Scripts d'exploitation
│   ├── scrape_backend_routes.py        # 411 lignes — Scrape routes apps
│   ├── populate_fp_exceptions.py       # 266 lignes — Auto FP exceptions
│   ├── deploy-manual.sh                # 127 lignes — Déploiement manuel
│   ├── deploy-to-cluster.sh            # Déploiement cluster
│   ├── setup-cicd.sh                   # 304 lignes — Setup CI/CD
│   ├── install-jenkins.sh              # Install Jenkins
│   ├── cluster-info.sh                 # Info cluster
│   ├── explore-idts.sh                 # Explore IDTS
│   ├── monitor-tunnel.sh               # Tunnel monitoring
│   ├── create_ssh_credential.groovy    # Credential Jenkins
│   ├── beewaff_config.xml              # Config Jenkins XML
│   └── beewaff_scm_config.xml          # SCM config XML
│
├── tests/                              # Tests
│   ├── run_tests.py                    # Tests pytest base
│   ├── test_waf.sh                     # Tests shell
│   ├── test_rate_limit.py              # Test rate limit
│   └── test_admin_rules.py             # Test admin endpoints
│
├── docs/                               # Documentation
│   └── fp_dashboard_guide.md           # Guide du dashboard FP
│
│   # FICHIERS RACINE
├── requirements.txt                    # Dépendances Python
├── nginx.conf                          # Nginx reverse proxy
├── Jenkinsfile                         # Pipeline CI/CD (304 lignes)
│
├── Dockerfile                          # Base avec ClamAV
├── Dockerfile.k8s                      # PRODUCTION (ML pré-entraîné)
├── Dockerfile.ml                       # ML standalone
├── Dockerfile.zd                       # Zero-day standalone
├── Dockerfile.full                     # Full avec build-essential
├── Dockerfile.runtime                  # Runtime minimal
├── Dockerfile.final                    # Final
│
├── docker-compose.yaml                 # Stack minimal (WAF + Nginx)
├── docker-compose-elk.yaml            # Stack complet ELK
├── docker-compose-elk.ddos-test.yaml   # ELK + DDoS test
├── docker-compose-dvwa-demo.yaml       # WAF + DVWA
│
├── ml_server.py                        # 80 lignes — ML engine standalone
├── train_ml_models.py                  # 330 lignes — Training script
├── build-and-deploy.sh                 # 204 lignes — Build + Deploy
├── test_demo.sh                        # Test démonstration
├── debug_regex.py                      # Debug regex
├── test_regex_rules_temp.py            # Tests regex temporaires
├── dump_all_files.sh                   # Dump complet du code
│
├── kibana_dashboard.ndjson            # Dashboard Kibana export
├── .mcp.json                           # MCP Grafana config
├── .gitignore
│
│   # DOCUMENTATION PROJET
├── README.md                           # 381 lignes — README principal
├── ARCHITECTURE.md                     # 686 lignes — Architecture détaillée
├── CARACTERISTIQUES_MODULES.md         # 900+ lignes — Analyse des modules
├── REQUETES_DEMO_BEEWAF.md             # 174 lignes — Requêtes démo soutenance
├── MANUAL_TESTING.md                   # 254 lignes — Guide test manuel
│
└── pfe-*.md                            # Documentation PFE (ce dossier)
    ├── pfe-architecture.md             # Architecture déploiement
    ├── pfe-modules.md                  # Modules WAF détaillés
    ├── pfe-regles.md                   # Moteur de règles regex
    ├── pfe-ml.md                       # Moteur Machine Learning
    ├── pfe-fpmanager.md                # FP / Policy Manager
    ├── pfe-configs.md                  # Configurations (Docker, K8s, ELK...)
    ├── pfe-scripts-tests.md            # Scripts & Tests
    └── pfe-structure.md                # Structure complète (ce fichier)
```

## Statistiques

| Métrique | Valeur |
|----------|--------|
| Fichiers de code source | ~50+ fichiers Python |
| Lignes de code total (estimé) | ~25,000+ |
| Règles Regex | 9,824 (après déduplication) |
| Modules WAF | 27 |
| Lignes règles regex | ~12,000+ |
| Lignes module ML | 2,589 |
| Lignes FP Manager | 1,724 |
| Lignes app/main.py | 3,123 |
| Datasets | 6 fichiers (400K+ échantillons) |
| Dockerfiles | 7 |
| Docker Compose | 4 |
| Manifests K8s | 15+ |
| Scripts shell/Python | 15+ |
| Tests | 4 |
