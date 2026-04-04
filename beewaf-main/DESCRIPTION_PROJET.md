+# 🐝 BeeWAF — Description Détaillée du Projet

## 1. Présentation Générale

**BeeWAF** (Bee Web Application Firewall) est un pare-feu applicatif web (WAF) d'entreprise développé en Python avec le framework FastAPI. Il fonctionne en mode **reverse proxy**, interceptant tout le trafic HTTP entre les clients et les applications backend pour détecter et bloquer les attaques en temps réel.

- **Version :** v7.2 (modules WAF v5.0)
- **Langage :** Python 3.11
- **Framework :** FastAPI + Uvicorn
- **Objectif :** Atteindre un score de sécurité 100/100, surpassant les WAF commerciaux (F5 BIG-IP ASM, Cloudflare, Chaitin SafeLine)

---

## 2. Architecture Globale

```
Client → HAProxy (207.180.211.157) → Nginx Ingress (K8s) → BeeWAF (:8000) → Backend Apps
                                                              ↓
                                                    ELK Stack + Prometheus
```

### Flux de traitement d'une requête

1. Le client envoie une requête HTTPS
2. HAProxy (load balancer externe) route vers le cluster K8s
3. Nginx Ingress Controller termine le TLS et forward en HTTP
4. **BeeWAF** reçoit la requête et exécute **24 vérifications séquentielles**
5. Si la requête est légitime → forward vers le backend approprié
6. Si malveillante → blocage immédiat (HTTP 403) avec log JSON

### Modes de fonctionnement

| Mode | Condition | Comportement |
|------|-----------|-------------|
| **Reverse Proxy** | `BACKEND_URL` défini | Forward vers backend après inspection |
| **Multi-Backend** | `BACKEND_MAP` défini (JSON) | Routage par Host header vers différents backends |
| **Demo** | Aucun backend | Routes intégrées (`/health`, `/echo`, `/admin/*`) |

---

## 3. Structure du Projet

```
beehivepfe2-main/
├── app/
│   └── main.py                 # Application FastAPI principale (1941 lignes)
├── waf/                        # 27 modules de sécurité (46 fichiers Python)
│   ├── __init__.py             # Chargement des modules par version
│   ├── rules.py                # Moteur de règles regex (1003 lignes)
│   ├── rules_extended.py       # Règles étendues v3.0 (~1200 patterns)
│   ├── rules_advanced.py       # Règles avancées v4.0 (~650 patterns)
│   ├── rules_v5.py             # Règles v5.0 (1210 patterns, 31 catégories)
│   ├── rules_mega_1-12.py      # Base de règles massive
│   ├── ml_engine.py            # Moteur ML avancé (1096 lignes)
│   ├── anomaly.py              # Détection d'anomalies legacy
│   ├── bot_detector.py         # Détection de bots (758 lignes)
│   ├── bot_manager_advanced.py # Bot manager avancé (TLS JA3)
│   ├── ddos_protection.py      # Protection DDoS (630 lignes)
│   ├── dlp.py                  # Prévention des fuites de données (393 lignes)
│   ├── evasion_detector.py     # Détection d'évasion 18 couches (588 lignes)
│   ├── correlation_engine.py   # Corrélation d'attaques (521 lignes)
│   ├── virtual_patching.py     # Patches virtuels CVE (664 lignes)
│   ├── compliance_engine_v5.py # Conformité 7 frameworks (901 lignes)
│   ├── session_protection.py   # Protection de session (699 lignes)
│   ├── zero_day_detector.py    # Détection zero-day (375 lignes)
│   ├── adaptive_learning.py    # Apprentissage adaptatif (437 lignes)
│   ├── response_cloaking.py    # Masquage des réponses (360 lignes)
│   ├── api_security.py         # Sécurité API
│   ├── api_discovery.py        # Découverte d'API shadow
│   ├── geo_block.py            # Blocage géographique (249 lignes)
│   ├── protocol_validator.py   # Validation de protocole HTTP
│   ├── threat_intel.py         # Renseignement sur les menaces
│   ├── threat_feed.py          # Flux de menaces (MITRE ATT&CK)
│   ├── cookie_security.py      # Sécurité des cookies (HMAC)
│   ├── websocket_inspector.py  # Inspection WebSocket
│   ├── payload_analyzer.py     # Analyse approfondie des payloads
│   ├── cluster_manager.py      # Gestion de cluster distribué
│   ├── performance_engine.py   # Optimisations de performance
│   ├── ratelimit.py            # Limitation de débit (129 lignes)
│   └── clamav_scanner.py       # Scanner antivirus ClamAV
├── k8s/                        # Manifestes Kubernetes
├── elk/                        # Configuration ELK Stack
├── argocd/                     # Configuration ArgoCD GitOps
├── scripts/                    # Scripts de déploiement
├── tests/                      # Tests unitaires et intégration
├── data/                       # Datasets ML (CSIC 2010, Kaggle)
├── models/                     # Modèles ML pré-entraînés
├── Dockerfile                  # Image dev
├── Dockerfile.k8s              # Image production (ML pendant le build)
├── docker-compose.yaml         # Déploiement local
├── docker-compose-elk.yaml     # Déploiement avec ELK complet
├── Jenkinsfile                 # Pipeline CI/CD (372 lignes, 9 stages)
├── nginx.conf                  # Configuration Nginx (TLS)
├── train_ml_models.py          # Script d'entraînement ML
└── requirements.txt            # Dépendances Python
```

---

## 4. Couche 1 — Application Principale (`app/main.py`)

### 4.1 Pipeline de sécurité (Middleware WAF)

Chaque requête traverse **24 étapes séquentielles** dans le middleware `waf_middleware` :

| # | Étape | Description | Action si détecté |
|---|-------|-------------|-------------------|
| 1 | **IP Blocklist** | Vérifie si l'IP est dans la liste noire auto-générée | 403 |
| 2 | **Path Normalization** | Normalise le chemin URL | — |
| 3 | **Host Header Validation** | Vérifie le header Host contre `BEEWAF_ALLOWED_HOSTS` | 403 |
| 4 | **Sensitive Paths** | Bloque `.env`, `.git`, `wp-admin`, `phpmyadmin`, etc. | 403 |
| 5 | **XFF Spoofing** | Détecte l'usurpation de X-Forwarded-For | 403 |
| 6 | **HTTP Smuggling** | Détecte Transfer-Encoding + Content-Length simultanés | 400 |
| 7 | **CORS Preflight** | Fast-path pour les requêtes OPTIONS légitimes | 200 |
| 8 | **Static Files** | Fast-path pour CSS/JS/images (pas d'inspection) | Pass |
| 9 | **DDoS Protection** | Vérifie les connexions, détecte les floods | 429/503 |
| 10 | **Rate Limiting** | Fenêtre glissante (défaut: 60 req/60s) | 429 |
| 11 | **Protocol Validation** | Conformité HTTP, détection de smuggling | 400 |
| 12 | **Geo/IP Blocking** | Blocage par pays, détection TOR/VPN/Datacenter | 403 |
| 13 | **Bot Detection** | Analyse comportementale, fingerprinting, JS challenge | 403 |
| 14 | **Threat Intelligence** | Signatures CVE, réputation IP | 403 |
| 15 | **Session Protection** | JWT, CSRF, fixation, replay, hijacking | 403 |
| 16 | **API Security** | Validation JSON/XML/GraphQL, BOLA | 403 |
| 17 | **Virtual Patching** | 35+ patches CVE en temps réel | 403 |
| 18 | **Cookie Security** | Vérification HMAC, détection de tampering | 403 |
| 19 | **Evasion Detection** | 18 couches de déobfuscation | — (normalise) |
| 20 | **Regex Rules** | 2500+ patterns (SQLi, XSS, CMDi, etc.) | 403 |
| 21 | **ML Detection** | Ensemble 3 modèles (score d'attaque 0-1) | 403 |
| 22 | **Zero-Day Detection** | Analyse statistique 9 facteurs | 403 |
| 23 | **Adaptive Learning** | Modèle de sécurité positive | Warn/Block |
| 24 | **Correlation Engine** | Kill chain + campagnes distribuées | Auto-block IP |

**Post-traitement des réponses :**

| # | Étape | Description |
|---|-------|-------------|
| 25 | **DLP Scan** | Scan des réponses pour données sensibles (CC, PII, secrets) |
| 26 | **Response Cloaking** | Suppression des fingerprints serveur, stack traces, erreurs DB |
| 27 | **Security Headers** | Injection de headers de sécurité (HSTS, CSP, X-Frame-Options) |

### 4.2 Extraction sécurisée d'IP

L'extraction d'IP client gère les environnements proxy/K8s :
1. `X-Real-IP` (nginx)
2. `X-Forwarded-For` (premier IP non-infra)
3. `X-Original-IP` (fallback)
4. IP socket directe

IPs d'infrastructure exclues : `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`, `100.64-127.x.x` (Calico CNI)

### 4.3 Filtre anti-faux positifs

**7+ règles** pour éviter les blocages légitimes sur les applications protégées (IDTS, Kairos) :
- Timezones dans les URLs (`Europe/Paris` → contient `OR` → faux SQLi)
- Queries GraphQL dans le body JSON
- Valeurs pipe-separated (`cpu|memory|disk`)
- Expressions mathématiques dans les recherches
- Endpoints spécifiques (Adress_All, Transaction_All)
- Emails dans les query params
- Dates dans les URLs

### 4.4 Reverse Proxy Multi-Backend

Le routage se fait par Host header via `BACKEND_MAP` :

```json
{
  "dev.idts.dpc.com.tn": "http://idts-front-service.idts-test.svc.cluster.local:80",
  "idts.back.dpc.com.tn": "http://idts-back.idts-test.svc.cluster.local:80",
  "front.kairos.dpc.com.tn": "http://kairos-front-service.kairos-test.svc.cluster.local:80",
  "dev.kairos.dpc.com.tn": "http://kairos-back-dev.kairos-test.svc.cluster.local:80"
}
```

### 4.5 API Admin

| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/health` | GET | Health check (statut, version, modules) |
| `/metrics` | GET | Métriques Prometheus |
| `/admin/rules` | GET | Liste de toutes les règles actives |
| `/admin/retrain-ml` | POST | Re-entraînement des modèles ML |
| `/admin/ml-stats` | GET | Statistiques du moteur ML |
| `/admin/compliance` | GET | Rapport de conformité multi-framework |
| `/admin/enterprise-stats` | GET | Statistiques de tous les modules |
| `/admin/virtual-patches` | GET | Liste des patches virtuels actifs |
| `/admin/correlation` | GET | Campagnes d'attaque en cours |
| `/admin/adaptive-mode` | POST | Changer le mode d'apprentissage |

---

## 5. Couche 2 — Moteur de Règles Regex (`waf/rules.py`)

### 5.1 Architecture du moteur

Le moteur charge et déduplique les règles de **16 fichiers sources** :

```
rules.py (base) → rules_extended.py (v3.0) → rules_advanced.py (v4.0)
→ rules_v5.py (v5.0) → rules_mega_1..12
```

**Résultat : ~2500+ patterns regex compilés et dédupliqués.**

### 5.2 Catégories d'attaques détectées

| Catégorie | Patterns | Exemples |
|-----------|----------|----------|
| **SQL Injection** | ~300+ | `' OR 1=1--`, `UNION SELECT`, `WAITFOR DELAY`, blind SQLi |
| **XSS** | ~200+ | `<script>`, `onerror=`, `javascript:`, DOM XSS |
| **Command Injection** | ~100+ | `; cat /etc/passwd`, backtick, `$(id)` |
| **Path Traversal** | ~80+ | `../../etc/passwd`, `/proc/self/`, `php://filter` |
| **SSRF** | ~60+ | `http://169.254.169.254`, `gopher://`, DNS rebinding |
| **XXE** | ~50+ | `<!ENTITY`, XInclude, XSLT, XML bomb |
| **LDAP Injection** | ~25+ | `(|(`, `)(uid=`, `objectClass=*` |
| **NoSQL Injection** | ~20+ | `{$ne:`, `$regex`, `$where` |
| **Log4Shell/JNDI** | ~20+ | `${jndi:ldap://`, nested lookups, obfuscation |
| **SSTI** | ~10+ | `{{7*7}}`, `${Runtime}`, Jinja2/Twig/ERB |
| **JWT Bypass** | ~10+ | `"alg":"none"`, algorithm confusion |
| **Deserialization** | ~10+ | `!!python/object`, `rO0AB` (Java) |
| **Prototype Pollution** | ~8 | `__proto__`, `constructor["prototype"]` |
| + 50 catégories | ... | Cloud, K8s, OAuth, file upload, HTTP/2, race condition... |

### 5.3 Pré-filtre de requêtes sûres (`_is_safe_request`)

Avant les 2500+ regex, un pré-filtre rapide identifie les requêtes sûres :
- Chemins statiques, routes SPA Angular, paths exacts connus
- Query strings/bodies simples sans caractères d'attaque

---

## 6. Couche 3 — Machine Learning (`waf/ml_engine.py`)

### 6.1 Ensemble de 3 modèles

| Modèle | Type | Rôle |
|--------|------|------|
| **IsolationForest** | Non-supervisé | Détection d'anomalies (outliers) |
| **RandomForest** | Supervisé | Classification binaire (normal/attaque) |
| **GradientBoosting** | Supervisé | Classification + type d'attaque |

### 6.2 Extraction de features (35+ caractéristiques)

| Catégorie | Features |
|-----------|----------|
| **URL** | Longueur, profondeur, nb params, entropie, caractères spéciaux |
| **Body** | Longueur, entropie, mots-clés SQL/XSS/CMDi |
| **Headers** | Nombre, taille totale, présence UA/CT |
| **Patterns** | Comptage mots-clés SQL, XSS, CMDi, ratio majuscules/chiffres |

### 6.3 Entraînement

- **CSIC 2010** (29 MB) + **Kaggle** (30 MB)
- Script `train_ml_models.py` avec évaluation (accuracy, precision, recall, F1, ROC AUC, confusion matrix)
- Modèle pré-entraîné pendant le `docker build` (Dockerfile.k8s)

---

## 7. Couche 4 — Modules Enterprise (Détails Complets)

### 7.1 Détection de Bots (`bot_detector.py` — 758 lignes)

**Objectif :** Identifier et bloquer le trafic automatisé (scrapers, vulnerability scanners, headless browsers) tout en autorisant les bots légitimes (Googlebot, Bingbot).

**Sous-modules :**

| Composant | Description détaillée |
|-----------|----------------------|
| **Signature Matching** | Base de 50+ signatures de User-Agent connus : Googlebot, Bingbot (légitimes), Nikto, sqlmap, Nessus, Acunetix (malveillants). Chaque signature a un score de confiance. |
| **Behavioral Analysis** | Analyse le timing entre requêtes (< 50ms = bot), la diversité des chemins visités, le ratio de requêtes sur des ressources statiques vs dynamiques. |
| **Honeypot Traps** | Injecte des liens invisibles (CSS `display:none`) dans les réponses HTML. Les vrais navigateurs ne les suivent jamais → un clic = bot identifié. |
| **Header Order Analysis** | Les vrais navigateurs envoient les headers dans un ordre précis (Host, Connection, Accept...). Les bots utilisent souvent un ordre aléatoire → score de suspicion. |
| **JS Challenge** | Envoie un challenge JavaScript que seul un vrai navigateur peut exécuter. Le client doit retourner un cookie de validation. Les bots sans moteur JS échouent. |
| **Automation Indicators** | Détecte les signatures de Selenium (`webdriver`), Puppeteer (`HeadlessChrome`), PhantomJS, Playwright, dans les headers et le comportement. |

### 7.2 Protection DDoS (`ddos_protection.py` — 630 lignes)

**Objectif :** Protéger contre les attaques de déni de service au niveau applicatif (Layer 7).

**4 détecteurs indépendants :**

| Détecteur | Fonctionnement | Seuils |
|-----------|---------------|--------|
| **ConnectionTracker** | Suivi des connexions actives par IP. Calcule le RPM (requêtes/minute). Détecte les IPs avec trop de connexions simultanées. | Max `BEEWAF_DDOS_RPM_LIMIT` RPM (défaut: 3000) |
| **SlowAttackDetector** | **Slowloris** : détecte les clients qui envoient les headers HTTP très lentement pour garder les connexions ouvertes. **Slow POST** : détecte les bodies envoyés octet par octet. **Slow Read** : détecte les clients qui lisent la réponse très lentement. | Timeout configurable |
| **HTTPFloodDetector** | Détecte les pics soudains de requêtes par IP, en comparant le taux actuel avec la moyenne mobile. | 3x la moyenne = alerte |
| **AmplificationDetector** | Détecte les requêtes qui génèrent des réponses disproportionnellement grandes (ratio response/request > 100x), technique utilisée dans les attaques par amplification. | Ratio > 100x |

**Modes de mitigation :** `delay` (ajoute un délai progressif aux réponses) ou `block` (blocage immédiat 503), configurable via `BEEWAF_DDOS_THROTTLE_MODE`.

### 7.3 Prévention des Fuites de Données (`dlp.py` — 393 lignes)

**Objectif :** Scanner les **réponses HTTP sortantes** pour détecter et masquer automatiquement les données sensibles avant qu'elles n'atteignent le client.

| Type de données | Méthode de détection | Action |
|----------------|---------------------|--------|
| **Cartes de crédit** | Regex + validation par algorithme de **Luhn** (Visa 4xxx, MasterCard 5xxx, Amex 34/37, Discover 6xxx) | Masquage : `****-****-****-1234` |
| **PII** | SSN (xxx-xx-xxxx), numéros de passeport, permis de conduire, IBAN | Remplacement par `[REDACTED]` |
| **API Keys/Secrets** | AWS Access Keys (`AKIA...`), GitHub tokens (`ghp_`), Stripe keys (`sk_live_`), GCP keys, Slack tokens, JWT secrets | Remplacement par `[API_KEY_REDACTED]` |
| **IPs internes** | Plages RFC 1918 (10.x, 172.16-31.x, 192.168.x) dans les corps de réponse | Suppression |
| **Hashes de mots de passe** | MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex), bcrypt (`$2b$`), argon2 (`$argon2`) | Remplacement |

### 7.4 Détection d'Évasion (`evasion_detector.py` — 588 lignes)

**Objectif :** Neutraliser les techniques d'évasion qui encodent les payloads malveillants pour contourner les règles regex. Chaque payload est décodé à travers **18 couches** avant l'analyse.

| # | Couche | Technique | Exemple |
|---|--------|-----------|---------|
| 1 | URL Decode | `%27` → `'` | `%3Cscript%3E` → `<script>` |
| 2 | Double URL Decode | `%2527` → `%27` → `'` | Double encoded |
| 3 | Triple URL Decode | `%252527` → `%2527` → `%27` → `'` | Triple encoded |
| 4 | HTML Entities | `&#39;` → `'`, `&lt;` → `<` | Named + numeric |
| 5 | Unicode Normalization | NFC + NFKC normalization | `ﬀ` → `ff` |
| 6 | Overlong UTF-8 | `%c0%af` → `/` | Illégal mais interprété |
| 7 | Base64 Decode | `PHNjcmlwdD4=` → `<script>` | Payloads encodés |
| 8 | Hex Decode | `\x3c\x73\x63` → `<sc` | Shellcode-style |
| 9 | Octal Decode | `\074\163\143` → `<sc` | Unix-style |
| 10 | JS Unicode | `\u003c\u0073` → `<s` | JavaScript strings |
| 11 | CSS Escapes | `\3c` → `<` | CSS injection |
| 12 | Mixed Encoding | Combinaison de toutes les couches | Multi-layer |
| 13 | Null Byte Removal | `se%00lect` → `select` | Null byte injection |
| 14 | Whitespace Normalization | Tabs, CR, LF, Unicode spaces → space | Spaces obfuscation |
| 15 | Comment Stripping | `SEL/**/ECT`, `<!-- -->` → stripped | SQL/HTML comments |
| 16 | Homoglyph Normalization | Cyrillique `а` → Latin `a`, fullwidth `Ａ` → `A` | Unicode confusion |
| 17 | Path Canonicalization | `/../`, `//`, `\` → `/` | Directory traversal |
| 18 | JSON/XML Entity Decode | JSON unicode escapes, XML CDATA | Structured data |

### 7.5 Corrélation d'Attaques (`correlation_engine.py` — 521 lignes)

**Objectif :** Détecter les attaques coordonnées et multi-phases en corrélant les événements de sécurité dans le temps.

**Kill Chain Mapping (7 phases Lockheed Martin) :**

| Phase | Exemples d'événements mappés |
|-------|------------------------------|
| 1. **Reconnaissance** | Scans de ports, enumeration de répertoires, fingerprinting |
| 2. **Weaponization** | Génération de payloads (détecté indirectement) |
| 3. **Delivery** | Injection de payloads via requêtes HTTP |
| 4. **Exploitation** | SQLi, XSS, CMDi, RCE réussis |
| 5. **Installation** | Upload de webshells, création de backdoors |
| 6. **Command & Control** | Communication avec serveurs C2, callbacks |
| 7. **Actions on Objectives** | Exfiltration de données, defacement |

**8 scénarios d'attaque prédéfinis :** SQLi campaign (recon → sqli → data exfil), APT chain (recon → exploit → webshell → C2), XSS campaign, brute force → takeover, etc.

**Détection distribuée :** Si 3+ IPs attaquent les mêmes endpoints dans une fenêtre de 1h → campagne coordonnée détectée → toutes les IPs auto-bloquées.

### 7.6 Virtual Patching (`virtual_patching.py` — 664 lignes)

**Objectif :** Protéger contre les CVEs connues **sans modifier le code source** de l'application backend. Les patches sont des règles WAF qui bloquent l'exploitation.

**35+ CVEs couvertes :**

| CVE | Nom | Sévérité | Règle de patch |
|-----|-----|----------|----------------|
| CVE-2021-44228 | **Log4Shell** | Critique | Bloque `${jndi:` dans URL/body/headers |
| CVE-2022-22965 | **Spring4Shell** | Critique | Bloque `class.module.classLoader` |
| CVE-2017-5638 | **Apache Struts** | Critique | Bloque Content-Type contenant OGNL |
| CVE-2023-34362 | **MOVEit** | Critique | Bloque `/moveitisapi/` avec SQLi |
| CVE-2023-22515 | **Confluence** | Critique | Bloque `/setup/` endpoints |
| + 30 autres | Ivanti, ProxyShell, ProxyLogon, PHP-CGI... | Critique/High | Patterns spécifiques |

**Fonctionnalités :** Hot-reload (rechargement sans redémarrage), auto-expiry (les patches expirent après une date configurable), tags par logiciel affecté, statistiques de hits par patch.

### 7.7 Protection de Session (`session_protection.py` — 699 lignes)

**Objectif :** Protéger les sessions utilisateur contre le vol, la fixation, le replay et les attaques CSRF.

**5 sous-modules :**

| Module | Classe | Fonctionnement détaillé |
|--------|--------|------------------------|
| **SessionTracker** | `SessionTracker` | Lie chaque session à l'IP et User-Agent du client. Si l'IP change → alerte "hijacking". Si le UA change → alerte "hijacking". Limite à 5 sessions concurrentes par utilisateur. Timeout d'inactivité : 1h. |
| **Cookie Analyzer** | `CookieSecurityAnalyzer` | Vérifie les 13 patterns de cookies sensibles (session, auth, jwt, csrf, token, remember...). Pour chaque cookie sensible, vérifie : flag `Secure`, flag `HttpOnly`, attribut `SameSite`, longueur du session ID (min 16 chars), prédictabilité (pas numeric-only). |
| **JWT Validator** | `JWTValidator` | Décode le header et payload JWT (sans vérifier la signature). Détecte : `alg:none` (bypass critique), JWK embarqué (injection de clé), JKU/x5u headers (SSRF), expiration passée, pas d'expiration, données sensibles dans le payload (password, secret, key), signature vide. |
| **Fixation Detector** | `SessionFixationDetector` | Détecte les session IDs dans les URLs (`?JSESSIONID=`, `?PHPSESSID=`, `?sid=`) et dans le header Referer (fuite de session). |
| **Replay Detector** | `ReplayDetector` | Vérifie les nonces (`X-Request-Nonce`) pour détecter les requêtes rejouées. Vérifie les timestamps (`X-Request-Timestamp`) pour détecter les requêtes trop anciennes (> 5min). |

**CSRF Protection :** Vérifie que `Origin` == `Host` pour les requêtes POST/PUT/DELETE/PATCH. Supporte `X-Forwarded-Host` pour les reverse proxies. Supporte `BEEWAF_TRUSTED_ORIGINS` pour les origines de confiance. Compare les domaines parents pour les sous-domaines.

### 7.8 Détection Zero-Day (`zero_day_detector.py` — 375 lignes)

**Objectif :** Détecter les attaques **inconnues** (pas de signature) en utilisant l'analyse statistique et comportementale du payload.

**9 facteurs d'analyse pondérés :**

| # | Facteur | Poids | Seuil d'alerte | Description |
|---|---------|-------|----------------|-------------|
| 1 | **Entropie Shannon** | 15% | > 6.0 bits/char | Le trafic web normal a 3.5-5.0 bits/char. Les payloads encodés/chiffrés ont 5.5-8.0. |
| 2 | **Densité caractères spéciaux** | 15% | > 15% | Caractères `<>"'{}[]|;$()%\&=+!@#^*~` par rapport à la longueur totale. Normal: 2-8%. |
| 3 | **Profondeur d'encodage** | 15% | ≥ 2 couches | Compte les couches d'encodage superposées (URL, HTML, Base64, Unicode, Hex, Octal). |
| 4 | **N-gram anomaly** | 10% | > 30% inhabituels | Compare les bi-grammes du payload contre une base de bi-grammes normaux du trafic web. |
| 5 | **Caractères de contrôle** | 10% | > 0 | Présence de caractères non-imprimables (hors CR/LF/Tab) dans le payload. |
| 6 | **Heuristiques shellcode** | 15% | > 0 | Détecte les NOP sleds (`\x90{4+}`), patterns syscall Linux/x64, séquences JMP-CALL-POP, hex-encoded shellcode (`\xNN` × 20+). |
| 7 | **Polyglot** | 10% | > 0 | Détecte les payloads valides dans plusieurs contextes : XSS+SQL, SQL+CMDi, SSTI+XSS, File Inclusion+SSRF. |
| 8 | **Longueur excessive** | 5% | Query > 2000 / Body > 100K | Payloads anormalement longs. |
| 9 | **Répétition** | 5% | > 50% répétitif | Détecte les patterns répétitifs (fuzzing, buffer overflow, DoS). |

**Score final ≥ 0.75 → blocage** (configurable via `anomaly_threshold`).

### 7.9 Apprentissage Adaptatif (`adaptive_learning.py` — 437 lignes)

**Objectif :** Construire automatiquement un **modèle de sécurité positive** — au lieu de bloquer le "mal connu" (sécurité négative), on apprend le "bien connu" et on bloque tout ce qui dévie.

**3 modes de fonctionnement :**

| Mode | Comportement |
|------|-------------|
| `learning` | Observe silencieusement le trafic et construit des profils pour chaque endpoint. Ne bloque rien. |
| `detect` | Compare les requêtes aux profils et **signale** les anomalies dans les logs, sans bloquer. |
| `enforce` | **Bloque** les requêtes qui dévient significativement des profils appris. |

**Profils par endpoint :** Pour chaque `METHOD:path`, le moteur apprend : les paramètres connus, la longueur min/max de chaque paramètre, le type de chaque paramètre (integer, uuid, email, alpha, text...), les Content-Types acceptés, les tailles de body (min/max/avg). Les chemins dynamiques sont normalisés : `/api/users/123` → `/api/users/{id}`, les UUIDs → `{uuid}`.

**Anomalies détectées :** paramètre inconnu (+15 points), longueur excessive 3× le max (+25), type de valeur jamais vu (+20), Content-Type inconnu (+15), taille de body anormale (+15), trop de paramètres (+10). Score ≥ 40 → anomalie.

### 7.10 Response Cloaking (`response_cloaking.py` — 360 lignes)

**Objectif :** Supprimer toute information permettant d'identifier les technologies serveur, les chemins internes, ou les détails d'erreur des réponses HTTP.

| Cible | Éléments supprimés/masqués | Nombre |
|-------|---------------------------|--------|
| **Headers** | Server, X-Powered-By, X-ASPNet-Version, X-Runtime, X-Version, X-Generator, X-Drupal-Cache, X-Varnish, Via, X-Cache, X-Cache-Hits, X-Served-By, X-Debug-Token, X-Backend-Server... | **20+ headers** |
| **Signatures serveur** | Apache, Nginx, IIS, LiteSpeed, Tomcat, Jetty, Undertow, WildFly, GlassFish, WebLogic, WebSphere, Kestrel, Gunicorn, Uvicorn, Werkzeug, CherryPy, Tornado, Express, Puma, Unicorn, PHP, ASP.NET, Django, Flask, FastAPI, Laravel, Symfony, Rails, Spring | **30+ signatures** |
| **Stack traces** | Python (Traceback), Java (Exception + at), PHP (Fatal error), .NET (System.Exception), Node.js (TypeError + at), Ruby (Error + from), Go (goroutine + panic) | **7 langages** |
| **Erreurs DB** | MySQL, PostgreSQL, MSSQL, Oracle, SQLite, MongoDB, Redis | **7 bases de données** |
| **Info interne** | IPs RFC 1918, hostnames AWS (ip-10-x, i-xxxxx), localhost, chemins système (/home/, /var/www/, C:\\), versions (Python 3.x, OpenSSL, Linux) | **15+ patterns** |
| **Commentaires HTML** | Contenant : debug, todo, fixme, hack, password, secret, key, token, admin, config, version, build, internal | **13 mots-clés** |
| **Security Headers injectés** | X-Content-Type-Options, X-Frame-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy, Cross-Origin-Embedder-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Cache-Control, Pragma, X-Permitted-Cross-Domain-Policies | **11 headers** |

### 7.11 Conformité Multi-Framework (`compliance_engine_v5.py` — 901 lignes)

**Objectif :** Mapper automatiquement les modules BeeWAF aux exigences des 7 principaux frameworks de conformité et générer des rapports.

| Framework | Requirements couverts |
|-----------|----------------------|
| **OWASP Top 10 (2021)** | A01 (Broken Access Control), A02 (Crypto Failures), A03 (Injection), A04 (Insecure Design), A05 (Security Misconfiguration), A06 (Vulnerable Components), A07 (Auth Failures), A08 (Software Integrity), A09 (Logging), A10 (SSRF) |
| **PCI DSS 4.0** | Req 5.2 (Malware), 5.3 (Anti-malware), 6.4.1 (WAF deployment), 6.4.2 (Attack detection), 10.2 (Audit logs), 10.4 (Log review) |
| **GDPR** | Art. 5 (Data minimization), Art. 25 (Privacy by design), Art. 32 (Security), Art. 33 (Breach notification), Art. 35 (Impact assessment) |
| **SOC2 TSC** | CC1 (Control Environment), CC2 (Communication), CC3 (Risk Assessment), CC4 (Monitoring), CC5 (Control Activities), CC6 (Logical Access), CC7 (System Operations), CC8 (Change Mgmt), CC9 (Risk Mitigation) |
| **NIST 800-53** | AC (Access Control), AU (Audit), CA (Assessment), IR (Incident Response), RA (Risk Assessment), SC (System/Comms Protection), SI (System Integrity) |
| **ISO 27001:2022** | A.5 (Organizational), A.6 (People), A.8 (Technology Controls) |
| **HIPAA** | Administrative (Risk Analysis, Workforce Security), Technical (Access Control, Audit Controls, Integrity, Transmission), Physical (Facility Access) |

### 7.12 Sécurité API (`api_security.py` — 690 lignes)

**Objectif :** Protection spécifique pour les APIs REST, GraphQL et SOAP.

| Sous-module | Classe | Fonctionnement |
|-------------|--------|---------------|
| **JSON Validator** | `JSONValidator` | Limite la profondeur de nesting (max 20), le nombre de clés (max 500), la longueur des strings (max 64K), la taille des arrays (max 1000), la taille totale (max 5 MB). Prévient les attaques JSON bomb. |
| **XML Validator** | `XMLValidator` | Détecte les XXE (entity expansion), les XML bombs (billion laughs), limite la profondeur (max 20) et les entity expansions (max 100). |
| **GraphQL Validator** | `GraphQLValidator` | Limite la profondeur des queries (max 10), la complexité (max 1000), le nombre d'aliases (max 10), les directives (max 10). Option de blocage d'introspection. |
| **BOLA Detector** | `BOLADetector` | Détecte les attaques BOLA/IDOR : un même utilisateur accède à de nombreux IDs de ressources différents en peu de temps → probable enumeration d'objets. |
| **API Rate Limiter** | `APIEndpointRateLimiter` | Rate limiting par endpoint avec seuils spécifiques : `/login` (5/min), `/register` (3/min), `/api/*/export` (2/min), DELETE (10/min). |

### 7.13 Découverte d'API (`api_discovery.py` — 469 lignes)

**Objectif :** Découvrir automatiquement les APIs non documentées ("shadow APIs") et appliquer la validation de schéma.

| Composant | Fonctionnement |
|-----------|---------------|
| **Endpoint Profiling** | Apprend automatiquement chaque endpoint (méthode, paramètres, types, Content-Type, tailles de requête/réponse, codes de statut, temps de réponse). |
| **Schema Import** | Peut importer un schéma OpenAPI/Swagger et comparer les endpoints découverts aux endpoints documentés. |
| **Shadow API Detection** | Les endpoints observés mais non présents dans le schéma importé → "shadow APIs" signalées. |
| **GraphQL Security** | `GraphQLSecurity` : profondeur max (10), complexité max (1000), blocage introspection, limitation aliases. |
| **API Quota Manager** | `APIQuotaManager` : quotas par méthode HTTP par défaut (GET: 100/min, POST: 30/min, PUT: 20/min, DELETE: 10/min). |

### 7.14 Threat Intelligence (`threat_intel.py` — 556 lignes)

**Objectif :** Détection de menaces basée sur des renseignements : signatures d'outils d'attaque connus, campagnes d'exploitation, et reconnaissance active.

| Composant | Détails |
|-----------|---------|
| **Attack Tool Database** | 40+ outils avec scores : Nikto (90), Acunetix (90), Nessus (85), Burp Suite (70), ZAP (80), sqlmap (90), Nmap (75), Masscan (80), Scrapy (60)... |
| **Exploit Campaign Signatures** | 10+ campagnes : Log4Shell (CVE-2021-44228), Spring4Shell (CVE-2022-22965), MOVEit (CVE-2023-34362), ProxyShell (CVE-2021-34473), ProxyLogon (CVE-2021-26855), PHP-CGI (CVE-2024-4577), Ivanti (CVE-2024-21887), Confluence, WordPress exploits |
| **C2 Domain Detection** | Détecte les callbacks vers : burpcollaborator.net, oastify.com, dnslog.cn, ceye.io, interact.sh, ngrok.io, webhook.site... |
| **Reconnaissance Detector** | `ReconDetector` : suit les chemins scannés par IP (fenêtre 5min). 20+ paths sensibles connus (/etc/passwd, /WEB-INF/web.xml, /.git/config...). Seuil de 20 paths uniques = reconnaissance confirmée. |
| **IP Reputation** | Score 0-100 par IP. Chaque attaque dégrade le score. Score < 50 → flagged. Score < 20 → auto-block. |

### 7.15 Threat Feed (`threat_feed.py` — 460 lignes)

**Objectif :** Intégration de flux de renseignement sur les menaces et attribution aux threat actors.

| Composant | Détails |
|-----------|---------|
| **MITRE ATT&CK Mapping** | 15+ techniques mappées : T1190 (Exploit Public-Facing App), T1189 (Drive-by), T1059 (Command Interpreter), T1505.003 (Web Shell), T1078 (Valid Accounts), T1046 (Network Scanning), T1486 (Ransomware)... |
| **IOC Manager** | `IOCManager` : gère les IP IOCs, domain IOCs (avec TTL), file hash IOCs (SHA256). Cleanup automatique des IOCs expirés. |
| **TOR Exit Node Detection** | Signatures de nœuds de sortie TOR (patterns IP compilés). |
| **C2 Framework Detection** | Patterns de Cobalt Strike (beacon, malleable C2), Metasploit (meterpreter), Empire (PowerShell), Sliver. |
| **Threat Actor Tracker** | `ThreatActorTracker` : 4 APT groups pré-définis (APT28/Fancy Bear, APT29/Cozy Bear, Lazarus Group, Hafnium) avec leurs TTPs associées. Attribution automatique basée sur les techniques observées. |

### 7.16 Validation de Protocole (`protocol_validator.py` — 538 lignes)

**Objectif :** Conformité RFC 7230-7235 et prévention des attaques au niveau protocole HTTP.

| Vérification | Description | Limites |
|-------------|-------------|---------|
| **Méthode HTTP** | Vérifie que la méthode est valide (GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD). Bloque TRACE, CONNECT. | 7 méthodes autorisées |
| **Taille URL** | Bloque les URLs excessivement longues | Max 8192 chars |
| **Headers** | Taille max par header, nombre max de headers, taille totale | 8K/header, 100 headers, 16K total |
| **HTTP Smuggling** | Détecte CL.TE (Content-Length + Transfer-Encoding), TE.CL, TE.TE (double TE). Regex sur les variantes d'évasion. | 3 variantes |
| **Null Byte Injection** | Détecte `%00` et `\x00` dans URL, query, headers | Polymorphe |
| **Cookie Validation** | Taille max par cookie (4K), max cookies (50), taille totale (8K) | 3 limites |
| **Query Params** | Limite le nombre de paramètres | Max 100 params |
| **HTTP Parameter Pollution** | Détecte les paramètres dupliqués dans la query string | Seuil: même param 3+ fois |
| **Multipart Validation** | Vérifie les boundaries, la taille, les noms de fichiers (double extension, path traversal) | Extensif |
| **Unicode Attacks** | Détecte les homoglyphes, les normalisations malicieuses, les right-to-left overrides | 5+ patterns |

### 7.17 Cookie Security (`cookie_security.py` — 359 lignes)

**Objectif :** Protection complète des cookies avec signature HMAC et détection d'injection.

**Fonctionnalités :**
- **Signature HMAC-SHA256** : Chaque cookie sensible est signé. Le WAF vérifie la signature à chaque requête. Si le cookie a été modifié → tampering détecté → blocage.
- **Injection Detection** : 10+ patterns d'injection dans les valeurs de cookies (XSS, SQLi, CMDi, path traversal, prototype pollution).
- **Limites** : Max cookie size (4K), max cookies (50), max total (8K).
- **Session ID Strength** : Vérifie que les session IDs font au moins 16 caractères et ne sont pas purement numériques (prédictibles).

### 7.18 Payload Analyzer (`payload_analyzer.py` — 542 lignes)

**Objectif :** Inspection profonde des contenus uploadés et des payloads structurés.

| Analyse | Description |
|---------|-------------|
| **Magic Bytes** | Vérifie les premiers octets des fichiers : JPEG (`FFD8FF`), PNG (`89504E47`), PDF (`%PDF`), ZIP (`PK`), ELF, PE, Java CLASS. Détecte les fichiers dangereux : `.php` avec header `<?php`, shellscripts (`#!/`), JSP (`<%`). |
| **Double Extension** | Détecte `malware.php.jpg`, `shell.asp.png` — technique classique pour contourner les filtres d'upload. |
| **JSON Deep Inspection** | Parcourt récursivement les valeurs JSON à la recherche de patterns d'attaque (SQLi, XSS, CMDi, SSTI) dans chaque valeur. |
| **XML Deep Inspection** | Détecte les DOCTYPE, ENTITY, CDATA contenant du code, processing instructions malicieuses. |
| **Form Body Analysis** | Décode les corps URL-encoded et analyse chaque valeur de paramètre. |
| **Obfuscation Measurement** | Mesure le niveau d'obfuscation global du payload (ratio caractères spéciaux, encodages, longueur suspecte). |

### 7.19 Autres Modules

| Module | Fichier | Lignes | Description détaillée |
|--------|---------|--------|----------------------|
| **GeoBlocker** | `geo_block.py` | 249 | Blocage par pays (allow/deny lists), détection TOR exit nodes, détection VPN (NordVPN, Mullvad, CyberGhost IP ranges), détection Datacenter (AWS, GCP, Azure, Cloudflare, Fastly, GitHub IP ranges), scoring géographique par risque pays (KP=high, CN/RU/IR/SY=medium). |
| **Performance Engine** | `performance_engine.py` | 387 | **RegexCache** : LRU cache de 5000 patterns compilés avec hit/miss tracking. **BloomFilter** : 100K entries, 7 hash functions pour fast negative lookups sur les patterns safe. **RequestDeduplicator** : Cache de 10K résultats de scan (TTL 60s) pour éviter de re-scanner les requêtes identiques. **SafePatternScreener** : Pré-filtrage ultra-rapide des requêtes évidemment safe. **PipelineProfiler** : Mesure le temps de chaque étape du pipeline WAF. |
| **Cluster Manager** | `cluster_manager.py` | — | Leader election entre pods K8s, synchronisation des blocklists IP entre instances, rate limiting distribué. |
| **WebSocket Inspector** | `websocket_inspector.py` | — | Inspection deep des messages WebSocket (frames text/binary), détection d'attaques dans les payloads WS. |
| **ClamAV Scanner** | `clamav_scanner.py` | — | Scan antivirus des fichiers uploadés via le daemon ClamAV (`clamd`). |
| **Rate Limiter** | `ratelimit.py` | 129 | **IPBlocklist** : Auto-block après 20 attaques détectées (ban de 15 minutes). Exclut les IPs d'infrastructure. **RateLimiter** : Fenêtre glissante configurable (défaut 60 req/60s). Les IPs d'infra (10.x, 172.x, 192.168.x, 100.64-127.x) sont exclues du rate limiting. |

---

## 8. Couche 5 — Logging & Monitoring

### 8.1 Pipeline ELK

```
BeeWAF (stdout JSON) → Filebeat → Logstash → Elasticsearch → Kibana
```

- **Filebeat** : Collecte logs Docker du conteneur `beewaf_sklearn`
- **Logstash** : Parse JSON, enrichit les blocages (attack_type, tags), index `beewaf-logs-YYYY.MM.dd`
- **Kibana** : Dashboard pré-configuré

### 8.2 Prometheus Metrics

`beewaf_requests_total`, `beewaf_blocked_total`, `beewaf_request_latency_seconds`, `beewaf_active_requests`

---

## 9. Couche 6 — Infrastructure & Déploiement

### 9.1 Docker
- `Dockerfile` : Dev (Python 3.11 + ClamAV)
- `Dockerfile.k8s` : **Production** (single-stage, ML during build, healthcheck)

### 9.2 Kubernetes (Cluster DPC)
3 masters + 2 workers, K8s v1.29.15, containerd 2.2.1, Calico CNI, Nginx Ingress, cert-manager, ArgoCD v3.3.0. Resources: 200m-1000m CPU, 512Mi-2Gi RAM.

### 9.3 Pipeline CI/CD (Jenkinsfile — 9 stages)

1. Checkout (GitLab DPC)
2. Install Dependencies
3. Unit Tests (pytest)
4. Security Scan (pip-audit + bandit en parallèle)
5. Build Docker (Dockerfile.k8s)
6. Integration Tests (SQLi/XSS/CMDi/PathTraversal)
7. Transfer (SCP 3 hops: Kali → Passerelle:258 → HAProxy:8520 → Master)
8. Deploy (ctr import + kubectl rollout + ArgoCD sync)
9. Verify (pods + services + health check)

### 9.4 Variables d'Environnement

| Variable | Défaut | Description |
|----------|--------|-------------|
| `BACKEND_URL` | — | URL backend par défaut |
| `BACKEND_MAP` | — | JSON routage host→backend |
| `BEEWAF_API_KEY` | — | Clé API admin |
| `BEEWAF_RATE_LIMIT_MAX` | `60` | Req max/fenêtre |
| `BEEWAF_DDOS_RPM_LIMIT` | `3000` | Seuil flood |
| `ML_MODE` | `advanced` | Mode ML |

---

## 10. Dépendances

`fastapi` ≥0.100, `uvicorn` ≥0.22, `httpx` ≥0.24, `scikit-learn` ≥1.3, `numpy` ≥1.24, `scipy` ≥1.11, `prometheus-client` ≥0.17, `python-json-logger` ≥2.0.7

---

## 11. Tests

| Fichier | Type | Couverture |
|---------|------|-----------|
| `tests/run_tests.py` | Smoke | Health, echo, SQLi, XSS |
| `tests/test_admin_rules.py` | Pytest | Health + admin rules |
| `tests/test_rate_limit.py` | Pytest | Rate limiting (65 req) |
| `tests/test_waf.sh` | Bash | Health, SQLi, XSS via curl |
| Jenkinsfile Stage 6 | Intégration | Docker + 4 types d'attaques |
