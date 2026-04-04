# BeeWAF - Analyse Complète du Pipeline de Traitement

## Vue d'ensemble

BeeWAF est un WAF (Web Application Firewall) de niveau entreprise avec **24 étapes de sécurité** implémentées dans un middleware FastAPI asynchrone.

---

## Architecture du Pipeline

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         REQUÊTE ENTRANTE (HTTP)                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 1: Extraction IP Sécurisée (lignes 500-557)                          │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Parse X-Forwarded-For de gauche à droite                                 │
│ • Trouve le premier IP public (non-infrastructure)                         │
│ • Fallback vers X-Real-IP puis request.client.host                         │
│ • Bloque les IPs de l'infrastructure (192.168.x.x, 10.x.x.x, etc.)         │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 2: Vérification IP Blocklist (lignes 559-574)                        │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Auto-blocage après 20 attaques détectées                                 │
│ • Ban pendant 15 minutes (900s)                                            │
│ • Retourne 403 si l'IP est bloquée                                         │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 3: Normalisation du Path (lignes 580-608)                            │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Décode les caractères URL-encodés                                        │
│ • Supprime les doubles slashes //                                          │
│ • Supprime les /./                                                          │
│ • Détecte et bloque les path traversal (../)                               │
│ • Retourne 403 si traversal détecté                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 4: Validation Host Header (lignes 611-635)                           │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Vérifie que le Host header est dans la liste autorisée                   │
│ • Détecte les injections dans le Host header                               │
│ • Bloque les caractères malveillants: ' " < > ; | & \n \r                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 5: Blocage des Chemins Sensibles (lignes 637-677)                    │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Bloque: .git, .svn, .env, .htaccess, config.php, wp-config.php          │
│ • Bloque: /etc/passwd, /proc/self, /actuator, /phpmyadmin                 │
│ • EXEMPTION DVWA: /phpinfo.php autorisé (fonctionnalité DVWA)              │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 6: Protection Business Logic (lignes 679-735)                        │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Détection X-Forwarded-For spoofing avec IP loopback                      │
│ • Blocage des IDs négatifs dans les chemins API (/api/users/-123)          │
│ • Détection HTTP Smuggling (Transfer-Encoding + Content-Length)            │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 7: Validation Range Header (lignes 737-768)                          │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Vérifie le format Range: bytes=start-end                                 │
│ • Bloque les tentatives d'overflow (> 1GB)                                 │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 8: Fast-Path CORS Preflight (lignes 770-777)                         │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Les requêtes OPTIONS passent directement (pas de payload)                │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 9: Fast-Path Fichiers Statiques (lignes 798-817)                     │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Ignore les fichiers .js, .css, .png, .jpg, .woff, etc.                   │
│ • Évite de scanner 1MB+ de JS avec 9823 règles regex                       │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 10: Protection DDoS (lignes 826-863)                                 │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Détection HTTP Flood, Slowloris, amplification                           │
│ • Action: block (429) ou throttle (délai jusqu'à 2s)                       │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 11: Lecture du Body et Détection Slow Attack (lignes 875-933)        │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Lecture asynchrone du body avec timeout                                  │
│ • Détection des attaques lentes (Slowloris)                                │
│ • Stockage du body pour les étapes suivantes                               │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 12: Vérifications Business Logic Body (lignes 939-961)               │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Détection IDOR sur reset password                                        │
│ • Détection abus de quantité (> 10000)                                     │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 13: Rate Limiting (lignes 963-982)                                   │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Par défaut: 200 requêtes / 60 secondes par IP                            │
│ • Les IPs d'infrastructure sont exemptées                                  │
│ • Retourne 429 si dépassé                                                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 14: Modules Enterprise WAF (lignes 984-1208)                         │
│ ─────────────────────────────────────────────────────────────────────────── │
│ 14a. Protocol Validator     → Violations HTTP, méthodes invalides          │
│ 14b. Geo/IP Blocking         → Blocage par pays/IP                         │
│ 14c. Bot Detector            → Score > 0.85 = blocage                      │
│ 14d. Advanced Bot Manager    → JS challenges, fingerprinting               │
│ 14e. Threat Intelligence     → Réputation IP, menaces connues              │
│ 14f. Threat Feed             → MITRE ATT&CK, C2, TOR, APT                  │
│ 14g. Session Protection      → Fixation, hijacking                         │
│ 14h. API Security            → Rate limiting API, validation               │
│ 14i. API Discovery           → Shadow APIs, GraphQL depth                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 15: Virtual Patching CVE (lignes 1210-1229)                          │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Patches pour CVE spécifiques (Log4Shell, Spring4Shell, etc.)            │
│ • Blocage proactif des vulnérabilités connues                              │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 16: Cookie Security (lignes 1231-1251)                               │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Vérification de l'intégrité des cookies                                  │
│ • Détection de tampering, flags manquants                                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 17: WebSocket Inspection (lignes 1253-1268)                          │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Validation des upgrade WebSocket                                         │
│ • Détection des tentatives de hijacking                                    │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 18: Deep Payload Analysis (lignes 1270-1292)                         │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Analyse approfondie des payloads                                         │
│ • Détection d'anomalies structurelles                                      │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 19: Header Validation (lignes 1294-1417)                             │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Scan des headers utilisateur: Referer, Cookie, X-Original-URL            │
│ • EXEMPTION: Referer des domaines connus (localhost, *.dpc.com.tn)         │
│ • EXEMPTION: JWT dans les cookies (tokens d'auth légitimes)                │
│ • EXEMPTION: PHPSESSID (session PHP légitime)                              │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 20: Evasion Detection (lignes 1419-1448)                             │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • 18 couches de désobfuscation                                             │
│ • Double encoding, Unicode, hex encoding                                   │
│ • Teste toutes les représentations décodées contre les règles              │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 21: Regex Rules Engine (lignes 1450-1483)                            │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • 9823 règles regex compilées                                              │
│ • Catégories: SQLi, XSS, CMDi, LFI, SSRF, XXE, SSTI, LDAP...              │
│ • Filtre Anti-FP activé (vérifie les patterns bénins)                      │
│ • FP-DVWA-1 à FP-DVWA-12: Exemptions pour DVWA                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 22: ML Detection Engine (lignes 1485-1534)                           │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Mode Advanced: 3 modèles (IsolationForest, RandomForest, GradientBoost)  │
│ • Mode Legacy: IsolationForest seul                                        │
│ • Score d'attaque calculé par consensus des modèles                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 23: Zero-Day Detection (lignes 1536-1560)                            │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Détection d'anomalies non couvertes par les signatures                   │
│ • Analyse statistique des payloads                                         │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ ÉTAPE 24: Adaptive Learning & Correlation (lignes 1562-1614)               │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • Apprentissage du trafic légitime                                         │
│ • Score de menace par corrélation d'événements                             │
│ • Blocage si score >= 80                                                   │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    REQUÊTE AUTORISÉE → Backend (DVWA)                       │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ RÉPONSE: DLP + Response Cloaking (lignes 1622-1700)                        │
│ ─────────────────────────────────────────────────────────────────────────── │
│ • DLP: Masque les données sensibles (cartes, SSN, emails...)               │
│ • Cloaking: Supprime les fingerprints serveur, stack traces                │
│ • Ajoute les headers de sécurité (X-Frame-Options, CSP...)                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Exemple de Traitement d'une Attaque

### Attaque: `POST /vulnerabilities/exec/` avec `ip=127.0.0.1;id`

```
┌─────────────────────────────────────────────────────────────────┐
│ REQUÊTE: POST /vulnerabilities/exec/                            │
│ Body: ip=127.0.0.1;id&Submit=Submit                             │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Étape 1-13: PASS                                                │
│ • IP extraite: 172.20.0.1 (IP Docker)                          │
│ • Path normalisé: /vulnerabilities/exec/                       │
│ • Host header: localhost:4281 ✓                                │
│ • Pas de path traversal                                         │
│ • Rate limit: OK                                                │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Étape 14-20: PASS                                               │
│ • Protocol validation: OK                                       │
│ • Bot detection: score < 0.85                                   │
│ • Pas de WebSocket upgrade                                      │
│ • Headers valides                                               │
│ • Evasion detection: pas d'encodage suspect                     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Étape 21: Regex Rules Engine                                    │
│ ─────────────────────────────────────────────────────────────── │
│                                                                 │
│ body_text = "ip=127.0.0.1;id&Submit=Submit"                    │
│                                                                 │
│ Règle matchée:                                                  │
│   Pattern: r"[;|]\s*(whoami|id|ls|cat|wget|curl|...)\b"        │
│   Catégorie: cmdi                                               │
│                                                                 │
│ → blocked = True                                                │
│ → reason = "regex-cmdi"                                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Filtre Anti-FP (ligne 1452)                                     │
│ ─────────────────────────────────────────────────────────────── │
│                                                                 │
│ _is_regex_false_positive("regex-cmdi", url, body)              │
│                                                                 │
│ Vérifications:                                                   │
│ • FP-DVWA-3: /vulnerabilities/exec dans l'URL? OUI             │
│   → Mais le body contient ";id" → PAS de FP                     │
│                                                                 │
│ → return False (ce n'est PAS un faux positif)                  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ BLOCAGE                                                          │
│ ─────────────────────────────────────────────────────────────── │
│ Status: 403 Forbidden                                           │
│ Reason: regex-cmdi                                              │
│ Body: {"blocked": true, "reason": "regex-cmdi"}                │
│                                                                 │
│ IP enregistrée dans blocklist (compteur +1)                    │
│ Événement enregistré dans correlation_engine                    │
└─────────────────────────────────────────────────────────────────┘
```

---

## Exemple de Traitement d'une Requête Légitime

### Requête: `GET /login.php`

```
┌─────────────────────────────────────────────────────────────────┐
│ REQUÊTE: GET /login.php                                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Étape 1-13: PASS                                                │
│ • IP extraite, pas bloquée                                      │
│ • Path normalisé: /login.php                                    │
│ • Pas de chemin sensible bloqué                                 │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Étape 21: Regex Rules Engine                                    │
│ ─────────────────────────────────────────────────────────────── │
│                                                                 │
│ Règle potentiellement matchée:                                  │
│   regex-file_upload_mega (car .php dans le path)               │
│                                                                 │
│ → blocked = True                                                │
│ → reason = "regex-file_upload_mega"                             │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Filtre Anti-FP (FP-DVWA-1, lignes 357-375)                      │
│ ─────────────────────────────────────────────────────────────── │
│                                                                 │
│ if reason == 'regex-file_upload_mega':                          │
│     dvwa_php_paths = ['/login.php', '/index.php', ...]          │
│     if url_path in dvwa_php_paths:                              │
│         if not any(kw in body for kw in php_shell_kw):          │
│             return True  # C'est un FP!                         │
│                                                                 │
│ → return True (c'est un faux positif)                          │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ AUTORISÉ                                                         │
│ ─────────────────────────────────────────────────────────────── │
│ blocked = False (FP filter a annulé le blocage)                 │
│                                                                 │
│ → Requête transmise au backend DVWA                             │
│ → Retourne la page de login (200 OK)                           │
└─────────────────────────────────────────────────────────────────┘
```

---

## Règles de Faux Positifs DVWA

| ID | Règle | Condition | Exemption |
|----|-------|-----------|-----------|
| FP-DVWA-1 | file_upload_mega | Path .php DVWA | Pas de shell PHP dans body |
| FP-DVWA-2 | session_auth_mega | PHPSESSID ou path DVWA | Pas d'attaque JWT |
| FP-DVWA-3 | RCE, cms_other_mega | /vulnerabilities/exec | Pas de commande réelle |
| FP-DVWA-4 | INFO_DISCLOSURE | /phpinfo.php | Toujours exempté |
| FP-DVWA-5 | file_upload_mega, path-traversal | /hackable/, /dvwa/ | Pas de shell |
| FP-DVWA-6 | cms_other_mega, CMS_EXT_V5 | Path .php | Pas de CMS attack |
| FP-DVWA-7 | session_auth_mega | user_token= dans body | Pas d'attaque JWT |
| FP-DVWA-8 | sqli, injection, rce | security=low/medium/high | Pas d'attaque réelle |
| FP-DVWA-9 | sqli, brute_force | /login.php avec username/password | Pas de SQLi réelle |
| FP-DVWA-10 | INFRASTRUCTURE_V5 | /setup.php avec create_db= | Pas d'attaque infra |
| FP-DVWA-11 | directory_listing | /vulnerabilities/, /hackable/ | Pas de traversal |
| FP-DVWA-12 | AUTH_SESSION_V5 | /setup.php ou /login.php avec token | Pas d'attaque session |

---

## Patterns CMDI Ajoutés

### Dans `waf/rules.py`:

```python
# Ligne 123-124: Command chaining
r"&&\s*(whoami|id|ls|cat|wget|curl|nc|bash|sh|cmd|uname|pwd)\b",
r"\|\|\s*(whoami|id|ls|cat|wget|curl|nc|bash|sh|cmd|uname|pwd)\b",

# Ligne 129: Newline followed by command
r"[\n\r]\s*(?:whoami|id|ls|cat|wget|curl|nc|bash|sh|cmd|uname|pwd|ping|nslookup|dig)\b",
```

### Dans `_is_safe_request()` (ligne 879):

```python
attack_syms_body = ('<', '>', '$(', '${', '`', '|', ';', '../', '--', '/*', '&&', '||', '\n', '\r')
```

Ces ajouts garantissent que:
- `&&id` est détecté comme commande injection
- `||id` est détecté comme commande injection
- `%0aid` (newline) est détecté après décodage URL

---

## Métriques Prometheus

| Métrique | Description |
|----------|-------------|
| `beewaf_requests_total` | Compteur de requêtes par méthode/endpoint/status |
| `beewaf_blocked_total` | Compteur de blocages par raison |
| `beewaf_request_latency_seconds` | Histogramme de latence |
| `beewaf_active_requests` | Jauge de requêtes actives |
| `beewaf_rules_count` | Nombre de règles chargées (9823) |
| `beewaf_model_loaded` | Modèle ML chargé (1=oui) |

---

## Conclusion

Le pipeline BeeWAF implémente une défense en profondeur avec:
1. **Pré-filtrage rapide** (IP, path, headers) pour les performances
2. **Détection comportementale** (bots, DDoS, anomalies)
3. **Analyse de payload** (regex, ML, zero-day)
4. **Protection de la réponse** (DLP, cloaking)

Les règles de faux positifs permettent à DVWA de fonctionner normalement tout en bloquant les attaques réelles.
