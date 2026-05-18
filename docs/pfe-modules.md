# BeeWAF — Modules WAF Detaillés (27 modules)

## Pipeline d'inspection (ordre d'exécution)

```
 0. Trusted IPs bypass
 1. IP Blacklist / Disallowed IPs
 2. Path Traversal (basique)
 3. Host Header Injection
 4. Sensitive Path Protection
 5. XFF Spoof Detection
 6. Business Logic Validation
 7. HTTP Smuggling Detection
 8. Range Header Abuse
 9. Brute Force Protection
10. DDoS Protection (slow-rate)
11. Protocol Validation
12. Geo-blocking
13. Bot Detection (basique + avancé)
14. Threat Intelligence
15. Session Protection
16. API Security
17. Virtual Patching
18. Cookie Security
19. WebSocket Inspection
20. Payload Analyzer (DLP)
21. Evasion Detector (18 couches)
22. Regex Rules Engine (9824 règles)
23. ML Engine (RF + GB)
24. Zero-Day Detector
25. Adaptive Learning / Correlation Engine
26. Policy Manager (FP Manager)
```

## Module 0: Legacy Anomaly Detector (`waf/anomaly.py`, 147 lignes)

Modèle IsolationForest basique (5 features) — remplacé par le ML Engine v8.

| Propriété | Valeur |
|-----------|--------|
| Type | IsolationForest (ou fallback mean/std) |
| Features | body_len, special_chars, sql_keywords, xss_keywords, header_count |
| Contamination | 0.05 |
| SQL keywords | select, union, insert, update, delete, where, drop, or 1=1 |
| XSS keywords | \<script\>, javascript:, onerror, onload, alert( |
| Fallback | z-score > 3.0 |
| Statut | Remplacé par ml_engine.py (ensemble RF+GB) |

Le modèle legacy est préservé pour rétrocompatibilité. En production, seul `ml_engine.py` (3-model ensemble) est utilisé.

## Module 1: Protocol Validation (`waf/protocol_validator.py`, 537 lignes)

Validation HTTP RFC 7230-7235 et prévention d'attaques protocolaires.

| Check | Seuil | Action |
|-------|-------|--------|
| HTTP Method Validation | Méthode invalide (TRACE, HACK) | block |
| URL Length | > 8192 caractères | block |
| Header Validation (CRLF) | Présence de `\r\n`, `\n`, `\r` | block |
| Header Count Limit | > 100 headers | block |
| Content-Type Enforcement | Content-Type manquant/invalide (POST) | warn |
| Request Smuggling (CL+TE) | Les deux headers présents | block |
| Content-Length Mismatch | Mismatch body | block |
| Null Byte Injection | `\x00` ou `%00` dans path/query | block |
| Cookie Validation | > 4096 caractères | block |
| HTTP Parameter Pollution | > 2 occurrences même paramètre | warn |
| Unicode Homoglyph Detection | Caractères cyrilliques/grecs | block |

## Module 2: Geo/IP Blocking (`waf/geo_block.py`, 381 lignes)

Blocage géographique et détection d'IPs malveillantes.

| Feature | Description |
|---------|-------------|
| Tor Exit Node Detection | 40+ nœuds pré-chargés + mise à jour dynamique toutes les heures |
| VPN/Proxy Detection | NordVPN, Mullvad, ExpressVPN, ProtonVPN, Surfshark, PIA |
| Datacenter Detection | AWS, GCP, Azure, Cloudflare, DigitalOcean, OVH, Hetzner |
| Country Blocking | KP, CN, RU, IR, SY (configurable) |
| Country Allowlist | Autorise uniquement certains pays (optionnel) |
| IP Reputation Scoring | Score 0-100 par IP |

## Module 3: Bot Detection (`waf/bot_detector.py`, 767 lignes)

Détection de bots malveillants et vérification des navigateurs légitimes.

| Feature | Description |
|---------|-------------|
| Signature-Based (0.30) | sqlmap, nikto, nmap, gobuster, metasploit, etc. |
| Behavioral Analysis (0.25) | Timing, patterns, honeypots |
| Browser Fingerprint (0.20) | Accept, Accept-Language, Sec-Ch-Ua |
| Known Good Bots | Googlebot, Bingbot, etc. (score 0) |
| Honeypot Traps (0.30) | /.env, /.git, /.svn, /wp-admin, /actuator |
| Automation Indicators (0.15) | Selenium, Puppeteer, Playwright, PhantomJS |

**Seuil de blocage**: score >= 0.85

### Signatures d'outils détectés
- **Scanners**: nikto, nessus, openvas, acunetix, burpsuite, zap
- **SQLi**: sqlmap, havij, jsql
- **Recon**: dirbuster, gobuster, ffuf, nuclei, nmap, masscan
- **Exploit**: metasploit, cobalt strike, beef
- **DDoS**: loic, hoic, slowloris, hulk
- **CMS**: wpscan, joomscan, droopescan

### Honeypot Paths
/.env, /.git/HEAD, /wp-admin, /phpmyadmin, /admin, /actuator, /swagger-ui.html

## Module 4: Threat Intelligence (`waf/threat_intel.py`, 928 lignes)

Détection de menaces avancées avec signatures CVE, APT et C2.

### CVEs détectées (25+)
| CVE | Nom | Pattern |
|-----|-----|---------|
| CVE-2021-44228 | Log4Shell | `${jndi:`, `${::-`, `${env:` |
| CVE-2022-22965 | Spring4Shell | `class.module.classLoader` |
| CVE-2023-34362 | MOVEit SQLi | `/moveitisapi/moveitisapi.dll` |
| CVE-2023-4966 | Citrix Bleed | `/oauth/idp/.well-known/openid-configuration` |
| CVE-2017-5638 | Apache Struts | `%{#context`, `ognl.OgnlContext` |
| CVE-2021-34473 | ProxyShell | `/autodiscover/autodiscover.json.*@.*Powershell` |
| CVE-2021-26855 | ProxyLogon | `/owa/auth/.*.aspx` |
| CVE-2022-26134 | Confluence OGNL | `/${.*}/` |
| CVE-2022-1388 | F5 BIG-IP RCE | `/mgmt/tm/util/bash` |
| CVE-2021-21972 | VMware vCenter | `/ui/vropspluginui/rest/services/uploadova` |
| CVE-2024-4577 | PHP-CGI Arg Injection | `%AD[dD]` |
| CVE-2024-21887 | Ivanti Connect RCE | `/api/v1/totp/user-backup-code/../` |
| CVE-2014-6271 | Shellshock | `() {.*; }` |
| CVE-2018-20062 | ThinkPHP RCE | `/index.php?s=/index/\think\app/invokefunction` |

### APT Signatures
SolarWinds SUNBURST, Cobalt Strike, Lazarus, Emotet, TrickBot, Ryuk, Conti, LockBit, BlackCat

### Domaines C2/Callback
burpcollaborator.net, oastify.com, interact.sh, dnslog.cn, ceye.io, ngrok.io, canarytokens.com

## Module 5: Session Protection (`waf/session_protection.py`, 726 lignes)

Protection des sessions utilisateur et validation JWT.

| Feature | Description |
|---------|-------------|
| Session Fixation Detection | ID de session dans URL/Referer |
| Session Tracking | Binding IP/User-Agent |
| Cookie Security Analysis | Secure, HttpOnly, SameSite |
| JWT Validation (7 checks) | alg:none, weak HMAC, embedded JWK, JKU, X5U, expiration, sensitive data |
| Replay Attack Detection | Nonce, timestamp |
| CSRF Detection | Tokens manquants |
| Concurrent Sessions | Max 5 par utilisateur |
| Session Timeout | 3600s (1h) |

## Module 6: API Security (`waf/api_security.py`, 699 lignes)

Sécurisation des endpoints API REST et GraphQL.

| Feature | Description |
|---------|-------------|
| JSON Validation | Profondeur max 20, 500 keys, 5MB |
| XML Bomb Prevention | Billion Laughs |
| GraphQL Depth Limiting | Query depth limit |
| REST Method Enforcement | Par endpoint |
| API Key Pattern Validation | Patterns de clés |
| BOLA/IDOR Detection | Patterns d'accès non autorisé |
| Rate Limiting per Endpoint | Limite par endpoint API |

## Module 7: Evasion Detector (`waf/evasion_detector.py`, 804 lignes)

18 couches de désobfuscation de payloads.

### 18 Couches de Décodage
| Layer | Nom | Description |
|-------|-----|-------------|
| 1 | URL Decoding | %XX simple |
| 2 | Double URL Decoding | %25XX → %XX → char |
| 3 | Triple URL Decoding | %2525XX → %25XX → ... |
| 4 | HTML Entity Decoding | `&lt;`, `&#x41;`, `&#65;` |
| 5 | Unicode Normalization | NFKC + homoglyphes |
| 6 | UTF-8 Overlong | %c0%ae → ., %e0%80%ae |
| 7 | Base64 Decoding | 16+ chars, vérification ascii |
| 8 | Hex Decoding | `\x41`, `0x41` |
| 8b | Raw Hex Decoding | `27204f5220` → `' OR ` |
| 9 | Octal Decoding | `\101` |
| 10 | JS Unicode Escape | `\u0041` |
| 11 | CSS Escape | `\41` |
| 12 | Mixed Encoding | Combinaisons |
| 13 | Null Byte Removal | `\x00`, `%00` |
| 14 | Whitespace Normalization | Tab, NBSP, zero-width |
| 15 | Comment Stripping | SQL `/**/`, HTML `<!--`, JS `//` |
| 16 | Case + Homoglyph | Cyrillique → Latin, fullwidth → ASCII |
| 17 | Path Canonicalization | `//` → `/`, `/./` → `/`, `..` résolu |
| 18 | JSON/XML Entity | `\u003c` → `<`, `&lt;` → `<` |

### Techniques d'Évasion Détectées
Double/Triple URL encoding, UTF-8 overlong, null byte, homoglyphes unicode, fullwidth, SQL comment splitting, hex encoding, raw hex, base64, mixed case, zero-width chars, whitespace splitting, backslash obfuscation

## Module 8: Virtual Patching (`waf/virtual_patching.py`, 663 lignes)

80+ patches virtuels CVE sans modification du code applicatif.

| CVE | Produit | Type |
|-----|---------|------|
| CVE-2021-44228 | Log4Shell | JNDI RCE |
| CVE-2022-22965 | Spring4Shell | RCE |
| CVE-2023-34362 | MOVEit Transfer | SQLi |
| CVE-2023-4966 | Citrix Bleed | Info leak |
| CVE-2017-5638 | Apache Struts2 | RCE |
| CVE-2021-34473 | ProxyShell | RCE |
| CVE-2021-26855 | ProxyLogon | SSRF |
| CVE-2022-26134 | Confluence | OGNL RCE |
| CVE-2022-1388 | F5 BIG-IP | RCE |
| CVE-2024-4577 | PHP-CGI | Arg injection |
| CVE-2024-6387 | OpenSSH | RCE |
| CVE-2014-6271 | Shellshock | RCE |
| CVE-2021-21972 | VMware vCenter | RCE |
| CVE-2024-3400 | PAN-OS | RCE |
| CVE-2024-27198 | TeamCity | Auth bypass |

## Module 9: Cookie Security (`waf/cookie_security.py`, 367 lignes)

Sécurisation des cookies (signature HMAC, encryptage, analyse).

| Feature | Description |
|---------|-------------|
| HMAC Cookie Signing | SHA-256 pour détection tampering |
| Cookie Encryption | AES-GCM via Fernet |
| Cookie Jar Analysis | Secure, HttpOnly, SameSite manquants |
| Injection Detection | XSS/CMDi dans cookies |
| Duplicate Detection | Smuggling détection |
| Overflow Protection | Cookie bomb |

## Module 10: Correlation Engine (`waf/correlation_engine.py`, 520 lignes)

Corrélation d'événements multi-modules avec Cyber Kill Chain.

### Kill Chain Phases
1. **Reconnaissance** (weight 1.0): scanner_probe, path-traversal, graphql
2. **Weaponization** (weight 2.0): known-attack-tool, exploit-campaign, c2-callback
3. **Delivery** (weight 3.0): sqli, xss, cmdi, ssrf, rce
4. **Exploitation** (weight 4.0): python-injection, jar-protocol, lfi
5. **Installation** (weight 5.0): webshell, backdoor, crypto-miner
6. **C2** (weight 6.0): beacon, reverse-shell, data-exfil
7. **Actions** (weight 7.0): lateral-movement, privilege-escalation, data-destroy

**Seuil de blocage**: score >= 80

## Module 11: Zero-Day Detector (`waf/zero_day_detector.py`, 1003 lignes)

Détection heuristique d'attaques inconnues via 9 analyses.

### 9 Analyses Heuristiques
| # | Analyse | Seuil |
|---|---------|-------|
| 1 | Entropy Analysis (Shannon) | path: 4.9, query: 5.5, body: 5.8 |
| 2 | Special Char Density | path: 0.10, query: 0.18, body: 0.22 |
| 3 | Encoding Depth | >= 2 layers |
| 4 | N-gram Anomaly | > 0.35 |
| 5 | Control Characters | > 0 |
| 6 | Shellcode Heuristics | >= 0.30 → block direct |
| 7 | Polyglot Detection | >= 2 families |
| 8 | Length Anomaly | Query > 1800, body > 120KB |
| 9 | Repetition Analysis | > 0.55 ratio |

### Règles de Décision
- `shellcode >= 0.30` → **block**
- `polyglot >= 0.72` + `encoding_depth >= 0.25` → **block**
- `final_score >= 0.78` → **block**
- `final_score >= 0.58` → **challenge**
- `final_score >= 0.35` → **log**

## Module 12: Threat Feed & MITRE ATT&CK (`waf/threat_feed.py`, 459 lignes)

Intégration de flux de menaces avec mapping MITRE ATT&CK et gestion IOC.

| Feature | Description |
|---------|-------------|
| MITRE ATT&CK Mapping | 30+ techniques: T1190 (Exploit Public-Facing App), T1059 (Command and Scripting), T1505.003 (Web Shell), T1110 (Brute Force) |
| IOC Manager | IP/domain/hash IOCs avec TTL, cleanup auto |
| Tor Exit Nodes | 9 patterns subnet, matching regex |
| C2 Detection | Cobalt Strike (10+ patterns), Metasploit, Empire, Covenant, Sliver |
| Phishing Detection | Login pages, typosquatting, homoglyph domains |
| Threat Actor Attribution | APT28, APT29, Lazarus, APT41, FIN7 — matching par TTPs |
| Hash Intelligence | Malware hash checking pour uploads |

**Cobalt Strike patterns détectés:**
- `/pixel.gif?id=` (beaconing)
- `/submit.php?id=` (C2)
- `/ca$`, `/dpixel$`, `/__utm.gif` (malleable profiles)

## Module 13: DDoS Protection (`waf/ddos_protection.py`, 629 lignes)

Protection anti-DDoS multicouche.

| Feature | Description |
|---------|-------------|
| Connection Tracking | Flood detection per-IP |
| Slow Rate Detection | Slowloris, Slow POST, Slow Read |
| HTTP Flood Mitigation | GET/POST flood |
| Amplification Detection | Response > request |
| Escalation Progressive | warn → captcha → throttle → block |
| RPM Limit | 3000 req/min (configurable) |
| Throttle Mode | delay (default) ou block |

## Module 13: DLP - Data Leak Prevention (`waf/dlp.py`, 392 lignes)

Prévention de fuite de données dans les réponses HTTP.

| Pattern | Détection |
|---------|-----------|
| Credit Cards | Visa, MasterCard, Amex, Discover (validation Luhn) |
| SSN | Social Security Numbers |
| API Keys | AWS (AKIA...), GCP, Azure, GitHub, GitLab |
| Private Keys | RSA, SSH, PGP |
| Emails | Prévention d'énumeration |
| JWT Tokens | Détection de fuite |
| Connection Strings | Base de données |
| Internal IPs | IPs privées dans réponses |

## Module 14: Adaptive Learning (`waf/adaptive_learning.py`, 436 lignes)

Modèle de sécurité positif (allow known-good only).

| Feature | Description |
|---------|-------------|
| Endpoint Profiling | Params, content-type, body size |
| Anomaly Detection | Déviation de la baseline |
| Auto-learning | Apprentissage du trafic normal |
| Modes | learning (observe), detect (alarm), enforce (block) |

## Module 15: WebSocket Inspector (`waf/websocket_inspector.py`, 281 lignes)

Inspection profonde des connexions et messages WebSocket.

| Check | Description |
|-------|-------------|
| Upgrade Validation | Sec-WebSocket-Key, version, Connection |
| Origin Validation | Allowed origins list |
| Message Scanning | SQLi, XSS, CMDi, Path Trav, JNDI, SSTI, NoSQL |
| Rate Limiting | 50 msg/s per connection |
| Size Limits | Max 1MB per message |
| Connection Limits | Max 20 connexions par IP |

**WS Attack Patterns:** ws-sqli, ws-xss, ws-cmdi, ws-traversal, ws-jndi, ws-ssti, ws-prototype-pollution, ws-nosql

## Module 16: Payload Analyzer (`waf/payload_analyzer.py`, 541 lignes)

Analyse profonde du contenu des requêtes au-delà du regex matching.

| Feature | Description |
|---------|-------------|
| File Magic Bytes | 20+ signatures: JPEG, PNG, GIF, PDF, ZIP, EXE, ELF, Mach-O, Java class, PHP |
| Dangerous Extensions | .php, .asp, .jsp, .exe, .sh, .py, .war, .svg, .html |
| Double Extension Detection | `.php.jpg`, `.asp.png` |
| Null Byte Detection | `\x00` et `%00` dans les noms de fichiers |
| Polyglot Detection | MIME déclaré vs magic bytes réel |
| JSON Analysis | Récursif: NoSQL operators, proto pollution, mass assignment, depth bomb |
| XML Analysis | XXE, XML bomb (entity count > 3), XInclude, XSLT |
| Form Analysis | Parameter pollution, oversized params (> 10KB) |
| Obfuscation Scoring | Hex density, unicode escapes, string concat, comment splitting |

**Magic bytes dangereux:**
```python
b'MZ'    → PE/EXE
b'\x7fELF' → Linux ELF
b'<?php' → PHP script
b'\xac\xed\x00\x05' → Java serialized
```

## Module 17: Response Cloaking (`waf/response_cloaking.py`, 359 lignes)

Masquage des fingerprints serveur et des infos sensibles dans les réponses.

| Feature | Description |
|---------|-------------|
| Server Signatures | 30+ patterns: Apache, Nginx, IIS, Tomcat, Express, Django, Flask, Spring |
| Stack Traces | Python, Java, PHP, .NET, Node.js, Ruby, Go |
| DB Errors | MySQL, PostgreSQL, MSSQL, Oracle, SQLite, MongoDB, Redis |
| Internal Info | IPs privées (10.x, 192.168.x), hostnames, chemins serveur |
| Security Headers | X-Content-Type-Options, X-Frame-Options, X-XSS-Protection, CSP, Permissions-Policy |
| Headers Removed | server, x-powered-by, x-aspnet-version, x-runtime, x-version |
| Custom Server Header | 'BeeWAF' |
| HTML Comments | Supprime commentaires avec debug/todo/password/secret |

## Module 18: Compliance Engine (`waf/compliance_engine.py`, 380 lignes)

Scoring OWASP Top 10 (2021) en temps réel avec mapping CWE.

| OWASP | Couverture | Modules |
|-------|-----------|---------|
| A01 Broken Access Control | path-traversal, lfi, auth_bypass, jwt-bypass | rules, session_protection, api_security |
| A02 Cryptographic Failures | dlp-leak, weak-session-id, jwt-none | dlp, session_protection, cookie_security |
| A03 Injection | sqli, xss, cmdi, ldap, nosql, ssti, jndi | rules, evasion_detector, ml_engine |
| A04 Insecure Design | info_disclosure, rate-limit, brute | ratelimit, adaptive_learning |
| A05 Security Misconfig | sensitive-path, scanner_probe, host-header | response_cloaking, protocol_validator |
| A06 Vulnerable Components | exploit-campaign, cve, virtual-patch | threat_intel, virtual_patching |
| A07 Auth Failures | brute, jwt-bypass, session-violation | session_protection, cookie_security, bot_detector |
| A08 Integrity Failures | deserialization, prototype-pollution | rules, cookie_security, payload_analyzer |
| A09 Logging Failures | log_injection | correlation_engine |
| A10 SSRF | ssrf, c2-callback | rules, threat_intel, geo_block |

**Score: 100% OWASP coverage | Grade: A+**

## Module 19: Compliance Engine v5 (`waf/compliance_engine_v5.py`, 900 lignes)

7 frameworks de conformité:

| Framework | Statut |
|-----------|--------|
| OWASP Top 10 2021 | ✅ 10/10 categories |
| PCI DSS 4.0 | ✅ 12/12 requirements (6.4.1, 6.4.2, 11.6.1, 5.2, 10.2, etc.) |
| GDPR | ✅ 5/5 articles (Art.5, Art.25, Art.32, Art.33, Art.35) |
| SOC2 Type II | ✅ 9/9 criteria (CC1-CC9) |
| NIST 800-53 | ✅ 9/9 families (AC, AU, CA, CM, IA, IR, RA, SC, SI) |
| ISO 27001:2022 | ✅ A.5, A.6, A.8 |
| HIPAA | ✅ Administrative + Technical Safeguards |

## Module 20: ClamAV Scanner (`waf/clamav_scanner.py`, 29 lignes)

Scan antivirus des uploads via ClamAV.
```python
cd = clamd.ClamdUnixSocket()  # ou ClamdNetworkSocket()
cd.instream(content)  # → ('FOUND', 'virus_name')
```

## Module 21: Rate Limiter (`waf/ratelimit.py`, 128 lignes)

Rate limiting sliding window + IP blocklist auto.

| Paramètre | Valeur (production) |
|-----------|---------------------|
| max_requests | 500 |
| window_seconds | 60 |
| block_threshold | 20 attaques |
| block_duration | 900s (15min) |

Les IPs infrastructure (192.168.x, 10.x, K8s nodes) ne sont JAMAIS bloquées.

## Module 20: API Discovery (`waf/api_discovery.py`, 468 lignes)

Découverte automatique d'APIs et enforcement de schéma.

| Feature | Description |
|---------|-------------|
| OpenAPI Import | Import de schémas Swagger/OpenAPI avec marquage documented/deprecated |
| Runtime Learning | Apprentissage automatique: méthodes, params, types, tailles, content-types |
| Path Normalization | Remplace IDs par `{id}`, UUIDs par `{uuid}`, MongoDB IDs par `{objectId}` |
| Parameter Type Validation | 15 types: integer, float, uuid, email, date, datetime, ipv4, boolean, hex, base64, slug, phone, url, jwt |
| Schema Enforcement | Mode learning/enforce/monitor — bloque params inconnus et content-types inattendus |
| Shadow API Detection | Détecte les endpoints non documentés recevant du trafic |
| GraphQL Security | Bloque introspection (__schema, __type), limite depth (10), complexity (1000), aliases (10), batch queries |
| API Quotas | Rate limiting per-endpoint: GET 100/min, POST 30/min, PUT 20/min, DELETE 10/min |
| Deprecated Access | Tracking et alerte sur les endpoints dépréciés |

**3 modes:** `learning` (observe), `enforce` (bloque), `monitor` (log uniquement)
**Seuil d'enforcement:** 100 requêtes minimum avant de commencer à bloquer

## Module 21: Bot Manager Advanced (`waf/bot_manager_advanced.py`, 817 lignes)

Détection avancée de bots avec multiples moteurs.

| Sous-moteur | Description |
|-------------|-------------|
| JS Challenge Engine | Proof-of-work SHA256 avec nonce, difficulté configurable (4 zéros), TTL 5min, grace period 1h |
| Device Fingerprint Engine | Canvas hash, WebGL renderer (SwiftShader, llvmpipe), screen resolution, timezone, languages, plugins |
| TLS Fingerprint Analyzer | JA3 hash analysis: 25+ outils connus (python-requests, curl, sqlmap, nikto, nmap, nuclei, burpsuite, ZAP, etc.) |
| Behavioral Analyzer | Timing regularity (CV < 0.1 = robotique), RPS, path diversity, referrer patterns, error ratio, alphabetical crawling |
| Credential Stuffing Detector | Brute force (5 échecs/IP/10min), credential stuffing (10+ usernames/IP), distributed attack (3+ IPs/username) |

**40+ headless UA patterns:** puppeteer, playwright, selenium, phantomjs, scrapy, colly, httpx, axios, node-fetch, wget, curl, python-requests, etc.

**Score unifié 0-1.0:**
- ≥ 0.85 → block
- ≥ 0.5 → JS challenge (si pas résolu récemment)
- < 0.5 → allow

**Header anomalies détectées:** missing Accept, Accept-Language, Accept-Encoding, Chrome sans sec-ch-ua, connection=close, mobile UA avec desktop hint

**Exemption DVWA:** Tous les chemins DVWA ("/", "/login.php", "/setup.php", "/vulnerabilities/", etc.) sont exemptés du JS challenge

## Module 22: Threat Feed

*(Déjà documenté en détail au Module 12 ci-dessus)*

## Module 23: Performance Engine (`waf/performance_engine.py`, 386 lignes)

Optimisation des performances du pipeline WAF.

| Composant | Description |
|-----------|-------------|
| RegexCache | LRU cache 5000 patterns compilés avec tracking hit/miss |
| BloomFilter | Filtre de Bloom 100K bits, 7 hash functions (MD5+SHA1) pour lookups négatifs rapides |
| RequestDeduplicator | Cache SHA256 des requêtes identiques (10K entries, TTL 60s) |
| SafePatternScreener | Pre-screening: chemins statiques, extensions (.css, .js, .png...), Bloom filter pour GET simples |
| PipelineProfiler | Profiling par stage: avg, max, min, p95, total calls |
| MemoryMonitor | Surveillance RSS avec alertes: warning 70%, critical 90% + GC collect automatique |

**GC optimisé:** `gc.set_threshold(50000, 20, 10)` — réduit les collections fréquentes
**Cache allowed requests:** Les requêtes allowées sont marquées safe dans le Bloom filter du screener

## Module 24: Cluster Manager (`waf/cluster_manager.py`, 360 lignes)

Gestion de cluster haute disponibilité Active/Active.

| Composant | Description |
|-----------|-------------|
| NodeState | État du nœud: active/standby/draining/failed/joining, heartbeat, uptime, requests, version, rules_hash |
| DistributedRateLimiter | Compteurs cross-node avec fenêtres de 60s, merge remote counts |
| SharedBlocklist | Blocklist synchronisée: reason, expires, source_node, merge avec timestamp |
| ConfigSync | Configuration versionnée avec hash SHA256 pour détection de drift |
| Leader Election | Élection par node_id le plus bas, détection split-brain |

**Health check:** timeout 30s sans heartbeat = nœud failed → failover automatique
**Cluster-wide rate limit:** 200 requêtes/fenêtre → block 300s
**Block IP:** Propagation across cluster avec source_node tracking

## Module 25: Auto Allowlist (`waf/auto_allowlist.py`, 852 lignes)

Automatisation complète de l'élimination des faux positifs.

| Feature | Description |
|---------|-------------|
| Backend Crawler | Crawl récursif (depth 2, max 200 pages), validation hostname, redirect sécurisé |
| URL Parser | Extraction depuis HTML/JSON/JS: API patterns, Angular routes, Swagger endpoints |
| Swagger Discovery | 10 URLs: /v2/api-docs, /v3/api-docs, /openapi.json, /swagger.json, etc. |
| Dynamic Allowlist | Per-host entries avec source tracking et prefix matching |
| Auto Exceptions | Création automatique d'exceptions FP Manager via `SAFE_AUTO_SIGNATURE_FILTER` |
| FP Feedback Learning | Apprentissage depuis les violations marquées FP par l'admin |
| Instant Feedback | `add_path_for_violation()` pour ajout immédiat au allowlist |
| Full Auto Pipeline | `full_auto(backend_url)` → discover → allow → exceptions en un call |

**Pipeline:** Crawl → Parse URLs → Filter safe → Add to dynamic allowlist → Create FP exceptions
**Sync to rules:** `update_dynamic_allowlist()` push vers rules.py pour enforcement runtime
**Safe paths exclus:** /static/, /assets/, /css/, /js/, /images/, /.well-known/, médias

## Stats des modules (observé sur 1h en production)

| Module | Hits/h | Rôle |
|--------|--------|------|
| ip-blacklist | 49 835 | Vérification liste noire |
| brute-force | 49 571 | Protection brute force |
| ddos | 49 571 | DDoS / rate limiting |
| geo-block | 3 489 | Blocage géographique |
| advanced-bot | 3 489 | Bots avancés |
| session | 3 488 | Session |
| api-security | 3 487 | API |
| virtual-patching | 276 | Patches CVE |
| cookie-security | 276 | Cookies |
| evasion | 275 | Évasion |
| regex | 273 | Règles regex |
| ml-engine | actif | ML ensemble |
