# BeeWAF — Moteur de Règles Regex (9824 règles)

## Architecture des fichiers de règles

| Fichier | Règles | Catégories principales |
|---------|--------|----------------------|
| `waf/rules.py` | 72 patterns base | SQLi, XSS, CMDI, Path Traversal, SSRF, XXE, LDAP, NoSQL, JNDI, PHP Filter, SSTI, JSP, LFI, Python, JAR, GraphQL, Deser, Proto Pollution, JWT, Hex, Brute |
| `waf/rules_extended.py` | 589 | 26 catégories: SQLI_EXT, XSS_EXT, CRLF, OPEN_REDIRECT, REQUEST_SMUGGLING, CACHE_POISONING, WEBSOCKET, CORS_BYPASS, EL_INJECTION, RCE, INFO_DISCLOSURE, AUTH_BYPASS, SCANNER_PROBE, ENCODING_EVASION, WAF_BYPASS, LOG_INJECTION, EMAIL_INJECTION, XPATH, CSV_INJECTION, WORDPRESS, PHP_EXT, JAVA_SPRING, DOTNET, NODEJS, RUBY_RAILS, CVE |
| `waf/rules_advanced.py` | 426 | 13 catégories v4.0: API_SECURITY_ADV, CLOUD_ATTACKS, CONTAINER_K8S, OAUTH_SAML, FILE_UPLOAD_ADV, HTTP2_HTTP3, DESERIALIZATION_ADV, SSRF_ADV, RACE_CONDITION, BUSINESS_LOGIC, DRUPAL, JOOMLA, CVE_2024_2025 |
| `waf/rules_v5.py` | 1209 | 17 catégories v5.0: SQLI_ADVANCED, XSS_ADVANCED, CMD_INJECTION, PATH_TRAVERSAL, SSRF_ADV, AUTH_SESSION, SSTI, XML_XXE, WEBSHELL, CRYPTOMINING, API_ABUSE, INFRASTRUCTURE, MOBILE_IOT, BUSINESS_LOGIC, CRYPTO, WORDPRESS, CACHE_DESYNC |
| `waf/rules_mega_1.py` | 1120 | SQLI(300), XSS(250), CMDI(200), PATH_TRAV(150), SSRF(200), XXE_XSLT(100), SSTI(150), DESER(200) |
| `waf/rules_mega_2.py` | 540 | LDAP, XPATH, GRAPHQL, WEBSOCKET, CORS, EMAIL, LOG_INJECTION, HPP, OPEN_REDIRECT, SCANNER, WORDPRESS, CMS_OTHER, BRUTE_FORCE, CRYPTO |
| `waf/rules_mega_3.py` | 412 | PHP, JAVA_SPRING, NODEJS, DOTNET, CLOUD_INFRA, CONTAINER_K8S, CICD, DATA_EXFIL, IOT, AI_SUPPLY_CHAIN |
| `waf/rules_mega_4.py` | 287 | WAF_EVASION, SESSION_AUTH, RACE_BUSINESS, GRPC_PROTO, WEB_CACHE, HOST_HEADER, PRIVESC, LATERAL_PERSIST, ADV_OBFUSCATION, EMERGING_MISC |
| `waf/rules_mega_5.py` | 313 | SQLI(400), XSS(350), CMDI(300), PATH_TRAV(250), SSRF(250), AUTH_BYPASS(250) |
| `waf/rules_mega_6.py` | 214 | ENCODING_EVASION(350), DB_PROTOCOL(300), FRAMEWORK(400), API_ABUSE(350), INFRA_CLOUD(300), NETWORK_PROTOCOL(250), SENSITIVE_DATA(200) |
| `waf/rules_mega_7.py` | 1091 | SQL_KEYWORDS(300), XSS_EVENTS(250), SHELL_COMMANDS(300), SENSITIVE_PATHS(200), SCANNER(200), SSTI(150), DESER(150) |
| `waf/rules_mega_8.py` | 1117 | WORDPRESS(250), CMS_OTHER(200), XXE(150), INJECTION(200), HTTP_ABUSE(200), API_ENDPOINT(200), WINDOWS(200) |
| `waf/rules_mega_9.py` | 888 | PHP(250), JAVA(200), SCRIPTING(250), CLOUD_CONTAINER(200), INJECT_MISC(150), REDOS(100) |
| `waf/rules_mega_10.py` | 777 | CVE(300), WAF_BYPASS(200), FILE_ATTACKS(200), CICD(200), SECRETS(200), MOBILE_IOT(150) |
| `waf/rules_mega_11.py` | 576 | HTTP_SPLIT(80), DNS_SSRF(70), RACE_TIMING(60), IDOR(80), SHELL(120), SENSITIVE_FILES(100), XSS(80), SQLI(100) |
| `waf/rules_mega_12.py` | 152 | ENCODING(50), REGEX_ATTACKS(50), API_PROTOCOL(50) |
| **Total** | **9,824** | Après déduplication de 262 patterns redondants |

## Catégories d'attaques détectées

| Catégorie | Nb patterns | Détail |
|-----------|-------------|--------|
| **SQL Injection** | 72+ base + centaines étendues | SELECT, UNION, INSERT, UPDATE, DELETE, DROP, SLEEP(), BENCHMARK(), WAITFOR DELAY, xp_cmdshell, information_schema, CASE WHEN, XOR/DIV/MOD, RLIKE, REGEXP, HAVING, ELT(), MAKE_SET(), notation scientifique 1e0UNION, sous-requêtes parenthésées |
| **XSS** | 42+ base + centaines étendues | `<script>`, onerror=, javascript:, `<svg onload>`, `<iframe>`, event handlers (80+), JSFuck, data:text/html, document.cookie, eval(), innerHTML, DOM Clobbering, Import Maps, Service Worker XSS, mutation XSS |
| **Command Injection** | 50+ base + centaines étendues | ;cat, \|whoami, `` `id` ``, $(whoami), $IFS, Python/Perl/Ruby/PHP execution, Windows (cmd /c, PowerShell, certutil, bitsadmin, mshta, wmic, schtasks), rm -rf, kill -9, reverse shells |
| **Path Traversal** | 24+ base + centaines étendues | ../, ..\\, encodé %2e%2e%2f, UTF-8 overlong %c0%ae, Tomcat ...;/, Windows ADS ::$DATA, IIS %5c..%5c, null byte .%00. |
| **SSRF** | 36+ base + centaines étendues | AWS metadata 169.254.169.254, GCP metadata, file://, gopher://, dict://, ranges privés (10.x, 192.168.x, 172.16.x), localhost variants, DNS rebinding |
| **XXE** | 51+ base + centaines étendues | <!ENTITY, <!DOCTYPE, SYSTEM, PUBLIC, Parameter Entities, XInclude, XSLT Injection, XML Bomb (Billion Laughs), SOAP/XML-RPC XXE |
| **LDAP Injection** | 35+ base + étendues | (\|(, )( \|, \*)(, (&(, objectClass=, cn=\*, uid=\*, mail=, memberOf= |
| **NoSQL Injection** | 20+ base + étendues | {$ne:, [$regex], $where, $gt, $lt, $or:[, $and:[, $regex, $exists, $in:[ |
| **Log4Shell/JNDI** | 22+ base + étendues | ${jndi:ldap://, ${jndi:rmi://, ${jndi:dns://, nested ${${:-j}ndi, lookups env:/base64:/sys: |
| **SSTI** | 12+ base + centaines | {{7\*7}}, ${7\*7}, {%...%}, <%...%>, {{config}}, {{self}}, Jinja2 __class__.__mro__.__subclasses__(), Freemarker, Velocity, Thymeleaf, Twig, ERB, Mako |
| **Deserialization** | 6+ base + centaines | !!python/object, O:8:"stdClass", rO0AB, \\xac\\xed\\x00\\x05, marshalsec, ysoserial |
| **Prototype Pollution** | 8+ base + étendues | __proto__, constructor.prototype, Object.assign(), $.extend(), _.merge() |
| **JWT Bypass** | 12+ base | eyJ..., alg:none, admin:true, role:admin |
| **CVE (2024-2025)** | 50+ avancées + méga | CVE-2024-4577 PHP-CGI, CVE-2024-6387 OpenSSH, CVE-2024-3400 PAN-OS, CVE-2024-27198 TeamCity, CVE-2024-21413 Outlook |

## Système de détection en 6 étapes

### 1. High-Severity Check
14 patterns critiques vérifiés en premier — toujours bloqués même sur ALLOW_PATHS:
- SQLi: `' or/and`, `<script>`, `javascript:`, `onerror=`, `$(`, `` ` `` `, CASE WHEN, IF(, DROP TABLE, UNION SELECT...FROM
- SSTI: `{{7*7}}`, `#{7*7}`, `${7*7}`
- Java Deserialization: `rO0AB`
- NoSQL: `"$ne":`, `"$where":`
- SSRF: paramètres de redirection vers IPs internes

### 2. Malicious Header Check
9 patterns de headers malicieux (cache poisoning, loopback injection, admin path):
- X-Forwarded-Host avec domaines malveillants
- X-Forwarded-For avec loopback
- X-Original-URL/X-Rewrite-URL avec chemins admin

### 3. Domain-Specific Allowlist
Allowlist par host pour chaque domaine protégé:
- **idts.back.dpc.com.tn**: /api/auth/*, /api/chantiers, /api/clients, etc.
- **dev.idts.dpc.com.tn**: Routes Angular SPA
- **dev.kairos.dpc.com.tn**: /auth, /contact, /api/basic_Material, etc.
- **front.kairos.dpc.com.tn**: Routes Angular SPA

### 4. Safe Request Filter
Pré-filtre rapide pour requêtes sans caractères d'attaque:
- Chemins exacts sûrs: /login, /register, /home, /about, etc.
- Préfixes SPA: /dashboard/, /authentication/, /customer/, etc.
- Extensions statiques: .js, .css, .png, .svg, .woff, etc.
- Requêtes GET avec paramètres sans caractères d'attaque
- Forms POST sans caractères d'attaque

### 5. URL Decoding
- `unquote()` et `unquote_plus()` pour détecter attaques encodées

### 6. Full Regex Scan
Les 9824 règles compilées sont appliquées sur:
- `path + body + headers_to_text()` (version originale)
- `path + body + headers_to_text()` (version unquote)
- `path + body + headers_to_text()` (version unquote_plus)

### Moteur de déduplication
- Normalisation des catégories (ex: `sqli_ext` → `sqli`)
- Track des patterns déjà vus pour éviter les doublons
- 262 patterns dédupliqués au total

## Exemples de patterns par catégorie (rules.py)

### SQL Injection (72 patterns)
```regex
SELECT\s+(?:\w+|\*|`|\(|@@|all|distinct|top)\b
UNION\s+(?:select|all)\b
DROP\s+(?:table|database|column|index|view)\b
SLEEP\s*\(
BENCHMARK\s*\(
WAITFOR\b.*\bDELAY\b
xp_cmdshell\b
INFORMATION_SCHEMA\b
CASE\s+WHEN\b
XOR|DIV|MOD\b\s+\(?
RLIKE\b
REGEXP\b
ELT\s*\(
MAKE_SET\s*\(
```

### XSS (42+ patterns)
```regex
<script.*?>
onerror\s*=
javascript:\s*
<svg[^>]*onload
<iframe[^>]*src
data:text/html
eval\s*\(
\.innerHTML\s*=
fromCharCode
atob\s*\(
```

### Command Injection (50+ patterns)
```regex
[;|]\s*(whoami|id|ls|cat|wget|curl|nc|bash|sh|uname|pwd)\b
&&\s*(whoami|id|ls|cat)\b
`[^`]{1,200}`
\$\([^)]{1,200}\)
%0[aAdD]
\|\s*(grep|awk|sed|sort|uniq|head|tail|cut)
\$IFS
powershell\s+-(?:enc|e|nop)
certutil\s+-(?:urlcache|decode|encode)
```

### Path Traversal (24+ patterns)
```regex
\.\./|\.\.\\/
%2e%2e%2f|%2e%2e%5c
/etc/passwd|/etc/shadow
c:\\windows\\|c:/windows/
%c0%ae|%c0%af
%252e|%252f
\.\.\.;/
::\$DATA
```

### SSRF (36+ patterns)
```regex
169\.254\.169\.254
metadata\.google\.internal
file:///
(gopher|dict|ftp)://
://10\.\d{1,3}\.\d{1,3}\.\d{1,3}
://192\.168\.\d{1,3}\.\d{1,3}
://127\.\d{1,3}\.\d{1,3}\.\d{1,3}
\.(burpcollaborator|oastify|interact\.sh|dnslog)\.com
```

### XXE (51+ patterns)
```regex
<!ENTITY
<!DOCTYPE\s+\w
SYSTEM\s+["'](?:file|http|https|ftp|gopher|expect|jar|netdoc|php|data|dict)://
PUBLIC\s+["']
<!ENTITY\s+%\s+\w+
<xi:include\b
<xsl:(?:stylesheet|transform)\b
```

### JNDI/Log4Shell (22+ patterns)
```regex
\$\{jndi:
\$\{.*j.*n.*d.*i.*:
\$\{lower:j\}
\$\{env:.*\}.*ndi
\$\{base64:.*\}
\$\{sys:.*\}
```

### SSTI (12+ patterns)
```regex
\{\{.*\*.*\}\}
\$\{.*\*.*\}
\{\%.*\%\}
<%.*\%>
\{\{.*(?:__class__|__mro__|__subclasses__).*\}\}
\$\{.*(?:Runtime|exec|getClass).*\}
```

### NoSQL Injection (20+ patterns)
```regex
\{\s*\$\w+\s*:
\[\s*\$\w+\s*\]
\{\s*['"]?\$where['"]?\s*:
sleep\s*\(\s*\d+\s*\)
\$ne|\$gt|\$lt|\$gte|\$lte
\$regex|\$options|\$exists
\$or\s*:\s*\[|\$and\s*:\s*\[
```

### Deserialization (6+ patterns)
```regex
!!python/object
O:\d+:
rO0AB
\xac\xed\x00\x05
```

### Prototype Pollution (8+ patterns)
```regex
__proto__
constructor\s*\[\s*['"]?prototype
Object\.assign\s*\(
\$\.extend\s*\(
_\.merge\s*\(
```

### JWT Bypass (12+ patterns)
```regex
eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.
"alg"\s*:\s*"none"
"admin"\s*:\s*true
"role"\s*:\s*"admin"
```

## Règles avancées v4.0 (rules_advanced.py) — extraits

- **API_SECURITY_ADV** (55): GraphQL introspection, BOLA/IDOR, mass assignment, JWT kid injection, webhook abuse
- **CLOUD_ATTACKS** (55): AWS IAM/EC2/S3 keys, GCP service account, Azure SAS, Terraform, K8s secrets
- **CONTAINER_K8S** (35): K8s API exec, etcd v2/v3, Docker socket, container escape, Helm
- **OAUTH_SAML** (45): OAuth redirect URI manipulation, SAMLResponse XXE, JWT jku hijack
- **FILE_UPLOAD_ADV** (35): Polyglot GIF+PHP, double extension, ZIP slip, webshell indicators
- **HTTP2_HTTP3** (25): H2 smuggling, CONNECT tunnel abuse, rapid reset (CVE-2023-44487)
- **DESERIALIZATION_ADV** (30): Java ysoserial gadgets, PHP object injection, Python pickle opcodes
- **SSRF_ADV** (30): DNS rebinding, IP encoding tricks, cloud metadata endpoints, URL parser confusion
- **RACE_CONDITION** (20): TOCTOU, duplicate requests, integer overflow, coupon abuse

## Règles v5.0 (rules_v5.py) — extraits

- **SQLI_ADVANCED** (100): Error-based (extractvalue, updatexml), stacked queries, PostgreSQL COPY PROGRAM, MSSQL xp_cmdshell
- **XSS_ADVANCED** (80): DOM-based, SVG/MathML, template injection, mXSS, Service Worker, WebAssembly
- **CMD_INJECTION_ADV** (60): Reverse shells (bash -i >& /dev/tcp/), PowerShell enc, Windows certutil/bitsadmin
- **PATH_TRAVERSAL_ADV** (50): Multi-encoding, wrappers (php://, phar://, zip://), cloud metadata paths
- **SSRF_ADVANCED** (50): IPv4 obfuscation, IPv6 SSRF, DNS rebinding, internal service access
- **WEBSHELL** (50): PHP eval/assert webshells, ASP/ASPX/JSP webshells, encoded webshells, PHP disable_functions bypass
- **CRYPTOMINING** (30): CoinHive, mining pool URLs, malware download, C2 beaconing, ransomware

## Règles méga base de données (parts 1-12)

Les fichiers `rules_mega_1.py` à `rules_mega_12.py` contiennent le bulk des signatures (~7000 patterns) couvrant:

- **Mega-1**: SQLi UNION/boolean/time/error-based, NoSQL Mongo/Redis (1120 règles)
- **Mega-2**: LDAP/XPATH/GraphQL/WebSocket/CORS/OpenRedirect/WordPress/Scanner (540 règles)
- **Mega-3**: PHP/Java Spring/Node/.NET/Cloud/Container/CICD/Supply Chain (412 règles)
- **Mega-4**: WAF Evasion/Session Auth/Race/Web Cache/Host Header/Privesc (287 règles)
- **Mega-5**: SQLi Ultra(400)/XSS Ultra(350)/CMDi Ultra(300)/Path Trav(250)/SSRF(250)/Auth Bypass(250)
- **Mega-6**: Encoding/DB Protocol/Framework/API Abuse/Infra Cloud/Network/Sensitive Data (214 règles)
- **Mega-7**: SQL Keywords/XSS Events/Shell Commands/Sensitive Paths/Scanner/SSTI/Deser (1091 règles)
- **Mega-8**: WordPress/CMS/XXE/HTTP Abuse/API Endpoint/Windows (1117 règles)
- **Mega-9**: PHP/Java/Scripting/Cloud Container/Inject Misc/ReDoS (888 règles)
- **Mega-10**: CVE/WAF Bypass/File Attacks/CICD/Secrets/Mobile IoT (777 règles)
- **Mega-11**: HTTP Split/DNS SSRF/Race Timing/IDOR/Shell/Sensitive Files/XSS/SQLi (576 règles)
- **Mega-12**: Encoding/Regex Attacks/API Protocol (152 règles)
