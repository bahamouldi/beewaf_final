# BeeWAF — FP Manager / Security Policy Manager (F5 ASM Style)

## Architecture

Le FP Manager (`waf/fp_manager.py`, 1724 lignes) implémente une interface complète de gestion de politique de sécurité inspirée de **F5 BIG-IP ASM** (Application Security Manager).

```
SecurityPolicy
├── AttackSignatures (mode: enabled/staging/disabled)
├── SignatureSets (groupes de signatures)
├── PolicyExceptions (scopes: URL, param, header, cookie, IP, method, global)
├── BlockingSettings (alarm/block/learn par type de violation)
├── TrustedIPs (contournement WAF)
└── DisallowedIPs (blocage permanent)
```

## Composants

### SecurityPolicy
- Modes: **blocking** (actif), **transparent** (log only), **learning** (discover only)
- Readiness Score: calculé automatiquement (signatures staging/disabled, FP rate)
- Persistence: `/app/data/policy/security_policy.json` (backup PVC 2Gi)

### AttackSignature
Chaque règle regex enregistrée comme signature:
| Propriété | Description |
|-----------|-------------|
| signature_id | Identifiant unique |
| mode | enabled / staging / disabled |
| severity | critical / high / medium / low |
| hit_count | Nombre de fois que la règle a matché |
| false_positive_count | FP confirmés |
| true_positive_count | Attaques confirmées |
| fp_rate | false_positive_count / hit_count |
| staging_duration_days | 7 jours par défaut |
| auto_promote | Passage auto enabled si FP rate < 5% |

### PolicyException
Scope granular pour contourner des règles spécifiques:
- **url**: URL exacte
- **url_wildcard**: URL avec wildcard (`/api/*`)
- **parameter**: Paramètre spécifique
- **header**: Header spécifique
- **cookie**: Cookie spécifique
- **ip**: Adresse IP
- **method**: Méthode HTTP
- **global**: Toute la politique

### SAFE_AUTO_SIGNATURE_FILTER
Exceptions de sécurité limitées aux catégories non-critiques:
```python
regex-date-format, regex-email-pattern, regex-hex-color,
regex-uuid, regex-base64, regex-json-string, regex-css-color,
regex-positive-integer, regex-float-number, regex-url-path,
regex-idor_access, regex-BUSINESS_LOGIC_V5, regex-business_logic,
regex-session_auth_mega, regex-secrets_detection
```
⚠️ SQLi, XSS, RCE ne sont JAMAIS bypassés automatiquement.

### Violation (F5 ASM Violation Browser)
| Propriété | Description |
|-----------|-------------|
| violation_id | UUID |
| timestamp | Date/heure |
| client_ip, method, url | Contexte requête |
| reason | Raison du blocage |
| severity | critical/high/medium/low |
| feedback | undecided / false_positive / confirmed_attack |
| backfill | Applique feedback aux violations passées |

### BlockingSettings
Par type de violation (26 types): alarm, block, learn flags.

### Trusted/Disallowed IPs
- **Trusted**: contourne TOUS les modules WAF
- **Disallowed**: bloqué immédiatement, avant toute inspection
- Expiry supportée

### Traffic Learning (Policy Builder)
Auto-apprentissage des URLs et content-types du trafic légitime:
- Seuil de stabilité: 10 hits + 1 jour
- Suggestions automatiques d'exceptions
- Confidence: min(hits/100, 1.0)

### Auto-Tuning
Ajustement automatique des seuils ML par signature:
| Paramètre | Valeur |
|-----------|--------|
| enabled | True |
| target_fp_rate | 0.02 |
| min_samples | 50 |
| adjustment_cooldown_hours | 24 |
| max_threshold_adjustment | 0.1 |

### Policy Import/Export
- Format JSON complet avec toutes les signatures, exceptions, IPs, blocking settings
- Versioning horodaté
- Merge ou replace

## Métriques Prometheus FP

| Métrique | Type | Description |
|----------|------|-------------|
| `beewaf_fp_total` | Counter | FP confirmés par admin (label: reason) |
| `beewaf_attack_confirmed_total` | Counter | Attaques confirmées (label: reason) |
| `beewaf_fp_rate` | Gauge | Taux FP instantané = FP/(FP+Attack+Undecided) |
| `beewaf_violations_pending` | Gauge | Violations en attente de review |
| `beewaf_allowlist_size` | Gauge | Taille allowlist dynamique |

## Route Registry (`waf/route_registry.py`, 515 lignes)

Centralisation de la gestion des FP via scraping automatique des routes applicatives.

### Workflow
1. **Scrape**: `scripts/scrape_backend_routes.py` extrait les routes des projets Spring Boot + Angular
2. **Registry**: `waf/route_database.json` stocke toutes les routes découvertes
3. **Populate**: `scripts/populate_fp_exceptions.py` crée les exceptions FP automatiquement

### Host → Project mapping
```python
_HOST_TO_PROJECT = {
    "dev.idts.dpc.com.tn": "idts_front",
    "idts.back.dpc.com.tn": "idts_back",
    "front.kairos.dpc.com.tn": "kairos_front",
    "dev.kairos.dpc.com.tn": "kairos_back",
}
```

### FP Dashboard (`app/fp_dashboard.py`)

Interface web complète avec 11 onglets:
1. **Policy**: Stats, enforcement mode, readiness score, hourly violations
2. **Signatures**: Recherche, filtre (all/enabled/staging/disabled), enable/disable/stage
3. **Exceptions**: Création, approbation, rejet, suppression
4. **Violations**: Browser avec feedback (FP/Attack), backfill
5. **Blocking**: Per-violation alarm/block/learn
6. **IPs**: Trusted + Disallowed IPs management
7. **Learning**: Policy Builder suggestions
8. **Auto-Tune**: Configuration + threshold overrides + history
9. **Auto-Discover**: Route scraping one-click + FP populate
10. **Import/Export**: Full policy JSON backup/restore
11. **ML Engine**: Lifecycle mode, training, dataset management, live prediction

### Auto-Discover (Zero-Code FP Elimination)
Détection automatique des projets dans `/opt/beewaf-projects/` (Java Spring Boot + Angular):
1. Scrape routes des controllers Spring Boot + Angular RouterModule
2. Crée automatiquement les exceptions FP pour toutes les routes connues
3. One-click: Scrape + Apply

### Corrections Critiques (FP Manager)

| v8.x | Fix |
|------|-----|
| v8.1 | Utilise `/app/data/policy/` au lieu de `/tmp/` (persistence K8s) |
| v8.1 | RLock pour éviter deadlocks |
| v8.1 | flush + fsync pour sauvegarde atomique |
| v8.12 | HIGH_SEVERITY allowlist bypass corrigé |
| v8.14 | FP rate = fps/(fps+attacks+undecided), capped à 1.0 |
| v8.26 | signature_filter vide ne bypass pas toutes les règles |
| v8.26 | Safe categories seulement pour auto-exceptions |
