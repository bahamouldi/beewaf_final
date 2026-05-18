# BeeWAF — FP Dashboard : Guide complet

**URL** : `https://beewaf.dpc.com.tn/fp-dashboard/`  
**Authentification** : Header `X-FP-API-Key: <clé>`  
**Version testée** : V-8.14 (11 mai 2026)

---

## Vue d'ensemble

Le FP Dashboard (False Positive Dashboard) est l'interface de gestion de la politique de sécurité de BeeWAF. Il s'inspire de l'interface F5 BIG-IP ASM et permet à l'administrateur de :

- Visualiser et classifier les violations détectées (FP / attaque / indécis)
- Gérer les signatures d'attaque (activer, désactiver, mettre en staging)
- Créer des exceptions pour réduire les faux positifs
- Gérer les listes blanches (trusted IPs) et noires (disallowed IPs)
- Configurer l'auto-apprentissage et le moteur ML
- Exporter/importer la politique de sécurité

---

## Sections et fonctionnalités

### 1. Tableau de bord principal (Security Policy Overview)

**Endpoint** : `GET /api/policy`

Affiche l'état global de la politique de sécurité :

| Champ | Valeur actuelle | Description |
|---|---|---|
| `enforcement_mode` | `blocking` | Mode actif : bloque les attaques détectées |
| `enforcement_readiness` | **96.6%** | Score de maturité de la politique (>95% = prod-ready) |
| `total_signatures` | **58** | Nombre total de signatures de détection |
| `active_signatures` | **58** | Signatures activement utilisées |
| `staging_signatures` | 0 | Signatures en phase de test (observe sans bloquer) |
| `disabled_signatures` | 0 | Signatures désactivées |
| `active_exceptions` | **302** | Exceptions approuvées réduisant les FP |
| `pending_exceptions` | 0 | Exceptions en attente de validation |
| `trusted_ip_count` | **1** | IPs bypassant intégralement le WAF |
| `disallowed_ip_count` | **8** | IPs bloquées de façon permanente |

**Trois modes d'enforcement disponibles** :
- `blocking` : le WAF bloque et alarme (mode production)
- `transparent` : le WAF observe et alarme sans bloquer (mode audit)
- `learning` : le WAF apprend le trafic normal sans bloquer

**Test effectué** : Changement vers `transparent` puis retour `blocking` — fonctionne correctement ✓

---

### 2. Statistiques de violations (Violation Stats)

**Endpoint** : `GET /api/violation-stats`

Agrégation complète de toutes les violations depuis le démarrage :

| Métrique | Valeur |
|---|---|
| Total violations enregistrées | **815** |
| Faux positifs confirmés | **217** (26.6%) |
| Attaques confirmées | **96** (11.8%) |
| Non classifiées (undecided) | **502** (61.6%) |
| Violations dernière heure | ~20 |
| Violations dernières 24h | ~240 |

**Répartition par type d'attaque** :

| Type | Count | Description |
|---|---|---|
| `session_hijacking` | 173 | Tentatives de vol de session (auth bypass) |
| `rce` | 124 | Remote Code Execution (file upload malveillant) |
| `encoding_evasion` | 152 | Payloads encodés pour contourner les règles |
| `info_disclosure` | 139 | Exfiltration d'informations sensibles |
| `other` | 112 | Divers (scanner probes, SSRF, etc.) |
| `sqli` | 43 | Injections SQL |
| `xss` | 19 | Cross-Site Scripting |
| `lfi` | 18 | Local File Inclusion |
| `ssti` | 6 | Server-Side Template Injection |
| `deserialization` | 1 | Java deserialization |

**Top 5 signatures les plus actives** :
1. `evasion-regex-AUTH_SESSION_V5` — 173 hits (trafic légit scanner interne)
2. `regex-INFO_DISCLOSURE` — 132 hits (confidence 100%)
3. `evasion-regex-INFRASTRUCTURE_V5` — 102 hits (trafic infra encodé)
4. `regex-file_upload_mega` — 92 hits (uploads légitimes + malveillants)
5. `evasion-high-severity-sql-injection` — 28 hits

---

### 3. Gestionnaire de signatures (Attack Signatures)

**Endpoints** :
- `GET /api/signatures` — liste complète
- `POST /api/signatures/staging` — passer en staging
- `PUT /api/signatures/{id}/mode` — changer le mode (`enabled`/`staging`/`disabled`)

Les signatures définissent les patterns de détection d'attaques. Chaque signature a :

| Champ | Description |
|---|---|
| `signature_id` | Identifiant unique (ex: `regex-INFO_DISCLOSURE`) |
| `mode` | `enabled` / `staging` / `disabled` |
| `hit_count` | Nombre de fois déclenchée |
| `fp_rate` | Taux de faux positifs (0–100%) |
| `confidence` | Score de confiance dans la détection (0–100%) |
| `category` | Catégorie : sqli, xss, rce, lfi, ssti, etc. |

**Workflow staging** : Une signature mise en `staging` continue de détecter mais ne bloque pas. Cela permet de valider une nouvelle règle sans risque de bloquer du trafic légitime pendant 7 jours.

**État actuel** : 58 signatures, toutes en mode `enabled`. 57 ont des hits, 1 n'a jamais été déclenchée.

**Signatures à fort taux de FP** (nécessitent attention) :
- `evasion-regex-AUTH_SESSION_V5` : fp_rate=100% — tous les déclenchements sont des FP (trafic interne de session légitime)
- `evasion-regex-INFRASTRUCTURE_V5` : fp_rate=100% — trafic infra interne encodé
- `evasion-high-severity-sql-injection` : fp_rate=85.7% — requêtes SQL légitimes de l'application

**Test effectué** : Passage en staging + remise en enabled — fonctionne correctement ✓

---

### 4. Gestionnaire d'exceptions (Exception Builder)

**Endpoints** :
- `GET /api/exceptions` — liste complète (302 exceptions)
- `POST /api/exceptions` — créer une exception
- `POST /api/exceptions/{id}/approve` — approuver
- `POST /api/exceptions/{id}/reject` — rejeter
- `DELETE /api/exceptions/{id}` — supprimer

Une exception indique au WAF d'ignorer certains patterns pour des routes spécifiques, réduisant les faux positifs.

**Structure d'une exception** :
```json
{
  "exception_id": "49f2ea6a7f6f",
  "name": "Auto: association_back API /adress",
  "scope_type": "url_wildcard",
  "scope_value": "/adress*",
  "scope_method": "",
  "signature_filter": ["regex-rce", "regex-injection", ...],
  "status": "approved",
  "created_by": "route_scraper",
  "hit_count": 0,
  "is_active": true
}
```

**Types de scope** :
- `url_wildcard` : s'applique à toutes les URLs correspondant au pattern (ex: `/api/v1/*`)
- `url_exact` : URL exacte uniquement
- `parameter` : paramètre spécifique d'une URL

**Les 302 exceptions actuelles** ont été auto-générées par le route scraper qui a analysé le code source des applications IDTS et Kairos pour créer des exceptions pour chaque endpoint API connu.

**Workflow validation** :
1. Créer → statut `pending`
2. Approuver → statut `approved`, exception active immédiatement
3. Rejeter → statut `rejected`, exception ignorée

**Test effectué** : Création + approbation + suppression d'une exception test — fonctionne ✓

---

### 5. Navigateur de violations (Violation Browser)

**Endpoints** :
- `GET /api/violations?limit=N` — liste paginée
- `POST /api/violations/{id}/feedback` — classifier une violation
- `POST /api/feedback` — feedback en bulk (par filtre)

Le Violation Browser est la section principale pour l'analyse et la classification des violations. Chaque violation représente une requête bloquée ou suspecte.

**Structure d'une violation** :
```json
{
  "violation_id": "09215e584958",
  "reason": "high-severity-ssti",
  "method": "POST",
  "path": "/api/login",
  "src_ip": "192.42.116.104",
  "feedback": "confirmed_attack",
  "feedback_by": "admin",
  "feedback_at": 1778498743
}
```

**Trois états de feedback** :
- `undecided` : non classifiée (état initial)
- `false_positive` : faux positif — la requête était légitime, le WAF avait tort
- `confirmed_attack` : attaque confirmée — le WAF avait raison

**Impact du feedback** :
- Marquer comme `false_positive` → incrémente le compteur FP de la signature + déclenche l'ajout automatique du chemin à l'allowlist (auto_allowlist)
- Marquer comme `confirmed_attack` → alimente le dataset ML + incrémente le score de confiance de la signature

**Bulk feedback** : permet de classifier plusieurs violations en une seule opération en appliquant un filtre (par reason, par IP, par statut).

**État actuel** : 815 violations totales, 502 en attente de classification.

---

### 6. Paramètres de blocage (Blocking Settings)

**Endpoints** :
- `GET /api/blocking-settings` — liste des 26 types de violations
- `PUT /api/blocking-settings/{type}` — modifier les actions pour un type

Définit quoi faire pour chaque catégorie de violation :

| Action | Description |
|---|---|
| `alarm` | Enregistrer la violation dans les logs |
| `block` | Retourner HTTP 403 et stopper la requête |
| `learn` | Alimenter le moteur d'apprentissage automatique |

**État actuel** : Les 26 types de violations sont tous configurés en `ALARM + BLOCK`. Aucun en `learn` uniquement. C'est le mode le plus strict — toute violation détectée est bloquée et alarmée.

**Les 26 types** : sqli, xss, rce, lfi, rfi, ssrf, xxe, ssti, deserialization, nosql_injection, session_hijacking, brute_force, path_traversal, info_disclosure, command_injection, ldap_injection, header_injection, log_injection, cve_exploit, encoding_evasion, protocol_violation, bot_traffic, ddos, api_abuse, data_leak, other.

**Test effectué** : Modification `bot_traffic` → résultat ok, paramètre appliqué ✓

---

### 7. Gestion des IPs de confiance (Trusted IPs)

**Endpoints** :
- `GET /api/trusted-ips` — liste
- `POST /api/trusted-ips` — ajouter (champ `ip` ou `ip_address`)
- `DELETE /api/trusted-ips/{ip}` — supprimer

Une IP de confiance bypasse **intégralement** tous les modules WAF — aucune vérification n'est effectuée. Le trafic passe directement au backend.

**Attention** : Ce bypass est total (règles regex, ML, rate-limit, DDoS protection). À utiliser uniquement pour des IPs d'administration sécurisées ou des outils de pentest autorisés.

**État actuel** : 1 IP de confiance — `196.179.199.12` (machine kali, IP de la session de test).

**Champs disponibles** :
```json
{
  "ip": "196.179.199.12",
  "description": "Machine de test PFE",
  "added_by": "admin",
  "added_at": 1778492594,
  "expires_at": null,
  "hit_count": 0,
  "is_active": true
}
```

**Test effectué** : Ajout IP `10.0.0.55` + suppression — fonctionne ✓

---

### 8. Gestion des IPs interdites (Disallowed IPs)

**Endpoints** :
- `GET /api/disallowed-ips` — liste
- `POST /api/disallowed-ips` — ajouter
- `DELETE /api/disallowed-ips/{ip}` — supprimer

Les IPs interdites sont bloquées **avant** tout traitement — le WAF retourne HTTP 403 avec `reason: ip-disallowed` immédiatement.

Contrairement au blocklist DDoS (temporaire, basé sur les compteurs d'attaques), les disallowed IPs sont **permanentes** (sauf expiration configurée) et persistent dans la politique sauvegardée.

**État actuel** : 8 IPs interdites — attaquants réels détectés en production :

| IP | Origine détectée |
|---|---|
| `195.178.110.199` | Scanner de vulnérabilités |
| `147.182.200.94` | DigitalOcean — bot malveillant |
| `88.151.33.229` | Tentatives SSRF/RCE répétées |
| `193.32.162.134` | Scanner CVE |
| `213.35.119.176` | Bot agressif |
| `54.205.254.77` | AWS — scanner automatisé |
| `68.183.180.73` | DigitalOcean — attaque ciblée |
| `3.123.37.160` | AWS Frankfurt — sonde malveillante |

**Test effectué** : Ajout `1.2.3.4` + suppression — fonctionne ✓

---

### 9. Déblocage DDoS (Unblock IP)

**Endpoint** : `POST /api/unblock-ip` — `{"ip": "x.x.x.x"}`

Ajouté en V-8.13. Permet de débloquer manuellement une IP qui a été auto-bloquée par le module DDoS/rate-limit. L'auto-blocklist est **en mémoire** (perdue à chaque redémarrage), avec un seuil de 20 attaques en 15 minutes.

Cette API est nécessaire quand une IP légitime (ex: outil de monitoring) déclenche par erreur le blocage automatique sans être dans la liste trusted.

**Test effectué** : Débloquage d'une IP fictive — fonctionne ✓

---

### 10. Suggestions d'apprentissage (Learning Suggestions / Policy Builder)

**Endpoints** :
- `GET /api/learning-suggestions` — liste des suggestions
- `POST /api/learning-suggestions/{entity_key}/accept` — accepter une suggestion

Le module Policy Builder observe le trafic légitime et suggère d'ajouter des routes à l'allowlist pour réduire les faux positifs.

**Logique** : Si une URL est visitée régulièrement (>10 hits) depuis plusieurs jours (stable), le système suggère de l'autoriser explicitement.

**Structure d'une suggestion** :
```json
{
  "entity_type": "url",
  "entity_value": "/fp-dashboard/api/violation-stats",
  "entity_key": "url:/fp-dashboard/api/violation-stats",
  "hit_count": 267,
  "confidence": 1.0,
  "is_stable": true,
  "stability_days": 6,
  "suggestion_type": "url_whitelist",
  "accepted": false
}
```

**Suggestions actuelles** :
1. `/fp-dashboard/api/violation-stats` — 267 hits, confiance 100%, stable 6 jours
2. `/` (racine) — 63 hits, confiance 63%, stable 7 jours

**Test effectué** : Après correction du bug de clé (`url:` prefix), l'acceptation fonctionne ✓

---

### 11. Auto-Tune ML (Configuration d'auto-ajustement)

**Endpoints** :
- `GET /api/auto-tune` — configuration actuelle
- `PUT /api/auto-tune/config` — modifier la configuration
- `DELETE /api/auto-tune/threshold/{reason}` — supprimer un override de seuil

Le module Auto-Tune ajuste automatiquement les seuils de détection des signatures pour atteindre le taux de FP cible.

**Configuration actuelle** :
```json
{
  "enabled": true,
  "target_fp_rate": 0.02,
  "min_samples": 50,
  "adjustment_cooldown_hours": 24,
  "max_threshold_adjustment": 0.1
}
```

| Paramètre | Valeur | Description |
|---|---|---|
| `enabled` | `true` | Auto-tune activé |
| `target_fp_rate` | **2%** | Objectif de taux de faux positifs |
| `min_samples` | 50 | Nombre minimum de violations avant ajustement |
| `adjustment_cooldown_hours` | 24h | Délai entre deux ajustements |
| `max_threshold_adjustment` | 0.1 | Variation max du seuil par ajustement (±10%) |

**Historique** : 0 ajustements effectués (le seuil de 50 samples n'a pas encore été atteint pour les signatures concernées).

---

### 12. Auto-Discovery (Découverte automatique de routes)

**Endpoints** :
- `GET /api/auto-discover/stats` — statistiques
- `POST /api/auto-discover/discover` — lancer une découverte
- `POST /api/auto-discover/allow` — autoriser une route découverte
- `POST /api/auto-discover/full-auto` — découverte + autorisation automatique
- `GET /api/auto-discover/discovered` — routes découvertes
- `GET /api/auto-discover/allowlist` — routes autorisées

Le module Auto-Discovery crawle les applications protégées pour détecter leurs routes API et créer automatiquement des exceptions adaptées.

**État actuel** :
```json
{
  "total_discoveries": 0,
  "total_auto_allowed": 1,
  "hosts_configured": 1,
  "hosts": ["dev.kairos.dpc.com.tn"]
}
```

L'allowlist dynamique (`beewaf_allowlist_size`) est à **0** — les 302 exceptions existantes viennent du route scraper (analyse statique du code source), pas de la découverte dynamique.

---

### 13. Export/Import de politique (Policy Export/Import)

**Endpoints** :
- `GET /api/policy/export` — exporter la politique complète (JSON)
- `POST /api/policy/import` — importer une politique (JSON)
- `GET /api/policy/versions` — historique des versions

Permet de sauvegarder et restaurer la politique de sécurité complète : signatures, exceptions, trusted/disallowed IPs, paramètres de blocage, configuration ML.

**Format d'export** :
```json
{
  "format_version": "1.0",
  "exported_at": 1778513614,
  "policy": {
    "policy_id": "e03b350d12a1",
    "enforcement_mode": "blocking",
    "signatures": {...},
    "exceptions": [...],
    "trusted_ips": [...],
    "disallowed_ips": [...]
  },
  "auto_tuning_config": {...},
  "ml_threshold_overrides": {}
}
```

**État actuel** : Historique des versions vide (0 snapshots). L'export fonctionne mais l'historique automatique n'est pas encore activé.

---

## Moteur ML — État détaillé

Le WAF intègre un moteur ML d'analyse comportementale en complément des règles regex.

### Architecture

- **3 modèles** : Isolation Forest (désactivé), Random Forest (poids 45%), Gradient Boosting (poids 55%)
- **Ensemble voting** : combinaison pondérée des scores
- **Seuil de décision** : 0.7 (score > 0.7 → attaque)

### État actuel (V-8.14)

| Paramètre | Valeur |
|---|---|
| `ml_mode` | `advanced` |
| `lifecycle_mode` | `active` (bloque si attaque détectée) |
| `is_trained` | `true` |
| Dataset samples | **572** (477 normaux, 95 attaques) |
| Ratio attaques | 16.6% |

### Performances (entraîné le 11/05/2026)

| Métrique | Random Forest | Gradient Boosting | Ensemble |
|---|---|---|---|
| Accuracy | 96.5% | 99.1% | **98.3%** |
| Precision | 82.6% | 95.0% | **94.7%** |
| Recall | 100% | 100% | **94.7%** |
| F1-Score | 90.5% | 97.4% | **94.7%** |
| ROC AUC | 100% | 99.9% | **99.9%** |

**Top features** (par importance) :
1. `header_count` — nombre d'en-têtes HTTP (24.9%)
2. `url_length` — longueur de l'URL (15.7%)
3. `path_length` — longueur du chemin (14.8%)
4. `unique_char_ratio` — ratio de caractères uniques (11.7%)
5. `path_depth` — profondeur du chemin (8.8%)

### Lifecycle modes

- `observation` : le ML analyse mais ne bloque jamais (mode sûr pour validation)
- `active` : le ML peut bloquer si score > seuil

**Note importante** : Après chaque redémarrage du pod, le modèle doit être ré-entraîné (`POST /admin/retrain-ml-dataset`) et le lifecycle repassé en `active` (`PUT /admin/ml-lifecycle {"mode":"active"}`). Le dataset est persisté sur le PVC mais le modèle entraîné est en mémoire.

---

## Bugs identifiés et corrigés (V-8.14)

| Bug | Description | Commit |
|---|---|---|
| `fp_rate > 1.0` | `false_positive_count` (persisté) pouvait dépasser `hit_count` (reset au restart) | `2f8e267` |
| Trusted IP champ `ip_address` | L'endpoint acceptait uniquement `ip`, pas `ip_address` | `6e83628` |
| Learning suggestion accept | La clé interne `url:/chemin` ne matchait pas la clé API `/chemin` | `6e83628` |

---

## Résumé des tests effectués

| Section | Endpoint testé | Résultat |
|---|---|---|
| Policy read | `GET /api/policy` | ✓ |
| Policy mode change | `PUT /api/policy/mode` | ✓ |
| Violation stats | `GET /api/violation-stats` | ✓ |
| Signature list | `GET /api/signatures` | ✓ |
| Signature staging | `POST /api/signatures/staging` | ✓ |
| Signature mode change | `PUT /api/signatures/{id}/mode` | ✓ |
| Exception list | `GET /api/exceptions` | ✓ |
| Exception create | `POST /api/exceptions` | ✓ |
| Exception approve | `POST /api/exceptions/{id}/approve` | ✓ |
| Exception delete | `DELETE /api/exceptions/{id}` | ✓ |
| Violation list | `GET /api/violations` | ✓ |
| Violation feedback | `POST /api/violations/{id}/feedback` | ✓ |
| Bulk feedback | `POST /api/feedback` | ✓ |
| Blocking settings read | `GET /api/blocking-settings` | ✓ |
| Blocking settings update | `PUT /api/blocking-settings/{type}` | ✓ |
| Trusted IP list | `GET /api/trusted-ips` | ✓ |
| Trusted IP add | `POST /api/trusted-ips` | ✓ (après fix) |
| Trusted IP delete | `DELETE /api/trusted-ips/{ip}` | ✓ |
| Disallowed IP list | `GET /api/disallowed-ips` | ✓ |
| Disallowed IP add | `POST /api/disallowed-ips` | ✓ |
| Disallowed IP delete | `DELETE /api/disallowed-ips/{ip}` | ✓ |
| Unblock DDoS IP | `POST /api/unblock-ip` | ✓ |
| Learning suggestions | `GET /api/learning-suggestions` | ✓ |
| Accept suggestion | `POST /api/learning-suggestions/{key}/accept` | ✓ (après fix) |
| Auto-tune config | `GET /api/auto-tune` | ✓ |
| Auto-discover stats | `GET /api/auto-discover/stats` | ✓ |
| Policy export | `GET /api/policy/export` | ✓ |
| Policy versions | `GET /api/policy/versions` | ✓ (0 versions) |
| HTML page | `GET /` | ✓ |
