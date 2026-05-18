# BeeWAF — Moteur Machine Learning

## Architecture (3 modèles ensemble)

| Modèle | Type | Poids | Rôle | Performance |
|--------|------|-------|------|-------------|
| IsolationForest | Non-supervisé | 0.0 (désactivé) | Anomalies | Accuracy ~77% (cause FP) |
| RandomForest | Supervisé | 0.45 | Classification attaques | F1 ~0.95 |
| GradientBoosting | Supervisé | 0.55 | Scoring probabilité | F1 ~0.95 |
| **Ensemble** | Pondéré | - | Décision finale | **F1: 0.927** |

## Métriques production (v8.15+)

| Métrique | Valeur |
|----------|--------|
| Accuracy ensemble | **98.26%** |
| Precision | **95%** |
| Recall | **93%** |
| F1 Score | **94.74%** |
| ROC AUC | **0.9995** |
| Seuil de blocage | 0.70 |
| Mode | advanced (RF+GB) |
| Lifecycle | observation (défaut) / active |
| Dataset CSIC 2010 | 61,065 samples |
| Trafic collecté | 572 samples |
| Features | 35 |

## Feature Extraction (35 features)

### Catégorie: Longueur (6)
- `url_length`, `path_length`, `query_length`, `body_length`, `header_count`, `cookie_length`

### Catégorie: Distribution caractères (8)
- `special_char_count`, `special_char_ratio`, `dangerous_char_score`, `uppercase_ratio`, `digit_ratio`, `non_ascii_count`, `max_char_repeat`, `entropy` (Shannon)

### Catégorie: Mots-clés (5)
- `sql_keyword_count`, `xss_keyword_count`, `cmd_keyword_count`, `path_traversal_count`, `ssrf_keyword_count`

### Catégorie: Encodage (4)
- `url_encoding_count`, `double_encoding_count`, `hex_encoding_count`, `unicode_encoding_count`

### Catégorie: Structure (7)
- `param_count`, `nested_bracket_depth`, `comment_patterns`, `null_byte_count`, `whitespace_anomaly`, `method_encoded`, `suspicious_extension`

### Catégorie: Contexte (5)
- `has_valid_tld`, `path_depth`, `query_key_anomaly`, `body_is_json`, `mixed_case_keywords`

### Catégorie: Comportement (2)
- `method_body_mismatch`, `content_type_mismatch`

### Catégorie: Shell (1)
- `shell_pipe_score`

### Poids des caractères dangereux
```python
DANGEROUS_CHARS = {
    "'": 3, '<': 3, '>': 3, ';': 3, '`': 3, '\x00': 5,
    '|': 2, '$': 2, '\n': 2, '\r': 2, '\\': 2,
}
```

## Top 10 Features Importantes

| Rang | Feature | Importance |
|------|---------|------------|
| 1 | `uppercase_ratio` | **16.9%** |
| 2 | `entropy` | **8.9%** |
| 3 | `special_char_ratio` | **8.6%** |
| 4 | `url_encoding_count` | **8.1%** |
| 5 | `special_char_count` | **8.0%** |
| 6 | `cmd_keyword_count` | **7.2%** |
| 7 | `dangerous_char_score` | **6.8%** |
| 8 | `digit_ratio` | **6.5%** |
| 9 | `url_length` | **4.0%** |
| 10 | `body_length` | **3.6%** |

## Lifecycle Mode

**observation** (défaut en production):
- ML s'exécute mais ne bloque JAMAIS
- Collecte du trafic labelisé pour entraînement futur
- Log warning si attaque détectée

**active**:
- ML bloque les requêtes avec `attack_score >= threshold` (0.70)
- Return 403 avec raison `ml-{attack_type}`

## Auto-Retraining

Déclenché automatiquement quand le dataset atteint des milestones:
- Premier trigger à **500 échantillons**
- Puis tous les **1000 échantillons**
- Minimum: 50 normaux + 50 attaques
- Thread séparé via `asyncio.run_in_executor()` pour ne pas bloquer l'event loop

### Baseline Mix
Pour éviter de perdre la connaissance initiale lors des retrains incrémentaux:
- Mélange les nouveaux échantillons avec une baseline (ratio 5:1)
- Baseline: downsamplée à 30K max, stratifiée par classe
- À 200 feedbacks → 1000 baseline. À 2000 → 10K baseline.
- Pratique standard (Wallarm, Imperva, F5 ASM)

## DataLoaders

### CSICDataLoader
- Dataset: CSIC 2010 HTTP Dataset (61,065 samples)
- Format: CSV avec colonnes URL, content, Method, User-Agent, etc.
- Labels: 'normal' (0) ou 'anomalous' (1)

### HttpParamsDataLoader
- Source: Morzeux/HttpParamsDataset
- Format: CSV [payload, length, attack_type, label]
- Attack types: norm(0), sqli(1), xss(1), cmdi(1), path-traversal(1)
- Chaque payload est emballé dans une requête GET + POST synthétique

### YangYangDataLoader
- Source: YangYang-Research/web-attack-detection (HuggingFace)
- ~270K attack samples uniques
- Formats: http_header_modern, raw_payload, http_csic
- CSIC rows ignorés (déjà couverts)
- Cap à 100K attacks pour équilibre des classes

### ModernAttackSynthesizer
Génère des échantillons synthétiques modernes:
- **SSRF**: 20 patterns (AWS, GCP, metadata, file://, gopher://)
- **NoSQL**: 12 patterns ($ne, $regex, $where, etc.)
- **SSTI**: 18 patterns (Jinja2, Freemarker, Spring EL, etc.)
- **Log4Shell**: 10 patterns (jndi, nested, base64, env)
- **XXE**: 5 patterns (file, http, OOB, DTD)
- **Proto Pollution**: 7 patterns
- **Open Redirect**: 12 patterns (//, /\\, http://evil)
- **GraphQL**: 8 patterns (introspection, mutation)
- **Deserialization**: 6 patterns (Java, PHP, Python)
- **RFI/LFI**: 10 patterns (php://, data://, phar://)
- **Response Split**: 4 patterns (CRLF injection)
- **JWT Bypass**: 4 patterns (alg:none)
- **CMDI**: 22 patterns
- **Normal traffic**: 5000+ échantillons normaux synthétiques

## Entraînement

### Paramètres des modèles

**RandomForest**:
```python
n_estimators=200, max_depth=20, min_samples_split=5,
min_samples_leaf=2, max_features='sqrt',
class_weight='balanced', n_jobs=-1
```

**GradientBoosting**:
```python
n_estimators=200, max_depth=6, learning_rate=0.08,
min_samples_split=5, min_samples_leaf=2,
subsample=0.75, max_features='log2'
```

### Cross-Validation
- 5-fold stratified K-Fold
- Métriques: accuracy, precision, recall, f1, roc_auc
- Pipeline avec StandardScaler pour éviter data leakage

### Sauvegarde atomique
Écriture dans `.tmp` puis `os.replace()` pour éviter la corruption:
```python
joblib.dump(data, tmp_path)
os.replace(tmp_path, path)
```

## API Standalone (ML Server)

Le `Dockerfile.ml` construit un serveur ML standalone:
- Endpoints: `/health`, `/predict`, `/stats`
- Port: 8000
- Modèle pré-entraîné dans `/app/models/ml_engine.pkl`

## Datasets disponibles

| Fichier | Description | Taille |
|---------|-------------|--------|
| `data/csic_database.csv` | CSIC 2010 HTTP Dataset | ~61K samples |
| `data/httpparams_full.csv` | HttpParams Dataset | ~12K samples |
| `data/yangyang_web_attacks.csv` | YangYang HFF Dataset | ~270K attacks |
| `data/train_demo.csv` | Dataset démo | - |
| `data/train_synthetic.csv` | Dataset synthétique | - |
| `data/train_kaggle.csv` | Dataset Kaggle | - |

## Quick Check Bypass (ML)

Le ML utilise un `quick_check` pour les payloads sans caractères spéciaux évidents. Si le payload ne contient pas de patterns suspects, le score est 0.0 sans passer par les 3 modèles. **Limitation connue**: certains patterns passent à travers (AND 1=1, CASE WHEN, SSRF AWS metadata, SSTI simple).
