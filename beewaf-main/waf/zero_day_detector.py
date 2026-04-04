"""
BeeWAF Enterprise - Adaptive Anomaly Detection Engine
=====================================================

Production-oriented heuristic/anomaly detector for previously unseen attack payloads.
Designed as a defense-in-depth layer alongside signature/evasion/ML modules.

Key improvements over the original:
- Canonicalization pipeline (URL, HTML entity, unicode escapes, hex escapes)
- Context-aware analysis (path/query/body/headers scored separately)
- Real decoding depth measurement (iterative decoding, not pattern counting only)
- Byte-aware shellcode heuristics on normalized text + decoded bytes
- Family-based polyglot/context-mixing detection
- Positive recognizers to reduce false positives (JWT, UUID, hashes, common base64)
- Graded actions: allow / log / challenge / block
- Endpoint-aware adaptive baselines (optional online learning from trusted traffic)
- Safer regex usage and bounded analysis sizes

Notes:
- This remains a heuristic detector, not a replacement for signature engines.
- Default thresholds are conservative to minimize false positives.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import math
import re
import threading
import urllib.parse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple


# =========================
# Config / Data Structures
# =========================


@dataclass
class DetectorConfig:
    anomaly_threshold: float = 0.78
    challenge_threshold: float = 0.58
    log_threshold: float = 0.35

    max_payload_chars: int = 200_000
    max_body_analyzed: int = 120_000
    max_query_analyzed: int = 8_000
    max_header_value_analyzed: int = 4_000
    max_decode_rounds: int = 4
    max_base64_decode_len: int = 16_000

    adaptive_learning_enabled: bool = True
    adaptive_learning_window: int = 300
    require_trusted_for_learning: bool = True


@dataclass
class BaselineStats:
    entropy_avg: float = 0.0
    entropy_var: float = 0.0
    special_density_avg: float = 0.0
    special_density_var: float = 0.0
    length_avg: float = 0.0
    length_var: float = 0.0
    samples: int = 0

    def update(self, entropy: float, special_density: float, length: int) -> None:
        self.samples += 1
        self.entropy_avg, self.entropy_var = _online_update(
            self.entropy_avg, self.entropy_var, self.samples, entropy
        )
        self.special_density_avg, self.special_density_var = _online_update(
            self.special_density_avg,
            self.special_density_var,
            self.samples,
            special_density,
        )
        self.length_avg, self.length_var = _online_update(
            self.length_avg, self.length_var, self.samples, float(length)
        )


def _online_update(mean: float, var: float, n: int, x: float) -> Tuple[float, float]:
    if n == 1:
        return x, 0.0
    prev_mean = mean
    mean = mean + (x - mean) / n
    var = ((n - 2) / (n - 1)) * var + ((x - prev_mean) * (x - mean)) / n
    return mean, max(var, 0.0)


# =========================
# Detector
# =========================


class AdaptiveZeroDayDetector:
    def __init__(self, config: Optional[DetectorConfig] = None):
        self.config = config or DetectorConfig()
        self._lock = threading.Lock()

        self.stats = {
            "total_analyzed": 0,
            "anomalies_detected": 0,
            "logged": 0,
            "challenged": 0,
            "blocked": 0,
            "high_entropy_payloads": 0,
            "shellcode_detected": 0,
            "polyglot_detected": 0,
            "adaptive_learn_events": 0,
        }

        self._baselines: Dict[Tuple[str, str, str], BaselineStats] = defaultdict(
            BaselineStats
        )
        self._recent_trusted_hashes: Deque[str] = deque(
            maxlen=self.config.adaptive_learning_window
        )
        self._normal_ngrams = self._build_normal_ngrams()

        # Positive-recognition regexes
        self._jwt_re = re.compile(
            r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"
        )
        self._uuid_re = re.compile(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
            re.I,
        )
        self._sha_like_re = re.compile(r"\b[a-f0-9]{32,128}\b", re.I)
        self._b64ish_re = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
        self._json_structural_re = re.compile(r"^\s*[\{\[].*[\}\]]\s*$", re.S)

        # Shellcode patterns
        self._shellcode_byte_patterns = [
            re.compile(rb"\x90{6,}"),
            re.compile(rb"(?:\xc2\x90){6,}"),  # UTF-8 encoded NOP sled
            re.compile(rb"\xcc{4,}"),
            re.compile(rb"\x31\xc0.{0,32}\x50.{0,32}\x89\xe3.{0,32}\xcd\x80", re.S),
            re.compile(rb"\x48\x31\xc0.{0,32}\x0f\x05", re.S),
            re.compile(rb"\xeb[\x00-\x7f][\x58-\x5f]"),
        ]
        self._shellcode_text_patterns = [
            re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}"),
            re.compile(r"(?:%[0-9a-fA-F]{2}){8,}"),
            re.compile(r"(?:[0-9a-fA-F]{2}){24,}"),
            re.compile(r"(?:cd80|0f05|31c0|89e3|90909090)", re.I),
        ]

        # Family recognizers
        self._family_patterns = {
            "html_js": [
                re.compile(r"<script\b", re.I),
                re.compile(r"javascript\s*:", re.I),
                re.compile(r"\bon\w+\s*=", re.I),
                re.compile(r"<svg\b", re.I),
                re.compile(r"<img\b", re.I),
            ],
            "sql": [
                re.compile(r"\bunion\b.{0,20}\bselect\b", re.I | re.S),
                re.compile(r"\bselect\b.{0,20}\bfrom\b", re.I | re.S),
                re.compile(r"\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b", re.I),
                re.compile(r"'\s*or\s*'?\d+'?\s*=\s*'?\d+", re.I),
                re.compile(r"--|/\*|\*/|;\s*(?:select|drop|union|exec)", re.I),
            ],
            "shell": [
                re.compile(
                    r"[;&|`]\s*(?:cat|sh|bash|id|uname|curl|wget|nc|python|perl|php)\b",
                    re.I,
                ),
                re.compile(r"\$\(.{1,40}\)"),
                re.compile(r"\b(?:/bin/sh|/bin/bash|cmd\.exe|powershell)\b", re.I),
            ],
            "ssti": [
                re.compile(r"\{\{.*?\}\}", re.S),
                re.compile(r"\$\{.*?\}", re.S),
                re.compile(r"<%=? .*? %>", re.S),
            ],
            "path_file": [
                re.compile(r"\.\./"),
                re.compile(r"\b(?:etc/passwd|win\.ini|system32)\b", re.I),
                re.compile(r"\b(?:file|php|data|zip|phar)://", re.I),
            ],
            "ssrf_proto": [
                re.compile(r"\b(?:http|https|ftp|gopher|dict|file)://", re.I),
                re.compile(
                    r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254)\b",
                    re.I,
                ),
            ],
        }

    # =========================
    # Public API
    # =========================

    def analyze_payload(
        self,
        path: str,
        body: str = "",
        headers: Optional[Dict[str, str]] = None,
        query_string: str = "",
        method: str = "GET",
        trusted_for_learning: bool = False,
    ) -> Dict[str, Any]:
        headers = headers or {}
        method = (method or "GET").upper()

        raw_path = (path or "")[: self.config.max_payload_chars]
        raw_body = (body or "")[: self.config.max_body_analyzed]
        raw_query = (query_string or "")[: self.config.max_query_analyzed]
        clipped_headers = self._clip_headers(headers)

        norm = self._canonicalize_request(
            raw_path, raw_query, raw_body, clipped_headers
        )

        # Context-aware analysis
        path_features = self._analyze_segment(norm["path"], context="path")
        query_features = self._analyze_segment(norm["query"], context="query")
        body_features = self._analyze_segment(norm["body"], context="body")
        header_features = self._analyze_headers(norm["headers"])

        # Shellcode detection on BOTH raw and normalized text
        shellcode = self._detect_shellcode(
            norm, raw_text=f"{raw_path} {raw_query} {raw_body}"
        )
        polyglot = self._detect_polyglot(norm)
        repetition = self._analyze_repetition(
            f"{norm['path']} {norm['query']} {norm['body']}"
        )
        control_chars = self._count_control_chars(norm)
        length_score, length_details = self._length_anomaly(norm)
        baseline_score, baseline_details = self._baseline_deviation_score(
            method=method,
            path=norm["path"],
            headers=norm["headers"],
            query=norm["query"],
            body=norm["body"],
        )
        positive_reduction, positive_details = self._positive_recognition_reduction(
            norm, headers
        )

        scores = {
            "path_entropy": path_features["entropy_score"],
            "query_entropy": query_features["entropy_score"],
            "body_entropy": body_features["entropy_score"],
            "query_special": query_features["special_score"],
            "body_special": body_features["special_score"],
            "encoding_depth": norm["encoding_depth_score"],
            "ngram": max(
                path_features["ngram_score"],
                query_features["ngram_score"],
                body_features["ngram_score"],
            ),
            "control_chars": control_chars,
            "shellcode": shellcode["score"],
            "polyglot": polyglot["score"],
            "length": length_score,
            "repetition": repetition,
            "baseline_deviation": baseline_score,
        }

        details: List[Dict[str, Any]] = []
        details.extend(path_features["details"])
        details.extend(query_features["details"])
        details.extend(body_features["details"])
        details.extend(header_features["details"])
        details.extend(shellcode["details"])
        details.extend(polyglot["details"])
        details.extend(length_details)
        details.extend(baseline_details)
        details.extend(positive_details)

        final_score = self._weighted_final_score(scores, positive_reduction)
        action, reason = self._decision(scores, final_score)

        is_anomaly = action in ("challenge", "block")
        self._update_stats(scores, action)

        if self.config.adaptive_learning_enabled:
            if (trusted_for_learning and self.config.require_trusted_for_learning) or (
                not self.config.require_trusted_for_learning and action == "allow"
            ):
                self._learn_baseline(
                    method, norm["path"], norm["headers"], norm["query"], norm["body"]
                )

        return {
            "is_anomaly": is_anomaly,
            "action": action,
            "reason": reason,
            "score": round(final_score, 4),
            "scores": {k: round(v, 4) for k, v in scores.items()},
            "positive_reduction": round(positive_reduction, 4),
            "details": details,
            "normalized": {
                "path": norm["path"][:1000],
                "query": norm["query"][:1000],
                "body_preview": norm["body"][:1000],
                "encoding_depth": norm["encoding_depth"],
            },
        }

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return dict(self.stats)

    # =========================
    # Canonicalization
    # =========================

    def _canonicalize_request(
        self, path: str, query: str, body: str, headers: Dict[str, str]
    ) -> Dict[str, Any]:
        path_norm, path_depth, _ = self._iterative_decode(path, decode_plus=False)
        query_norm, query_depth, query_bytes = self._iterative_decode(
            query, decode_plus=True
        )
        body_norm, body_depth, body_bytes = self._iterative_decode(
            body, decode_plus=True
        )

        headers_norm = {}
        max_depth = max(path_depth, query_depth, body_depth)

        for k, v in headers.items():
            vv, depth, _ = self._iterative_decode(v, decode_plus=True)
            headers_norm[str(k).lower()] = vv
            if depth > max_depth:
                max_depth = depth

        return {
            "path": path_norm,
            "query": query_norm,
            "body": body_norm,
            "headers": headers_norm,
            "encoding_depth": max_depth,
            "encoding_depth_score": min(max_depth / 4.0, 1.0),
            "decoded_query_bytes": query_bytes,
            "decoded_body_bytes": body_bytes,
        }

    def _iterative_decode(
        self, text: str, decode_plus: bool = True
    ) -> Tuple[str, int, bytes]:
        if not text:
            return "", 0, b""

        current = text[: self.config.max_payload_chars]
        depth = 0

        for _ in range(self.config.max_decode_rounds):
            prev = current
            changed = False

            try:
                dec = (
                    urllib.parse.unquote_plus(current)
                    if decode_plus
                    else urllib.parse.unquote(current)
                )
                if dec != current:
                    current = dec
                    changed = True
            except Exception:
                pass

            if not changed:
                try:
                    dec = html.unescape(current)
                    if dec != current:
                        current = dec
                        changed = True
                except Exception:
                    pass

            if not changed:
                try:
                    dec = re.sub(
                        r"\\u([0-9a-fA-F]{4})",
                        lambda m: chr(int(m.group(1), 16)),
                        current,
                    )
                    if dec != current:
                        current = dec
                        changed = True
                except Exception:
                    pass

            if not changed:
                try:
                    dec = re.sub(
                        r"\\x([0-9a-fA-F]{2})",
                        lambda m: chr(int(m.group(1), 16)),
                        current,
                    )
                    if dec != current:
                        current = dec
                        changed = True
                except Exception:
                    pass

            if changed:
                depth += 1
            if not changed or current == prev:
                break

        return current, depth, self._extract_best_effort_bytes(text=current)

    def _extract_best_effort_bytes(self, text: str) -> bytes:
        if not text:
            return b""

        direct = text.encode("utf-8", errors="ignore")

        compact = re.sub(r"[^0-9a-fA-F]", "", text)
        if len(compact) >= 16 and len(compact) % 2 == 0:
            try:
                decoded = binascii.unhexlify(compact[: min(len(compact), 4096)])
                if decoded:
                    return decoded
            except Exception:
                pass

        stripped = text.strip()
        if (
            len(stripped) >= 24
            and len(stripped) <= self.config.max_base64_decode_len
            and self._b64ish_re.match(stripped)
        ):
            try:
                decoded = base64.b64decode(
                    stripped + "=" * (-len(stripped) % 4), validate=False
                )
                if decoded:
                    return decoded[:4096]
            except Exception:
                pass

        return direct[:4096]

    # =========================
    # Segment Analysis
    # =========================

    def _analyze_segment(self, text: str, context: str) -> Dict[str, Any]:
        details: List[Dict[str, Any]] = []

        entropy = self.calculate_entropy(text)
        entropy_score = self._entropy_score(entropy, text, context)
        if entropy_score > 0:
            details.append(
                {
                    "type": f"{context}-high-entropy",
                    "entropy": round(entropy, 3),
                    "description": f"{context} entropy {entropy:.2f} bits/char",
                }
            )

        special_density = self._special_char_density(text, context)
        special_score = self._special_density_score(special_density, context)
        if special_score > 0:
            details.append(
                {
                    "type": f"{context}-special-char-density",
                    "density": round(special_density, 3),
                    "description": f"{context} suspicious special-char density {special_density:.1%}",
                }
            )

        ngram_score = self._ngram_anomaly_score(text, context)
        if ngram_score > 0.35:
            details.append(
                {
                    "type": f"{context}-unusual-ngrams",
                    "score": round(ngram_score, 3),
                    "description": f"{context} contains unusual character sequences",
                }
            )
        else:
            ngram_score = 0.0

        return {
            "entropy_score": entropy_score,
            "special_score": special_score,
            "ngram_score": ngram_score,
            "details": details,
        }

    def _analyze_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        details = []
        for hk, hv in headers.items():
            if hk in ("authorization", "cookie", "set-cookie"):
                continue
            if len(hv) > self.config.max_header_value_analyzed:
                details.append(
                    {"type": "header-excessive-length", "header": hk, "length": len(hv)}
                )
            if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", hv):
                details.append({"type": "header-control-chars", "header": hk})
        return {"details": details}

    # =========================
    # Scoring Helpers
    # =========================

    def calculate_entropy(self, data: str) -> float:
        if not data:
            return 0.0
        counter = Counter(data)
        total = len(data)
        return -sum(
            (count / total) * math.log2(count / total) for count in counter.values()
        )

    def _entropy_score(self, text_entropy: float, text: str, context: str) -> float:
        if len(text) < 20:
            return 0.0
        threshold = {"path": 4.9, "query": 5.5, "body": 5.8}.get(context, 5.5)
        if self._looks_benign_high_entropy(text, context):
            threshold += 0.6
        if text_entropy <= threshold:
            return 0.0
        return min((text_entropy - threshold) / 2.2, 1.0)

    def _special_char_density(self, text: str, context: str) -> float:
        if not text:
            return 0.0
        allowed_json = set('{}[],:"')
        suspicious = sum(
            1
            for ch in text
            if ch in "<>'`|;$()%\\&=+!@#^*~"
            and not (context == "body" and ch in allowed_json)
        )
        return suspicious / max(len(text), 1)

    def _special_density_score(self, density: float, context: str) -> float:
        threshold = {"path": 0.10, "query": 0.18, "body": 0.22}.get(context, 0.18)
        if density <= threshold:
            return 0.0
        return min((density - threshold) / 0.30, 1.0)

    def _ngram_anomaly_score(self, text: str, context: str) -> float:
        if len(text) < 24:
            return 0.0
        text_l = text.lower()
        ngrams = [text_l[i : i + 2] for i in range(len(text_l) - 1)]
        if not ngrams:
            return 0.0
        unusual = sum(1 for ng in ngrams if ng not in self._normal_ngrams)
        ratio = unusual / len(ngrams)
        if context == "body" and self._json_structural_re.match(text.strip()):
            ratio *= 0.7
        return min(ratio, 1.0)

    def _count_control_chars(self, norm: Dict[str, Any]) -> float:
        text = f"{norm['path']} {norm['query']} {norm['body']}"
        count = sum(1 for c in text if ord(c) < 32 and c not in "\r\n\t")
        return min(count / 5.0, 1.0) if count > 0 else 0.0

    def _length_anomaly(
        self, norm: Dict[str, Any]
    ) -> Tuple[float, List[Dict[str, Any]]]:
        details = []
        score = 0.0
        q_len = len(norm["query"])
        b_len = len(norm["body"])
        if q_len > 1800:
            s = min((q_len - 1800) / 5000.0, 1.0)
            score = max(score, s)
            details.append({"type": "excessive-query-length", "length": q_len})
        if b_len > 120_000:
            s = min((b_len - 120_000) / 300_000.0, 1.0)
            score = max(score, s)
            details.append({"type": "excessive-body-length", "length": b_len})
        return score, details

    # =========================
    # Shellcode / Polyglot
    # =========================

    def _detect_shellcode(
        self, norm: Dict[str, Any], raw_text: str = ""
    ) -> Dict[str, Any]:
        score = 0.0
        details = []
        combined_text = f"{norm['path']} {norm['query']} {norm['body']}"
        candidate_bytes = b"".join(
            [
                norm.get("decoded_query_bytes", b"")[:2048],
                norm.get("decoded_body_bytes", b"")[:2048],
            ]
        )[:4096]

        # Check raw text for shellcode patterns (before canonicalization)
        if raw_text:
            text_hits = sum(
                1 for rx in self._shellcode_text_patterns if rx.search(raw_text)
            )
        else:
            text_hits = sum(
                1 for rx in self._shellcode_text_patterns if rx.search(combined_text)
            )

        byte_hits = sum(
            1
            for rx in self._shellcode_byte_patterns
            if candidate_bytes and rx.search(candidate_bytes)
        )

        # Also check for hex-encoded shellcode in raw text
        if raw_text:
            escaped_hex_count = len(re.findall(r"(?:\\x|%)[0-9a-fA-F]{2}", raw_text))
        else:
            escaped_hex_count = len(
                re.findall(r"(?:\\x|%)[0-9a-fA-F]{2}", combined_text)
            )
        if escaped_hex_count >= 8:
            score += min(escaped_hex_count / 24.0, 0.45)

        if text_hits:
            score += min(text_hits * 0.25, 0.5)
        if byte_hits:
            score += min(byte_hits * 0.35, 0.7)

        if candidate_bytes:
            non_printable = sum(
                1 for b in candidate_bytes if b < 32 and b not in (9, 10, 13)
            )
            ratio = non_printable / max(len(candidate_bytes), 1)
            if ratio > 0.20 and len(candidate_bytes) > 32:
                score += min((ratio - 0.20) * 1.5, 0.35)

        score = min(score, 1.0)
        if score > 0:
            details.append(
                {
                    "type": "shellcode-heuristic",
                    "score": round(score, 3),
                    "description": "Shellcode-like byte/text patterns detected",
                }
            )
        return {"score": score, "details": details}

    def _detect_polyglot(self, norm: Dict[str, Any]) -> Dict[str, Any]:
        text = f"{norm['path']} {norm['query']} {norm['body']}"
        family_hits = {}
        for family, patterns in self._family_patterns.items():
            hits = sum(1 for rx in patterns if rx.search(text))
            if hits:
                family_hits[family] = hits

        family_count = len(family_hits)
        score = 0.0
        details = []
        if family_count >= 2:
            score = min(
                0.35
                + (family_count - 2) * 0.2
                + sum(min(v, 2) for v in family_hits.values()) * 0.08,
                1.0,
            )
            details.append(
                {
                    "type": "polyglot-payload",
                    "families": list(family_hits.keys()),
                    "score": round(score, 3),
                    "description": "Payload mixes multiple attack families/contexts",
                }
            )
        return {"score": score, "details": details}

    # =========================
    # Repetition
    # =========================

    def _analyze_repetition(self, text: str) -> float:
        if len(text) < 60:
            return 0.0
        for chunk_size in (3, 5, 8, 12, 16):
            if len(text) < chunk_size * 5:
                continue
            chunks = [
                text[i : i + chunk_size]
                for i in range(0, len(text) - chunk_size + 1, chunk_size)
            ]
            if not chunks:
                continue
            mc = Counter(chunks).most_common(1)
            if mc and (mc[0][1] / len(chunks)) > 0.55:
                return min(mc[0][1] / len(chunks), 1.0)
        if len(text) > 120:
            mc = Counter(text).most_common(1)
            if mc and (mc[0][1] / len(text)) > 0.72:
                return 0.85
        return 0.0

    # =========================
    # Adaptive Baseline
    # =========================

    def _baseline_key(
        self, method: str, path: str, headers: Dict[str, str]
    ) -> Tuple[str, str, str]:
        content_type = headers.get("content-type", "").split(";")[0].strip().lower()
        if "json" in content_type:
            ct = "json"
        elif "xml" in content_type:
            ct = "xml"
        elif "x-www-form-urlencoded" in content_type:
            ct = "form"
        elif "multipart/" in content_type:
            ct = "multipart"
        else:
            ct = "other"
        bucket = re.sub(r"/[0-9]+", "/{id}", path)
        bucket = self._uuid_re.sub("{uuid}", bucket)
        bucket = re.sub(r"/[a-f0-9]{16,}", "/{hexid}", bucket, flags=re.I)
        return method, bucket[:120], ct

    def _baseline_deviation_score(
        self, method: str, path: str, headers: Dict[str, str], query: str, body: str
    ) -> Tuple[float, List[Dict[str, Any]]]:
        key = self._baseline_key(method, path, headers)
        baseline = self._baselines.get(key)
        details = []
        combined = f"{query} {body}".strip()
        if not baseline or baseline.samples < 25 or not combined:
            return 0.0, details

        entropy = self.calculate_entropy(combined)
        special = self._special_char_density(combined, "body")
        length = len(combined)

        entropy_dev = self._zscore(entropy, baseline.entropy_avg, baseline.entropy_var)
        special_dev = self._zscore(
            special, baseline.special_density_avg, baseline.special_density_var
        )
        length_dev = self._zscore(
            float(length), baseline.length_avg, baseline.length_var
        )

        weighted = max(
            0.0, (entropy_dev * 0.35 + special_dev * 0.35 + length_dev * 0.30) / 5.0
        )
        score = min(weighted, 1.0)
        if score > 0.25:
            details.append(
                {
                    "type": "baseline-deviation",
                    "score": round(score, 3),
                    "samples": baseline.samples,
                    "description": "Request deviates from endpoint baseline",
                }
            )
        return score if score > 0.25 else 0.0, details

    def _learn_baseline(
        self, method: str, path: str, headers: Dict[str, str], query: str, body: str
    ) -> None:
        combined = f"{query} {body}".strip()
        if not combined:
            return
        digest = hashlib.sha256(
            combined[:4096].encode("utf-8", errors="ignore")
        ).hexdigest()
        with self._lock:
            if digest in self._recent_trusted_hashes:
                return
            self._recent_trusted_hashes.append(digest)
            key = self._baseline_key(method, path, headers)
            entropy = self.calculate_entropy(combined)
            special = self._special_char_density(combined, "body")
            self._baselines[key].update(entropy, special, len(combined))
            self.stats["adaptive_learn_events"] += 1

    def _zscore(self, x: float, mean: float, var: float) -> float:
        std = math.sqrt(max(var, 1e-6))
        z = abs((x - mean) / std)
        return min(z / 3.0, 3.0)

    # =========================
    # Positive Recognizers
    # =========================

    def _positive_recognition_reduction(
        self, norm: Dict[str, Any], raw_headers: Dict[str, str]
    ) -> Tuple[float, List[Dict[str, Any]]]:
        reduction = 0.0
        details = []

        auth = (
            raw_headers.get("Authorization") or raw_headers.get("authorization") or ""
        ).strip()
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
            if self._jwt_re.match(token):
                reduction += 0.18
                details.append({"type": "benign-jwt-recognized"})

        body = norm["body"].strip()
        if body and self._json_structural_re.match(body):
            try:
                json.loads(body)
                reduction += 0.08
                details.append({"type": "valid-json-recognized"})
            except Exception:
                pass

        combined = f"{norm['path']} {norm['query']} {norm['body']}"
        if self._uuid_re.search(combined):
            reduction += 0.04
            details.append({"type": "uuid-recognized"})
        if self._sha_like_re.search(combined):
            reduction += 0.05
            details.append({"type": "hash-like-token-recognized"})

        if len(body) <= self.config.max_base64_decode_len and self._b64ish_re.match(
            body
        ):
            try:
                decoded = base64.b64decode(
                    body + "=" * (-len(body) % 4), validate=False
                )
                if decoded and all(
                    (32 <= b <= 126) or b in (9, 10, 13) for b in decoded[:128]
                ):
                    reduction += 0.08
                    details.append({"type": "benign-base64-recognized"})
            except Exception:
                pass

        return min(reduction, 0.30), details

    def _looks_benign_high_entropy(self, text: str, context: str) -> bool:
        t = text.strip()
        if not t:
            return False
        if self._jwt_re.match(t):
            return True
        if self._uuid_re.search(t):
            return True
        if self._sha_like_re.search(t):
            return True
        if context == "body" and self._json_structural_re.match(t):
            return True
        if len(t) <= self.config.max_base64_decode_len and self._b64ish_re.match(t):
            return True
        return False

    # =========================
    # Decision Logic
    # =========================

    def _weighted_final_score(
        self, scores: Dict[str, float], positive_reduction: float
    ) -> float:
        weights = {
            "path_entropy": 0.04,
            "query_entropy": 0.08,
            "body_entropy": 0.10,
            "query_special": 0.10,
            "body_special": 0.12,
            "encoding_depth": 0.12,
            "ngram": 0.08,
            "control_chars": 0.08,
            "shellcode": 0.16,
            "polyglot": 0.13,
            "length": 0.04,
            "repetition": 0.05,
            "baseline_deviation": 0.10,
        }
        total = sum(scores.get(k, 0.0) * w for k, w in weights.items())
        total -= positive_reduction
        return max(0.0, min(total, 1.0))

    def _decision(
        self, scores: Dict[str, float], final_score: float
    ) -> Tuple[str, Optional[str]]:
        if scores["shellcode"] >= 0.30:
            return "block", "shellcode-critical"
        if scores["polyglot"] >= 0.72 and scores["encoding_depth"] >= 0.25:
            return "block", "polyglot-encoded-critical"
        if (
            scores["body_entropy"] >= 0.55
            and scores["control_chars"] >= 0.20
            and scores["ngram"] >= 0.45
        ):
            return "block", "binary-obfuscated-payload"

        severity = (
            scores["shellcode"] * 3.0
            + scores["polyglot"] * 2.5
            + scores["encoding_depth"] * 1.8
            + max(scores["query_entropy"], scores["body_entropy"]) * 1.7
            + max(scores["query_special"], scores["body_special"]) * 1.5
            + scores["ngram"] * 1.0
            + scores["control_chars"] * 1.0
            + scores["baseline_deviation"] * 1.3
            + scores["repetition"] * 0.6
            + scores["length"] * 0.4
        )

        if final_score >= self.config.anomaly_threshold or severity >= 3.6:
            return "block", "zero-day-anomaly"
        if final_score >= self.config.challenge_threshold or severity >= 2.5:
            return "challenge", "suspicious-anomaly"
        if final_score >= self.config.log_threshold or severity >= 1.5:
            return "log", "anomaly-observed"
        return "allow", None

    # =========================
    # Internal Utilities
    # =========================

    def _clip_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        clipped = {}
        for k, v in headers.items():
            clipped[str(k)[:128]] = str(v)[: self.config.max_header_value_analyzed]
        return clipped

    def _build_normal_ngrams(self) -> set:
        base = """
        the quick brown fox jumps over the lazy dog
        GET POST PUT DELETE PATCH OPTIONS HEAD HTTP/1.1 HTTP/2
        host user-agent accept application/json text/html content-type authorization bearer
        /api /v1 /v2 /users /login /search /health /status /items /orders /profile
        true false null name value query page size sort filter update create delete
        {"key":"value"} [1,2,3] id email token session cookie content-length
        bonjour adresse chantier production dashboard conducteur facture client employe
        """
        s = re.sub(r"\s+", " ", base.lower())
        out = set()
        for n in (2, 3):
            for i in range(len(s) - n + 1):
                out.add(s[i : i + n])
        return out

    def _update_stats(self, scores: Dict[str, float], action: str) -> None:
        with self._lock:
            self.stats["total_analyzed"] += 1
            if action in ("challenge", "block"):
                self.stats["anomalies_detected"] += 1
            if action == "log":
                self.stats["logged"] += 1
            elif action == "challenge":
                self.stats["challenged"] += 1
            elif action == "block":
                self.stats["blocked"] += 1
            if (
                max(
                    scores.get("path_entropy", 0),
                    scores.get("query_entropy", 0),
                    scores.get("body_entropy", 0),
                )
                > 0
            ):
                self.stats["high_entropy_payloads"] += 1
            if scores.get("shellcode", 0) > 0:
                self.stats["shellcode_detected"] += 1
            if scores.get("polyglot", 0) > 0:
                self.stats["polyglot_detected"] += 1


# =========================
# Singleton API
# =========================

_detector: Optional[AdaptiveZeroDayDetector] = None


def get_detector() -> AdaptiveZeroDayDetector:
    global _detector
    if _detector is None:
        _detector = AdaptiveZeroDayDetector()
    return _detector


def analyze_payload(
    path: str,
    body: str = "",
    headers: Optional[Dict[str, str]] = None,
    query_string: str = "",
    method: str = "GET",
    trusted_for_learning: bool = False,
) -> Dict[str, Any]:
    return get_detector().analyze_payload(
        path=path,
        body=body,
        headers=headers,
        query_string=query_string,
        method=method,
        trusted_for_learning=trusted_for_learning,
    )
