"""
BeeWAF Security Policy Manager — F5 BIG-IP ASM Compatible
==========================================================

Mirrors F5 ASM architecture:
- SecurityPolicy: top-level container (blocking/transparent/learning modes)
- AttackSignature: individual rule with staging/enabled/disabled
- SignatureSet: grouped signatures with shared enforcement mode
- PolicyException: granular scope (URL/parameter/header/cookie/IP/global)
- Violation: detected event with feedback + confidence scoring
- BlockingSettings: per-violation-type alarm/block/learn flags
- TrafficLearning: auto-learn URLs/parameters/headers from live traffic
- PolicyBuilder: auto-suggest exceptions and staging from observed patterns
- TrustedIPs / DisallowedIPs: IP-based access control
- PolicyImport/Export: full configuration backup/restore with versioning
- EnforcementReadiness: policy readiness score before going live
"""

import json
import os
import re
import time
import uuid
import hashlib
import threading
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple, Set
from collections import defaultdict
from dataclasses import dataclass, field, asdict

log = logging.getLogger("beewaf.policy_manager")

# FIX CRITIQUE v8.1: Use persistent storage instead of /tmp
# /tmp is cleared on pod restart in Kubernetes — all FP exceptions, violations,
# and trusted IPs would be lost. Use /app/data/policy (backed by PVC in K8s)
# or fall back to /tmp only for local dev.
def _get_data_dir() -> str:
    env_dir = os.environ.get("BEEWAF_DATA_DIR", "")
    if env_dir:
        return env_dir
    # In K8s, /app/data is backed by PersistentVolumeClaim
    if os.path.isdir("/app/data"):
        return "/app/data/policy"
    # Fallback for local development
    return "/tmp/beewaf_policy"

DATA_DIR = _get_data_dir()
POLICY_FILE = os.path.join(DATA_DIR, "security_policy.json")

# ============================================================================
# ENUMS / CONSTANTS
# ============================================================================

ENFORCEMENT_BLOCKING = "blocking"
ENFORCEMENT_TRANSPARENT = "transparent"
ENFORCEMENT_LEARNING = "learning"

SIGNATURE_ENABLED = "enabled"
SIGNATURE_STAGING = "staging"
SIGNATURE_DISABLED = "disabled"

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

FEEDBACK_UNDECIDED = "undecided"
FEEDBACK_FP = "false_positive"
FEEDBACK_ATTACK = "confirmed_attack"

SCOPE_GLOBAL = "global"
SCOPE_URL = "url"
SCOPE_URL_WILDCARD = "url_wildcard"
SCOPE_PARAMETER = "parameter"
SCOPE_HEADER = "header"
SCOPE_COOKIE = "cookie"
SCOPE_IP = "ip"
SCOPE_METHOD = "method"

# FIX v8.26: Safe signature categories for auto-generated exceptions.
# Only these benign/decorative categories can be bypassed by learned/auto exceptions.
# Severe categories (SQLi, XSS, RCE, etc.) are NEVER bypassed automatically.
SAFE_AUTO_SIGNATURE_FILTER = [
    "regex-date-format",
    "regex-email-pattern",
    "regex-hex-color",
    "regex-uuid",
    "regex-base64",
    "regex-json-string",
    "regex-css-color",
    "regex-positive-integer",
    "regex-float-number",
    "regex-url-path",
    "regex-idor_access",
    "regex-BUSINESS_LOGIC_V5",
    "regex-BUSINESS_LOGIC",
    "regex-hpp_mega",
    "regex-business_logic",
    "regex-business_logic_v5",
    "regex-secrets_detection",
    "regex-session_auth_mega",
    "regex-db_protocol_attacks",
    "regex-regex_attacks",
    "regex-inject_misc",
]

VIOLATION_TYPES = [
    "sqli",
    "xss",
    "rce",
    "lfi",
    "rfi",
    "ssrf",
    "xxe",
    "ssti",
    "deserialization",
    "nosql_injection",
    "session_hijacking",
    "brute_force",
    "path_traversal",
    "info_disclosure",
    "command_injection",
    "ldap_injection",
    "header_injection",
    "log_injection",
    "cve_exploit",
    "encoding_evasion",
    "protocol_violation",
    "bot_traffic",
    "ddos",
    "api_abuse",
    "data_leak",
    "other",
]


# ============================================================================
# DATA MODELS
# ============================================================================


@dataclass
class BlockingSetting:
    violation_type: str = ""
    alarm: bool = True
    block: bool = True
    learn: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AttackSignature:
    signature_id: str = ""
    name: str = ""
    category: str = ""
    severity: str = SEVERITY_MEDIUM
    mode: str = SIGNATURE_ENABLED
    staging_started_at: Optional[float] = None
    staging_duration_days: int = 7
    auto_promote_fp_threshold: float = 0.05
    hit_count: int = 0
    false_positive_count: int = 0
    true_positive_count: int = 0
    last_hit_at: Optional[float] = None
    first_hit_at: Optional[float] = None
    activated_at: Optional[float] = None
    description: str = ""
    references: str = ""
    accuracy: float = 0.0
    enabled_at: Optional[float] = None
    disabled_at: Optional[float] = None

    def __post_init__(self):
        if not self.signature_id:
            self.signature_id = uuid.uuid4().hex[:12]

    @property
    def fp_rate(self) -> float:
        if self.hit_count == 0:
            return 0.0
        return min(self.false_positive_count / self.hit_count, 1.0)

    @property
    def confidence(self) -> float:
        """Confidence = tp / (tp + fp). Returns 0.0 if no feedback exists yet
        (not 0.5 which is misleading — it suggested "neutral confidence" even
        when no user feedback had been collected). UI should treat 0.0 with
        tp+fp=0 as "no data" rather than "0% confidence in attack detection".
        """
        tp = self.true_positive_count
        fp = self.false_positive_count
        total = tp + fp
        if total == 0:
            return 0.0
        return tp / total

    def should_auto_promote(self) -> bool:
        if self.mode != SIGNATURE_STAGING:
            return False
        if not self.staging_started_at:
            return False
        elapsed = (time.time() - self.staging_started_at) / 86400
        if elapsed < self.staging_duration_days:
            return False
        if self.hit_count < 10:
            return True
        return self.fp_rate <= self.auto_promote_fp_threshold

    def should_auto_disable(self) -> bool:
        if self.mode != SIGNATURE_STAGING:
            return False
        return self.hit_count >= 20 and self.fp_rate > 0.5


@dataclass
class SignatureSet:
    set_id: str = ""
    name: str = ""
    description: str = ""
    category: str = ""
    signature_ids: List[str] = field(default_factory=list)
    enforcement_mode: str = SIGNATURE_ENABLED
    default_staging_days: int = 7
    auto_update: bool = True
    created_at: float = 0.0
    updated_at: float = 0.0

    def __post_init__(self):
        if not self.set_id:
            self.set_id = uuid.uuid4().hex[:12]
        if not self.created_at:
            self.created_at = time.time()
        self.updated_at = time.time()


@dataclass
class PolicyException:
    exception_id: str = ""
    name: str = ""
    description: str = ""
    scope_type: str = SCOPE_URL
    scope_value: str = ""
    scope_method: str = ""
    signature_filter: List[str] = field(default_factory=list)
    violation_type_filter: List[str] = field(default_factory=list)
    created_by: str = "system"
    created_at: float = 0.0
    expires_at: Optional[float] = None
    status: str = "pending"
    approved_by: Optional[str] = None
    approved_at: Optional[float] = None
    hit_count: int = 0
    last_hit_at: Optional[float] = None
    source: str = "manual"
    policy_builder_suggestion: bool = False
    learning_score: float = 0.0

    def __post_init__(self):
        if not self.exception_id:
            self.exception_id = uuid.uuid4().hex[:12]
        if not self.created_at:
            self.created_at = time.time()

    def is_active(self) -> bool:
        if self.status != "approved":
            return False
        if self.expires_at and time.time() > self.expires_at:
            return False
        return True

    def matches(
        self,
        reason: str,
        url: str,
        client_ip: str,
        body: str = "",
        headers: dict = None,
        method: str = "GET",
    ) -> bool:
        if not self.is_active():
            return False
        # FIX v8.26: empty signature_filter must NOT bypass all rules.
        # If the list is empty, no signatures are whitelisted → exception does not match.
        # Only exceptions with an explicit non-empty filter can bypass specific rules.
        if not self.signature_filter or reason not in self.signature_filter:
            return False
        if self.violation_type_filter:
            matched_vt = False
            for vt in self.violation_type_filter:
                if vt in reason.lower():
                    matched_vt = True
                    break
            if not matched_vt:
                return False
        if self.scope_method and self.scope_method != method:
            return False
        path = url.split("?")[0] if url else ""
        if self.scope_type == SCOPE_IP:
            return self.scope_value == client_ip
        if self.scope_type == SCOPE_URL:
            return path == self.scope_value or path.startswith(self.scope_value + "/")
        if self.scope_type == SCOPE_URL_WILDCARD:
            # FIX MOYEN v8.1: Use re.escape() to safely handle special regex characters
            # in scope_value (e.g., "/api/users/[id]" should match literally, not as char class)
            pattern = re.escape(self.scope_value).replace(r"\*", ".*")
            return bool(re.match("^" + pattern + "$", path))
        if self.scope_type == SCOPE_PARAMETER:
            combined = f"{url} {body}"
            return self.scope_value in combined
        if self.scope_type == SCOPE_HEADER:
            if headers:
                hname = self.scope_value.split(":")[0].strip()
                return hname.lower() in {k.lower() for k in headers.keys()}
            return False
        if self.scope_type == SCOPE_COOKIE:
            if headers:
                cookie_hdr = headers.get("cookie", headers.get("Cookie", ""))
                return self.scope_value in cookie_hdr
            return False
        if self.scope_type == SCOPE_METHOD:
            return method == self.scope_value
        if self.scope_type == SCOPE_GLOBAL:
            return True
        return False


@dataclass
class Violation:
    violation_id: str = ""
    timestamp: float = 0.0
    client_ip: str = ""
    method: str = ""
    url: str = ""
    reason: str = ""
    violation_type: str = ""
    severity: str = SEVERITY_MEDIUM
    confidence: float = 0.0
    body_preview: str = ""
    request_headers: dict = field(default_factory=dict)
    response_action: str = "blocked"
    feedback: str = FEEDBACK_UNDECIDED
    feedback_by: Optional[str] = None
    feedback_at: Optional[float] = None
    feedback_notes: str = ""
    session_id: str = ""
    request_id: str = ""
    is_false_positive: bool = False
    unit_id: str = ""

    def __post_init__(self):
        if not self.violation_id:
            self.violation_id = uuid.uuid4().hex[:12]
        if not self.timestamp:
            self.timestamp = time.time()
        if not self.request_id:
            self.request_id = uuid.uuid4().hex[:8]


@dataclass
class LearnedEntity:
    entity_type: str = ""
    entity_value: str = ""
    hit_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    is_stable: bool = False
    suggestion_type: str = ""
    suggestion_value: str = ""
    confidence: float = 0.0
    accepted: bool = False

    @property
    def stability_days(self) -> int:
        if not self.first_seen:
            return 0
        return int((time.time() - self.first_seen) / 86400)


@dataclass
class TrustedIP:
    ip_address: str = ""
    description: str = ""
    added_by: str = "system"
    added_at: float = 0.0
    expires_at: Optional[float] = None
    hit_count: int = 0

    def __post_init__(self):
        if not self.added_at:
            self.added_at = time.time()

    def is_active(self) -> bool:
        if self.expires_at and time.time() > self.expires_at:
            return False
        return True


@dataclass
class DisallowedIP:
    ip_address: str = ""
    description: str = ""
    added_by: str = "system"
    added_at: float = 0.0
    expires_at: Optional[float] = None
    block_count: int = 0

    def __post_init__(self):
        if not self.added_at:
            self.added_at = time.time()

    def is_active(self) -> bool:
        if self.expires_at and time.time() > self.expires_at:
            return False
        return True


@dataclass
class PolicyVersion:
    version: str = ""
    timestamp: float = 0.0
    description: str = ""
    snapshot: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


@dataclass
class AutoTuningConfig:
    enabled: bool = True
    target_fp_rate: float = 0.02
    min_samples: int = 50
    adjustment_cooldown_hours: int = 24
    max_threshold_adjustment: float = 0.1


@dataclass
class AutoTuningAdjustment:
    timestamp: float = 0.0
    reason: str = ""
    old_value: float = 0.0
    new_value: float = 0.0
    trigger: str = ""


# ============================================================================
# SECURITY POLICY — Top-Level Container (F5 ASM Style)
# ============================================================================


@dataclass
class SecurityPolicy:
    policy_id: str = ""
    name: str = "Default Policy"
    description: str = ""
    enforcement_mode: str = ENFORCEMENT_BLOCKING
    created_at: float = 0.0
    updated_at: float = 0.0
    is_active: bool = True

    signatures: Dict[str, AttackSignature] = field(default_factory=dict)
    signature_sets: Dict[str, SignatureSet] = field(default_factory=dict)
    exceptions: Dict[str, PolicyException] = field(default_factory=dict)
    blocking_settings: Dict[str, BlockingSetting] = field(default_factory=dict)
    trusted_ips: Dict[str, TrustedIP] = field(default_factory=dict)
    disallowed_ips: Dict[str, DisallowedIP] = field(default_factory=dict)

    def __post_init__(self):
        if not self.policy_id:
            self.policy_id = uuid.uuid4().hex[:12]
        if not self.created_at:
            self.created_at = time.time()
        self.updated_at = time.time()
        if not self.blocking_settings:
            for vt in VIOLATION_TYPES:
                self.blocking_settings[vt] = BlockingSetting(
                    violation_type=vt,
                    alarm=True,
                    block=True,
                    learn=False,
                )

    @property
    def enforcement_readiness(self) -> float:
        total = len(self.signatures)
        if total == 0:
            return 100.0
        staged = sum(1 for s in self.signatures.values() if s.mode == SIGNATURE_STAGING)
        disabled = sum(
            1 for s in self.signatures.values() if s.mode == SIGNATURE_DISABLED
        )
        active = total - staged - disabled
        if active == 0:
            return 0.0
        high_fp = sum(
            1
            for s in self.signatures.values()
            if s.mode == SIGNATURE_ENABLED and s.fp_rate > 0.2 and s.hit_count >= 10
        )
        readiness = max(
            0.0, 100.0 - (staged / total * 30) - (high_fp / max(active, 1) * 50)
        )
        return round(min(readiness, 100.0), 1)

    @property
    def total_signatures(self) -> int:
        return len(self.signatures)

    @property
    def active_signatures(self) -> int:
        return sum(1 for s in self.signatures.values() if s.mode == SIGNATURE_ENABLED)

    @property
    def staging_signatures(self) -> int:
        return sum(1 for s in self.signatures.values() if s.mode == SIGNATURE_STAGING)

    @property
    def disabled_signatures(self) -> int:
        return sum(1 for s in self.signatures.values() if s.mode == SIGNATURE_DISABLED)

    @property
    def active_exceptions(self) -> int:
        return sum(1 for e in self.exceptions.values() if e.is_active())

    @property
    def pending_exceptions(self) -> int:
        return sum(1 for e in self.exceptions.values() if e.status == "pending")

    @property
    def trusted_ip_count(self) -> int:
        return sum(1 for ip in self.trusted_ips.values() if ip.is_active())


# ============================================================================
# POLICY MANAGER ENGINE (F5 ASM Style)
# ============================================================================


class PolicyManager:
    def __init__(self):
        self._lock = threading.RLock()  # FIX MOYEN v8.1: Use RLock for reentrant locking (get_policy_summary calls within locked sections)
        self.policy = SecurityPolicy()
        self.violations: List[Violation] = []
        self.learned_entities: Dict[str, LearnedEntity] = {}
        self.auto_tuning_config = AutoTuningConfig()
        self.auto_tuning_history: List[AutoTuningAdjustment] = []
        self.ml_threshold_overrides: Dict[str, float] = {}
        self.versions: List[PolicyVersion] = []
        self._last_save = 0.0
        self._save_interval = 30.0
        self._max_violations = 10000
        self._learning_window = 86400 * 7
        os.makedirs(DATA_DIR, exist_ok=True)
        self._load()

    # ================================================================
    # SECURITY POLICY MANAGEMENT
    # ================================================================

    def get_policy_summary(self) -> dict:
        # FIX MOYEN v8.1: Acquire lock internally for thread safety
        # Previously relied on callers holding the lock — error-prone
        with self._lock:
            p = self.policy
            return {
                "policy_id": p.policy_id,
                "name": p.name,
                "enforcement_mode": p.enforcement_mode,
                "enforcement_readiness": p.enforcement_readiness,
                "total_signatures": p.total_signatures,
                "active_signatures": p.active_signatures,
                "staging_signatures": p.staging_signatures,
                "disabled_signatures": p.disabled_signatures,
                "active_exceptions": p.active_exceptions,
                "pending_exceptions": p.pending_exceptions,
                "trusted_ip_count": p.trusted_ip_count,
                "disallowed_ip_count": len(p.disallowed_ips),
                "created_at": p.created_at,
                "updated_at": p.updated_at,
            }

    def set_enforcement_mode(self, mode: str) -> dict:
        if mode not in (
            ENFORCEMENT_BLOCKING,
            ENFORCEMENT_TRANSPARENT,
            ENFORCEMENT_LEARNING,
        ):
            return {"error": f"Invalid mode: {mode}"}
        with self._lock:
            self.policy.enforcement_mode = mode
            self.policy.updated_at = time.time()
        log.info(f"Policy enforcement mode changed to: {mode}")
        self._schedule_save()
        return {"ok": True, "enforcement_mode": mode}

    # ================================================================
    # ATTACK SIGNATURES (F5 ASM Style)
    # ================================================================

    def register_signature(
        self,
        signature_id: str,
        name: str,
        category: str = "",
        severity: str = SEVERITY_MEDIUM,
        mode: str = SIGNATURE_ENABLED,
        staging_duration_days: int = 7,
        description: str = "",
        references: str = "",
    ) -> AttackSignature:
        with self._lock:
            existing = self.policy.signatures.get(signature_id)
            if existing:
                existing.name = name or existing.name
                existing.category = category or existing.category
                existing.severity = severity or existing.severity
                existing.description = description or existing.description
                existing.references = references or existing.references
                self._schedule_save()
                return existing
            sig = AttackSignature(
                signature_id=signature_id,
                name=name,
                category=category,
                severity=severity,
                mode=mode,
                staging_duration_days=staging_duration_days,
                description=description,
                references=references,
            )
            if mode == SIGNATURE_STAGING:
                sig.staging_started_at = time.time()
            elif mode == SIGNATURE_ENABLED:
                sig.enabled_at = time.time()
            self.policy.signatures[signature_id] = sig
            self.policy.updated_at = time.time()
        log.info(f"Signature registered: {signature_id} name={name} mode={mode}")
        self._schedule_save()
        return sig

    def set_signature_mode(
        self, signature_id: str, mode: str
    ) -> Optional[AttackSignature]:
        with self._lock:
            sig = self.policy.signatures.get(signature_id)
            if not sig:
                sig = AttackSignature(
                    signature_id=signature_id, name=signature_id, mode=mode
                )
                self.policy.signatures[signature_id] = sig
            sig.mode = mode
            if mode == SIGNATURE_STAGING:
                sig.staging_started_at = time.time()
            elif mode == SIGNATURE_ENABLED:
                sig.enabled_at = time.time()
                sig.activated_at = time.time()
            elif mode == SIGNATURE_DISABLED:
                sig.disabled_at = time.time()
            self.policy.updated_at = time.time()
        self._schedule_save()
        return sig

    def record_signature_hit(
        self, signature_id: str, client_ip: str = "", url: str = "", method: str = "GET"
    ):
        with self._lock:
            sig = self.policy.signatures.get(signature_id)
            if not sig:
                sig = AttackSignature(
                    signature_id=signature_id,
                    name=signature_id,
                    category=self._infer_category(signature_id),
                )
                self.policy.signatures[signature_id] = sig
            sig.hit_count += 1
            sig.last_hit_at = time.time()
            if not sig.first_hit_at:
                sig.first_hit_at = time.time()

    def is_signature_staging(self, signature_id: str) -> bool:
        with self._lock:
            sig = self.policy.signatures.get(signature_id)
            return sig is not None and sig.mode == SIGNATURE_STAGING

    def is_signature_enabled(self, signature_id: str) -> bool:
        with self._lock:
            sig = self.policy.signatures.get(signature_id)
            if not sig:
                return True
            return sig.mode == SIGNATURE_ENABLED

    def check_auto_promote(self) -> List[str]:
        promoted = []
        with self._lock:
            for sig_id, sig in list(self.policy.signatures.items()):
                if sig.should_auto_promote():
                    sig.mode = SIGNATURE_ENABLED
                    sig.activated_at = time.time()
                    promoted.append(sig_id)
                    log.info(
                        f"Auto-promoted signature: {sig_id} (fp_rate={sig.fp_rate:.3f})"
                    )
                elif sig.should_auto_disable():
                    sig.mode = SIGNATURE_DISABLED
                    sig.disabled_at = time.time()
                    promoted.append(sig_id)
                    log.warning(
                        f"Auto-disabled high-FP signature: {sig_id} (fp_rate={sig.fp_rate:.3f})"
                    )
        if promoted:
            self._schedule_save()
        return promoted

    def list_signatures(
        self,
        mode: Optional[str] = None,
        category: Optional[str] = None,
        sort_by: str = "hit_count",
        limit: int = 100,
    ) -> List[dict]:
        with self._lock:
            result = []
            for sig in self.policy.signatures.values():
                if mode and sig.mode != mode:
                    continue
                if category and sig.category != category:
                    continue
                d = asdict(sig)
                d["fp_rate"] = sig.fp_rate
                d["confidence"] = sig.confidence
                d["should_auto_promote"] = sig.should_auto_promote()
                result.append(d)
            result.sort(key=lambda x: x.get(sort_by, 0), reverse=True)
            return result[:limit]

    # ================================================================
    # SIGNATURE SETS
    # ================================================================

    def create_signature_set(
        self,
        name: str,
        category: str = "",
        signature_ids: List[str] = None,
        enforcement_mode: str = SIGNATURE_ENABLED,
        description: str = "",
    ) -> SignatureSet:
        ss = SignatureSet(
            name=name,
            category=category,
            signature_ids=signature_ids or [],
            enforcement_mode=enforcement_mode,
            description=description,
        )
        with self._lock:
            self.policy.signature_sets[ss.set_id] = ss
            for sid in ss.signature_ids:
                sig = self.policy.signatures.get(sid)
                if sig:
                    sig.mode = enforcement_mode
            self.policy.updated_at = time.time()
        log.info(
            f"Signature set created: {ss.set_id} '{name}' with {len(ss.signature_ids)} signatures"
        )
        self._schedule_save()
        return ss

    def list_signature_sets(self) -> List[dict]:
        with self._lock:
            result = []
            for ss in self.policy.signature_sets.values():
                d = asdict(ss)
                active = sum(
                    1
                    for sid in ss.signature_ids
                    if self.policy.signatures.get(sid, None)
                    and self.policy.signatures[sid].mode == SIGNATURE_ENABLED
                )
                d["active_count"] = active
                d["total_count"] = len(ss.signature_ids)
                result.append(d)
            return result

    # ================================================================
    # POLICY EXCEPTIONS (F5 ASM Exception Builder)
    # ================================================================

    def create_exception(
        self,
        name: str,
        scope_type: str,
        scope_value: str,
        scope_method: str = "",
        signature_filter: List[str] = None,
        violation_type_filter: List[str] = None,
        description: str = "",
        created_by: str = "admin",
        expires_at: Optional[float] = None,
        auto_approve: bool = False,
        source: str = "manual",
        learning_score: float = 0.0,
    ) -> PolicyException:
        exc = PolicyException(
            name=name,
            description=description,
            scope_type=scope_type,
            scope_value=scope_value,
            scope_method=scope_method,
            signature_filter=signature_filter or [],
            violation_type_filter=violation_type_filter or [],
            created_by=created_by,
            expires_at=expires_at,
            status="approved" if auto_approve else "pending",
            source=source,
            learning_score=learning_score,
        )
        with self._lock:
            self.policy.exceptions[exc.exception_id] = exc
            self.policy.updated_at = time.time()
        log.info(
            f"Exception created: {exc.exception_id} '{name}' scope={scope_type}:{scope_value}"
        )
        self._schedule_save()
        return exc

    def approve_exception(
        self, exc_id: str, approved_by: str = "admin"
    ) -> Optional[PolicyException]:
        with self._lock:
            exc = self.policy.exceptions.get(exc_id)
            if not exc:
                return None
            exc.status = "approved"
            exc.approved_by = approved_by
            exc.approved_at = time.time()
            self.policy.updated_at = time.time()
        log.info(f"Exception approved: {exc_id} by {approved_by}")
        self._schedule_save()
        return exc

    def reject_exception(self, exc_id: str) -> Optional[PolicyException]:
        with self._lock:
            exc = self.policy.exceptions.get(exc_id)
            if not exc:
                return None
            exc.status = "rejected"
            self.policy.updated_at = time.time()
        self._schedule_save()
        return exc

    def delete_exception(self, exc_id: str) -> bool:
        with self._lock:
            if exc_id in self.policy.exceptions:
                del self.policy.exceptions[exc_id]
                self.policy.updated_at = time.time()
                self._schedule_save()
                return True
        return False

    def check_exception(
        self,
        reason: str,
        url: str,
        client_ip: str,
        body: str = "",
        headers: dict = None,
        method: str = "GET",
    ) -> Optional[PolicyException]:
        with self._lock:
            for exc in self.policy.exceptions.values():
                if exc.matches(reason, url, client_ip, body, headers, method):
                    exc.hit_count += 1
                    exc.last_hit_at = time.time()
                    return exc
        return None

    def record_path_hits(self, url: str) -> int:
        """Increment hit_count on every policy exception whose scope matches the URL path.
        Unlike check_exception(), this is called for ALL inbound requests (not just blocked
        ones) so the Exceptions UI tab reflects real traffic on auto-discovered routes.
        Returns the number of exceptions whose counter was incremented.
        Safe to call on every request (parses path once, scope_value is a fixed string).
        """
        if not url:
            return 0
        clean_path = url.split("?")[0].rstrip("/") or "/"
        now = time.time()
        bumped = 0
        with self._lock:
            for exc in self.policy.exceptions.values():
                # Only url_wildcard scopes (auto-discovered route exceptions)
                if exc.scope_type != "url_wildcard":
                    continue
                sv = exc.scope_value or ""
                if sv.endswith("*"):
                    prefix = sv[:-1].rstrip("/")
                    if not prefix:
                        continue
                    if clean_path == prefix or clean_path.startswith(prefix + "/") or clean_path.startswith(prefix + "?"):
                        exc.hit_count += 1
                        exc.last_hit_at = now
                        bumped += 1
                elif sv:
                    if clean_path == sv.rstrip("/"):
                        exc.hit_count += 1
                        exc.last_hit_at = now
                        bumped += 1
        return bumped

    def list_exceptions(
        self, status: Optional[str] = None, scope_type: Optional[str] = None
    ) -> List[dict]:
        with self._lock:
            result = []
            for exc in self.policy.exceptions.values():
                if status and exc.status != status:
                    continue
                if scope_type and exc.scope_type != scope_type:
                    continue
                d = asdict(exc)
                d["is_active"] = exc.is_active()
                d["expires_in"] = (
                    max(0, exc.expires_at - time.time()) if exc.expires_at else None
                )
                result.append(d)
            return result

    # ================================================================
    # BLOCKING SETTINGS (F5 ASM Per-Violation Configuration)
    # ================================================================

    def get_blocking_settings(self) -> List[dict]:
        with self._lock:
            return [bs.to_dict() for bs in self.policy.blocking_settings.values()]

    def set_blocking_setting(
        self,
        violation_type: str,
        alarm: bool = True,
        block: bool = True,
        learn: bool = False,
    ) -> dict:
        with self._lock:
            self.policy.blocking_settings[violation_type] = BlockingSetting(
                violation_type=violation_type,
                alarm=alarm,
                block=block,
                learn=learn,
            )
            self.policy.updated_at = time.time()
        self._schedule_save()
        return {"ok": True}

    def should_block(self, reason: str) -> bool:
        vt = self._infer_violation_type(reason)
        with self._lock:
            bs = self.policy.blocking_settings.get(vt)
            if not bs:
                return True
            if self.policy.enforcement_mode == ENFORCEMENT_TRANSPARENT:
                return False
            if self.policy.enforcement_mode == ENFORCEMENT_LEARNING:
                return False
            return bs.block

    def should_alarm(self, reason: str) -> bool:
        vt = self._infer_violation_type(reason)
        with self._lock:
            bs = self.policy.blocking_settings.get(vt)
            return bs.alarm if bs else True

    def should_learn(self, reason: str) -> bool:
        vt = self._infer_violation_type(reason)
        with self._lock:
            bs = self.policy.blocking_settings.get(vt)
            return bs.learn if bs else False

    # ================================================================
    # VIOLATIONS (F5 ASM Violation Browser)
    # ================================================================

    def record_violation(
        self,
        reason: str,
        client_ip: str,
        method: str,
        url: str,
        body_preview: str = "",
        severity: str = SEVERITY_MEDIUM,
        confidence: float = 0.0,
        response_action: str = "blocked",
        request_headers: dict = None,
    ) -> Violation:
        v = Violation(
            client_ip=client_ip,
            method=method,
            url=url,
            reason=reason,
            violation_type=self._infer_violation_type(reason),
            severity=severity,
            confidence=confidence,
            body_preview=body_preview[:500],
            response_action=response_action,
            request_headers=request_headers or {},
        )
        with self._lock:
            self.violations.append(v)
            if len(self.violations) > self._max_violations:
                self.violations = self.violations[-self._max_violations // 2 :]
        self.record_signature_hit(reason, client_ip, url, method)
        self._learn_from_traffic(url, method, request_headers)
        return v

    def submit_feedback(
        self,
        violation_id: str,
        feedback: str,
        feedback_by: str = "admin",
        notes: str = "",
    ) -> Optional[Violation]:
        target = None
        with self._lock:
            for v in self.violations:
                if v.violation_id == violation_id:
                    v.feedback = feedback
                    v.feedback_by = feedback_by
                    v.feedback_at = time.time()
                    v.feedback_notes = notes
                    if feedback == FEEDBACK_FP:
                        v.is_false_positive = True
                        sig = self.policy.signatures.get(v.reason)
                        if sig:
                            sig.false_positive_count += 1
                    elif feedback == FEEDBACK_ATTACK:
                        sig = self.policy.signatures.get(v.reason)
                        if sig:
                            sig.true_positive_count += 1
                    self.policy.updated_at = time.time()
                    target = v
                    break
            if target is None:
                return None
            self._schedule_save()
        # v8.2: Auto feedback-loop — add path to allowlist immediately on FP
        if feedback == FEEDBACK_FP:
            try:
                from waf import auto_allowlist
                auto_allowlist.get_engine().add_path_for_violation(asdict(target))
            except Exception as e:
                log.warning(f"Auto-allowlist on FP feedback failed: {e}")
        return target

    def submit_feedback_by_reason(
        self,
        reason: str,
        client_ip: str,
        method: str,
        path: str,
        feedback: str,
        feedback_by: str = "admin",
        notes: str = "",
    ) -> Optional[dict]:
        sig_update = {}
        backfilled = 0
        matched_violation = None
        clean_path = (path or "").split("?")[0].rstrip("/")
        with self._lock:
            sig = self.policy.signatures.get(reason)
            if not sig:
                sig = AttackSignature(
                    signature_id=reason,
                    name=reason,
                    category=self._infer_category(reason),
                )
                self.policy.signatures[reason] = sig
            # Backfill — apply feedback to past matching violations.
            # We count first, then increment the signature counter exactly
            # once per backfilled violation. Previous version incremented +=1
            # unconditionally then backfilled N violations, which made
            # false_positive_count drift higher than hit_count (impossible).
            for v in self.violations:
                if v.feedback != FEEDBACK_UNDECIDED:
                    continue
                if v.reason != reason:
                    continue
                if client_ip and v.client_ip != client_ip:
                    continue
                if method and v.method and v.method != method:
                    continue
                if clean_path:
                    v_path = (v.url or "").split("?")[0].rstrip("/")
                    if v_path != clean_path:
                        continue
                v.feedback = feedback
                v.feedback_by = feedback_by
                v.feedback_at = time.time()
                v.feedback_notes = notes
                if feedback == FEEDBACK_FP:
                    v.is_false_positive = True
                if matched_violation is None:
                    matched_violation = v
                backfilled += 1
            # Increment signature counter by the number of violations actually
            # marked (1:1 with hits) — bounded by hit_count by definition.
            if backfilled > 0:
                if feedback == FEEDBACK_FP:
                    sig.false_positive_count += backfilled
                elif feedback == FEEDBACK_ATTACK:
                    sig.true_positive_count += backfilled
            sig_update = {
                "signature_id": sig.signature_id,
                "fp_rate": sig.fp_rate,
                "confidence": sig.confidence,
            }
        self._maybe_auto_tune(reason)
        self._schedule_save()
        sig_update["backfilled_violations"] = backfilled
        # v8.2: Auto feedback-loop on FP
        if feedback == FEEDBACK_FP and matched_violation is not None:
            try:
                from waf import auto_allowlist
                auto_allowlist.get_engine().add_path_for_violation(asdict(matched_violation))
            except Exception as e:
                log.warning(f"Auto-allowlist on FP feedback (by_reason) failed: {e}")
        return sig_update

    def list_violations(
        self,
        limit: int = 100,
        offset: int = 0,
        reason: Optional[str] = None,
        violation_type: Optional[str] = None,
        feedback: Optional[str] = None,
        since: Optional[float] = None,
    ) -> List[dict]:
        with self._lock:
            result = []
            skipped = 0
            for v in reversed(self.violations):
                if reason and v.reason != reason:
                    continue
                if violation_type and v.violation_type != violation_type:
                    continue
                if feedback and v.feedback != feedback:
                    continue
                if since and v.timestamp < since:
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                result.append(asdict(v))
                if len(result) >= limit:
                    break
            return result

    def get_violation_stats(self) -> dict:
        with self._lock:
            total = len(self.violations)
            fps = sum(1 for v in self.violations if v.feedback == FEEDBACK_FP)
            attacks = sum(1 for v in self.violations if v.feedback == FEEDBACK_ATTACK)
            undecided = total - fps - attacks
            now = time.time()
            last_hour = sum(1 for v in self.violations if now - v.timestamp < 3600)
            last_24h = sum(1 for v in self.violations if now - v.timestamp < 86400)
            by_type: Dict[str, int] = defaultdict(int)
            by_reason: Dict[str, int] = defaultdict(int)
            hourly: Dict[str, int] = defaultdict(int)
            for v in self.violations:
                by_type[v.violation_type] += 1
                by_reason[v.reason] = by_reason.get(v.reason, 0) + 1
                if now - v.timestamp < 86400:
                    bucket = datetime.utcfromtimestamp(v.timestamp).strftime("%H:00")
                    hourly[bucket] += 1
            top_reasons = sorted(by_reason.items(), key=lambda x: x[1], reverse=True)[
                :10
            ]
            sig_stats = []
            for sig in self.policy.signatures.values():
                sig_stats.append(
                    {
                        "signature_id": sig.signature_id,
                        "name": sig.name,
                        "category": sig.category,
                        "mode": sig.mode,
                        "hit_count": sig.hit_count,
                        "fp_rate": sig.fp_rate,
                        "confidence": sig.confidence,
                    }
                )
            sig_stats.sort(key=lambda x: x["hit_count"], reverse=True)
            return {
                "policy": self.get_policy_summary(),
                "total_violations": total,
                "false_positives": fps,
                "confirmed_attacks": attacks,
                "undecided": undecided,
                "overall_fp_rate": fps / max(total, 1),
                "violations_last_hour": last_hour,
                "violations_last_24h": last_24h,
                "by_violation_type": dict(by_type),
                "top_reasons": [{"reason": r, "hits": h} for r, h in top_reasons],
                "hourly_distribution": dict(sorted(hourly.items())),
                "signature_stats": sig_stats[:20],
            }

    # ================================================================
    # TRUSTED / DISALLOWED IPs (F5 ASM Style)
    # ================================================================

    def add_trusted_ip(
        self,
        ip: str,
        description: str = "",
        added_by: str = "admin",
        expires_at: Optional[float] = None,
    ) -> TrustedIP:
        tip = TrustedIP(
            ip_address=ip,
            description=description,
            added_by=added_by,
            expires_at=expires_at,
        )
        with self._lock:
            self.policy.trusted_ips[ip] = tip
            self.policy.updated_at = time.time()
        log.info(f"Trusted IP added: {ip}")
        self._schedule_save()
        return tip

    def remove_trusted_ip(self, ip: str) -> bool:
        with self._lock:
            if ip in self.policy.trusted_ips:
                del self.policy.trusted_ips[ip]
                self._schedule_save()
                return True
        return False

    def is_trusted_ip(self, ip: str) -> bool:
        with self._lock:
            tip = self.policy.trusted_ips.get(ip)
            if tip is None or not tip.is_active():
                return False
            # v8.31: track usage so the IPs UI shows real activity instead of 0
            tip.hit_count += 1
            return True

    def add_disallowed_ip(
        self,
        ip: str,
        description: str = "",
        added_by: str = "admin",
        expires_at: Optional[float] = None,
    ) -> DisallowedIP:
        dip = DisallowedIP(
            ip_address=ip,
            description=description,
            added_by=added_by,
            expires_at=expires_at,
        )
        with self._lock:
            self.policy.disallowed_ips[ip] = dip
            self.policy.updated_at = time.time()
        log.info(f"Disallowed IP added: {ip}")
        self._schedule_save()
        return dip

    def is_disallowed_ip(self, ip: str) -> bool:
        with self._lock:
            dip = self.policy.disallowed_ips.get(ip)
            if dip is None or not dip.is_active():
                return False
            # v8.31: track every blocked request so the IPs UI shows real
            # blocking activity instead of 0 everywhere.
            dip.block_count += 1
            return True

    def list_trusted_ips(self) -> List[dict]:
        with self._lock:
            result = []
            for tip in self.policy.trusted_ips.values():
                d = asdict(tip)
                d["is_active"] = tip.is_active()
                result.append(d)
            return result

    def list_disallowed_ips(self) -> List[dict]:
        with self._lock:
            result = []
            for dip in self.policy.disallowed_ips.values():
                d = asdict(dip)
                d["is_active"] = dip.is_active()
                result.append(d)
            return result

    # ================================================================
    # TRAFFIC LEARNING (F5 ASM Policy Builder)
    # ================================================================

    def _learn_from_traffic(self, url: str, method: str, headers: dict = None):
        with self._lock:
            path = url.split("?")[0] if url else ""
            key = f"url:{path}"
            if key not in self.learned_entities:
                self.learned_entities[key] = LearnedEntity(
                    entity_type="url",
                    entity_value=path,
                    first_seen=time.time(),
                    suggestion_type="url_whitelist",
                    suggestion_value=path,
                )
            le = self.learned_entities[key]
            le.hit_count += 1
            le.last_seen = time.time()
            if le.hit_count >= 10 and le.stability_days >= 1:
                le.is_stable = True
                le.confidence = min(le.hit_count / 100.0, 1.0)
            if headers:
                ct = headers.get("content-type", "")
                if ct:
                    ct_key = f"content_type:{ct}"
                    if ct_key not in self.learned_entities:
                        self.learned_entities[ct_key] = LearnedEntity(
                            entity_type="content_type",
                            entity_value=ct,
                            first_seen=time.time(),
                            suggestion_type="parameter_whitelist",
                            suggestion_value=ct,
                        )
                    self.learned_entities[ct_key].hit_count += 1
                    self.learned_entities[ct_key].last_seen = time.time()

    def get_learning_suggestions(
        self, min_hits: int = 10, min_confidence: float = 0.3
    ) -> List[dict]:
        with self._lock:
            result = []
            for key, le in self.learned_entities.items():
                if le.accepted:
                    continue
                if le.hit_count < min_hits:
                    continue
                if le.confidence < min_confidence:
                    continue
                d = asdict(le)
                d["stability_days"] = le.stability_days
                d["entity_key"] = key
                result.append(d)
            result.sort(key=lambda x: x["confidence"], reverse=True)
            return result

    def accept_learning_suggestion(self, entity_key: str) -> Optional[dict]:
        with self._lock:
            # Support both "url:/path" internal key and bare "/path" from API
            le = self.learned_entities.get(entity_key)
            if not le:
                le = self.learned_entities.get(f"url:{entity_key}")
                if le:
                    entity_key = f"url:{entity_key}"
            if not le:
                return None
            le.accepted = True
            if le.entity_type == "url" and le.suggestion_type == "url_whitelist":
                exc = self.create_exception(
                    name=f"Auto-learned: {le.entity_value}",
                    scope_type=SCOPE_URL,
                    scope_value=le.entity_value,
                    # FIX v8.26: use safe filter — never bypass SQLi/XSS/RCE
                    signature_filter=SAFE_AUTO_SIGNATURE_FILTER,
                    description=f"Auto-learned from traffic (hits={le.hit_count}, confidence={le.confidence:.2f})",
                    auto_approve=True,
                    source="policy_builder",
                    learning_score=le.confidence,
                )
                return {"accepted": True, "exception_id": exc.exception_id}
        return None

    # ================================================================
    # AUTO-TUNING
    # ================================================================

    def _maybe_auto_tune(self, reason: str):
        if not self.auto_tuning_config.enabled:
            return
        with self._lock:
            sig = self.policy.signatures.get(reason)
            if not sig or sig.hit_count < self.auto_tuning_config.min_samples:
                return
            if sig.fp_rate <= self.auto_tuning_config.target_fp_rate:
                return
            now = time.time()
            recent = [a for a in self.auto_tuning_history if a.reason == reason]
            if recent:
                last = max(recent, key=lambda a: a.timestamp)
                cooldown = self.auto_tuning_config.adjustment_cooldown_hours * 3600
                if now - last.timestamp < cooldown:
                    return
            current = self.ml_threshold_overrides.get(reason, 0.65)
            adjustment = min(
                self.auto_tuning_config.max_threshold_adjustment,
                (sig.fp_rate - self.auto_tuning_config.target_fp_rate) * 0.5,
            )
            new_threshold = min(0.95, current + adjustment)
            self.ml_threshold_overrides[reason] = new_threshold
            adj = AutoTuningAdjustment(
                timestamp=now,
                reason=reason,
                old_value=current,
                new_value=new_threshold,
                trigger=f"fp_rate={sig.fp_rate:.3f} > target={self.auto_tuning_config.target_fp_rate}",
            )
            self.auto_tuning_history.append(adj)
            if len(self.auto_tuning_history) > 1000:
                self.auto_tuning_history = self.auto_tuning_history[-500:]
        log.info(
            f"Auto-tuned threshold for {reason}: {current:.3f} -> {new_threshold:.3f}"
        )
        self._schedule_save()

    def get_auto_tuning_status(self) -> dict:
        with self._lock:
            return {
                "config": asdict(self.auto_tuning_config),
                "threshold_overrides": dict(self.ml_threshold_overrides),
                "history": [asdict(a) for a in self.auto_tuning_history[-50:]],
            }

    def update_auto_tuning_config(self, **kwargs) -> AutoTuningConfig:
        with self._lock:
            for k, v in kwargs.items():
                if hasattr(self.auto_tuning_config, k):
                    setattr(self.auto_tuning_config, k, v)
        self._schedule_save()
        return self.auto_tuning_config

    # ================================================================
    # POLICY IMPORT / EXPORT (F5 ASM Style)
    # ================================================================

    def export_policy(self) -> dict:
        with self._lock:
            p = self.policy
            data = {
                "format_version": "1.0",
                "exported_at": time.time(),
                "policy": {
                    "policy_id": p.policy_id,
                    "name": p.name,
                    "description": p.description,
                    "enforcement_mode": p.enforcement_mode,
                    "signatures": {k: asdict(v) for k, v in p.signatures.items()},
                    "signature_sets": {
                        k: asdict(v) for k, v in p.signature_sets.items()
                    },
                    "exceptions": {k: asdict(v) for k, v in p.exceptions.items()},
                    "blocking_settings": {
                        k: v.to_dict() for k, v in p.blocking_settings.items()
                    },
                    "trusted_ips": {k: asdict(v) for k, v in p.trusted_ips.items()},
                    "disallowed_ips": {
                        k: asdict(v) for k, v in p.disallowed_ips.items()
                    },
                },
                "auto_tuning_config": asdict(self.auto_tuning_config),
                "ml_threshold_overrides": dict(self.ml_threshold_overrides),
            }
        return data

    def import_policy(self, data: dict, merge: bool = True) -> dict:
        with self._lock:
            policy_data = data.get("policy", {})
            if not merge:
                self.policy = SecurityPolicy()
            p = self.policy
            p.name = policy_data.get("name", p.name)
            p.description = policy_data.get("description", p.description)
            p.enforcement_mode = policy_data.get("enforcement_mode", p.enforcement_mode)
            for k, v in policy_data.get("signatures", {}).items():
                p.signatures[k] = AttackSignature(**v)
            for k, v in policy_data.get("signature_sets", {}).items():
                p.signature_sets[k] = SignatureSet(**v)
            for k, v in policy_data.get("exceptions", {}).items():
                p.exceptions[k] = PolicyException(**v)
            for k, v in policy_data.get("blocking_settings", {}).items():
                p.blocking_settings[k] = BlockingSetting(**v)
            for k, v in policy_data.get("trusted_ips", {}).items():
                p.trusted_ips[k] = TrustedIP(**v)
            for k, v in policy_data.get("disallowed_ips", {}).items():
                p.disallowed_ips[k] = DisallowedIP(**v)
            if "auto_tuning_config" in data:
                self.auto_tuning_config = AutoTuningConfig(**data["auto_tuning_config"])
            self.ml_threshold_overrides = data.get("ml_threshold_overrides", {})
            p.updated_at = time.time()
        version = PolicyVersion(
            version=datetime.utcnow().strftime("%Y%m%d-%H%M%S"),
            description="Import",
        )
        version.snapshot = self.export_policy()
        self.versions.append(version)
        self._schedule_save()
        log.info(
            f"Policy imported (merge={merge}): {len(p.signatures)} signatures, {len(p.exceptions)} exceptions"
        )
        return {
            "ok": True,
            "signatures": len(p.signatures),
            "exceptions": len(p.exceptions),
        }

    def list_versions(self) -> List[dict]:
        with self._lock:
            return [
                {
                    "version": v.version,
                    "timestamp": v.timestamp,
                    "description": v.description,
                }
                for v in self.versions[-20:]
            ]

    # ================================================================
    # HELPER METHODS
    # ================================================================

    def _infer_category(self, reason: str) -> str:
        r = reason.lower()
        if "sqli" in r or "sql" in r:
            return "sqli"
        if "xss" in r:
            return "xss"
        if "rce" in r or "command" in r:
            return "rce"
        if "lfi" in r or "path_traversal" in r or "traversal" in r:
            return "lfi"
        if "rfi" in r:
            return "rfi"
        if "ssrf" in r:
            return "ssrf"
        if "xxe" in r:
            return "xxe"
        if "ssti" in r or "template" in r:
            return "ssti"
        if "deser" in r:
            return "deserialization"
        if "nosql" in r:
            return "nosql_injection"
        if "session" in r or "auth" in r:
            return "session_hijacking"
        if "brute" in r:
            return "brute_force"
        if "upload" in r or "file" in r:
            return "rce"
        if "info" in r or "disclosure" in r:
            return "info_disclosure"
        if "header" in r:
            return "header_injection"
        if "log" in r:
            return "log_injection"
        if "cve" in r:
            return "cve_exploit"
        if "evas" in r or "encoding" in r:
            return "encoding_evasion"
        if "proto" in r:
            return "protocol_violation"
        if "bot" in r:
            return "bot_traffic"
        if "ddos" in r:
            return "ddos"
        if "api" in r:
            return "api_abuse"
        if "dlp" in r or "leak" in r:
            return "data_leak"
        return "other"

    def _infer_violation_type(self, reason: str) -> str:
        return self._infer_category(reason)

    # ================================================================
    # PERSISTENCE
    # ================================================================

    def _schedule_save(self):
        now = time.time()
        if now - self._last_save >= self._save_interval:
            self._save()
            self._last_save = now

    def _save(self):
        try:
            data = {
                "policy": {
                    "policy_id": self.policy.policy_id,
                    "name": self.policy.name,
                    "description": self.policy.description,
                    "enforcement_mode": self.policy.enforcement_mode,
                    "signatures": {
                        k: asdict(v) for k, v in self.policy.signatures.items()
                    },
                    "signature_sets": {
                        k: asdict(v) for k, v in self.policy.signature_sets.items()
                    },
                    "exceptions": {
                        k: asdict(v) for k, v in self.policy.exceptions.items()
                    },
                    "blocking_settings": {
                        k: v.to_dict() for k, v in self.policy.blocking_settings.items()
                    },
                    "trusted_ips": {
                        k: asdict(v) for k, v in self.policy.trusted_ips.items()
                    },
                    "disallowed_ips": {
                        k: asdict(v) for k, v in self.policy.disallowed_ips.items()
                    },
                    "created_at": self.policy.created_at,
                    "updated_at": self.policy.updated_at,
                },
                "violations": [asdict(v) for v in self.violations[-2000:]],
                "learned_entities": {
                    k: asdict(v) for k, v in self.learned_entities.items()
                },
                "auto_tuning_config": asdict(self.auto_tuning_config),
                "auto_tuning_history": [
                    asdict(a) for a in self.auto_tuning_history[-200:]
                ],
                "ml_threshold_overrides": dict(self.ml_threshold_overrides),
                "versions": [asdict(v) for v in self.versions[-10:]],
                "saved_at": time.time(),
            }
            tmp = POLICY_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, indent=2, default=str)
                # FIX MOYEN v8.1: Explicit flush + fsync to prevent data loss on crash
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, POLICY_FILE)
        except Exception as e:
            log.error(f"Failed to save policy data: {e}")

    def _load(self):
        if not os.path.exists(POLICY_FILE):
            return
        try:
            with open(POLICY_FILE, "r") as f:
                data = json.load(f)
            pd = data.get("policy", {})
            self.policy.policy_id = pd.get("policy_id", self.policy.policy_id)
            self.policy.name = pd.get("name", self.policy.name)
            self.policy.description = pd.get("description", self.policy.description)
            self.policy.enforcement_mode = pd.get(
                "enforcement_mode", ENFORCEMENT_BLOCKING
            )
            self.policy.created_at = pd.get("created_at", time.time())
            self.policy.updated_at = pd.get("updated_at", time.time())
            for k, v in pd.get("signatures", {}).items():
                self.policy.signatures[k] = AttackSignature(**v)
            for k, v in pd.get("signature_sets", {}).items():
                self.policy.signature_sets[k] = SignatureSet(**v)
            for k, v in pd.get("exceptions", {}).items():
                self.policy.exceptions[k] = PolicyException(**v)
            for k, v in pd.get("blocking_settings", {}).items():
                self.policy.blocking_settings[k] = BlockingSetting(**v)
            for k, v in pd.get("trusted_ips", {}).items():
                self.policy.trusted_ips[k] = TrustedIP(**v)
            for k, v in pd.get("disallowed_ips", {}).items():
                self.policy.disallowed_ips[k] = DisallowedIP(**v)
            for v in data.get("violations", []):
                self.violations.append(Violation(**v))
            for k, v in data.get("learned_entities", {}).items():
                self.learned_entities[k] = LearnedEntity(**v)
            if "auto_tuning_config" in data:
                self.auto_tuning_config = AutoTuningConfig(**data["auto_tuning_config"])
            for v in data.get("auto_tuning_history", []):
                self.auto_tuning_history.append(AutoTuningAdjustment(**v))
            self.ml_threshold_overrides = data.get("ml_threshold_overrides", {})
            for v in data.get("versions", []):
                self.versions.append(PolicyVersion(**v))
            log.info(
                f"Policy loaded: {len(self.policy.signatures)} signatures, "
                f"{len(self.policy.exceptions)} exceptions, "
                f"{len(self.violations)} violations"
            )
        except Exception as e:
            log.error(f"Failed to load policy data: {e}")

    def force_save(self):
        self._save()


# ============================================================================
# SINGLETON
# ============================================================================

_manager: Optional[PolicyManager] = None


def get_manager() -> PolicyManager:
    global _manager
    if _manager is None:
        _manager = PolicyManager()
        log.info("Policy Manager initialized (F5 ASM compatible)")
        _install_shutdown_flush()
    return _manager


def _install_shutdown_flush():
    """Register atexit hook so any in-flight feedback, violation, or exception
    that hasn't crossed the 30s _schedule_save throttle is forced to disk
    before the process exits. SIGTERM (K8s rolling update) is intentionally
    NOT hijacked — uvicorn must handle it for graceful HTTP shutdown.
    main.py adds a FastAPI shutdown event that calls force_save() too."""
    import atexit

    def _flush():
        try:
            if _manager is not None:
                _manager.force_save()
                log.info("Policy Manager: flushed on shutdown (atexit)")
        except Exception as exc:
            log.warning("Policy Manager: shutdown flush failed: %s", exc)

    atexit.register(_flush)


def check_exception(
    reason: str,
    url: str,
    client_ip: str,
    body: str = "",
    headers: dict = None,
    method: str = "GET",
) -> Optional[PolicyException]:
    return get_manager().check_exception(reason, url, client_ip, body, headers, method)


def is_staging(reason: str) -> bool:
    return get_manager().is_signature_staging(reason)


def is_trusted_ip(ip: str) -> bool:
    return get_manager().is_trusted_ip(ip)


def is_disallowed_ip(ip: str) -> bool:
    return get_manager().is_disallowed_ip(ip)


def should_block(reason: str) -> bool:
    return get_manager().should_block(reason)


def record_violation(
    reason: str,
    client_ip: str,
    method: str,
    url: str,
    body_preview: str = "",
    severity: str = SEVERITY_MEDIUM,
    confidence: float = 0.0,
    response_action: str = "blocked",
    request_headers: dict = None,
) -> Violation:
    return get_manager().record_violation(
        reason,
        client_ip,
        method,
        url,
        body_preview,
        severity,
        confidence,
        response_action,
        request_headers,
    )


def record_signature_hit(
    reason: str, client_ip: str = "", url: str = "", method: str = "GET"
):
    get_manager().record_signature_hit(reason, client_ip, url, method)
