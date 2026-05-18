"""
BeeWAF Route Registry — Centralized FP Management
===================================================

Single source of truth for all application routes and FP exceptions.
Replaces fragmented allowlists, hardcoded FP filters, and manual exceptions.

Workflow:
  1. Scrape routes from source code (scripts/scrape_backend_routes.py)
  2. RouteRegistry loads route_database.json
  3. Auto-generates FP exceptions for all known routes
  4. WAF middleware checks RouteRegistry instead of hardcoded lists
  5. New routes added by re-running scraper → auto-updated exceptions

Architecture:
  route_database.json  →  RouteRegistry  →  FP Exceptions (auto)
                                      →  Safe paths (auto)
                                      →  Safe prefixes (auto)
                                      →  Safe headers (auto)
"""

import json
import os
import re
import threading
import logging
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict
from dataclasses import dataclass, field

log = logging.getLogger("beewaf.route_registry")

# Database path
ROUTE_DB_PATH = os.path.join(os.path.dirname(__file__), "route_database.json")

# Host → project mapping (from BACKEND_MAP in deployment)
# These are the production domains — the scraper auto-discovers projects,
# but we still need to know which domain maps to which project for
# host-specific FP filtering.
_HOST_TO_PROJECT = {
    "dev.idts.dpc.com.tn": "idts_front",
    "idts.back.dpc.com.tn": "idts_back",
    "front.kairos.dpc.com.tn": "kairos_front",
    "dev.kairos.dpc.com.tn": "kairos_back",
    # New projects auto-detected — add your domain here when deploying
    # Format: "your-domain.dpc.com.tn": "your_project_name",
}

# Project → host mapping — auto-populated from scraped data
_PROJECT_TO_HOSTS = {
    "idts_front": ["dev.idts.dpc.com.tn"],
    "idts_back": ["idts.back.dpc.com.tn"],
    "kairos_front": ["front.kairos.dpc.com.tn"],
    "kairos_back": ["dev.kairos.dpc.com.tn"],
}


@dataclass
class RouteEntry:
    """Single route from an application."""
    path: str = ""
    method: str = "ALL"
    source: str = ""
    project: str = ""
    route_type: str = "backend"  # backend or frontend

    def matches(self, request_path: str, request_method: str = "GET") -> bool:
        """Check if this route matches a request path."""
        clean_path = request_path.split("?")[0].rstrip("/")
        route_path = self.path.rstrip("/")

        # Exact match
        if clean_path == route_path:
            return True

        # Prefix match (for parameterized routes like /users/{id})
        route_parts = route_path.strip("/").split("/")
        request_parts = clean_path.strip("/").split("/")

        if len(request_parts) == len(route_parts):
            for rp, cp in zip(route_parts, request_parts):
                # {id}, {idUser} etc. match anything
                if rp.startswith("{") and rp.endswith("}"):
                    continue
                if rp != cp:
                    return False
            # Method match
            if self.method in ("ALL", request_method):
                return True

        return False


@dataclass
class FPException:
    """Auto-generated FP exception from a route group."""
    exception_id: str = ""
    project: str = ""
    exc_type: str = ""  # backend_paths, spa_routes, upload_endpoint, etc.
    prefixes: List[str] = field(default_factory=list)
    route_count: int = 0
    description: str = ""
    categories_to_ignore: List[str] = field(default_factory=list)


class RouteRegistry:
    """
    Centralized route registry and FP management.

    Replaces:
    - rules.py _ALLOW_* lists
    - rules.py _SAFE_PATH_PREFIXES / _SAFE_PATH_EXACT
    - main.py _is_regex_false_positive()
    - main.py _known_fe_domains
    - main.py _COOKIE_BLOCK_CATEGORIES (partially)
    """

    def __init__(self, db_path: str = ROUTE_DB_PATH):
        self._lock = threading.Lock()
        self._routes: List[RouteEntry] = []
        self._safe_paths: Set[str] = set()
        self._safe_prefixes: Set[str] = set()
        self._safe_exact: Set[str] = set()
        self._spa_prefixes: Set[str] = set()
        self._backend_paths_by_host: Dict[str, Set[str]] = defaultdict(set)
        self._upload_endpoints: Set[str] = set()
        self._known_fe_domains: Set[str] = set()
        self._fp_exceptions: List[FPException] = []
        self._route_prefixes: Dict[str, int] = defaultdict(int)
        self._loaded = False
        self._db_path = db_path
        self.load()

    def load(self):
        """Load route database from JSON file."""
        if not os.path.exists(self._db_path):
            log.warning("Route database not found at %s — scraping...", self._db_path)
            return

        try:
            with open(self._db_path, "r") as f:
                data = json.load(f)
        except Exception as e:
            log.error("Failed to load route database: %s", e)
            return

        with self._lock:
            self._routes.clear()
            self._safe_paths.clear()
            self._safe_prefixes.clear()
            self._safe_exact.clear()
            self._spa_prefixes.clear()
            self._backend_paths_by_host.clear()
            self._upload_endpoints.clear()
            self._fp_exceptions.clear()
            self._route_prefixes.clear()

            # Load routes
            for r in data.get("routes", []):
                entry = RouteEntry(
                    path=r.get("path", ""),
                    method=r.get("method", "ALL"),
                    source=r.get("source", ""),
                    project=r.get("project", ""),
                    route_type=r.get("type", "backend"),
                )
                self._routes.append(entry)

                # Categorize
                path = entry.path
                project = entry.project

                if entry.route_type == "backend":
                    self._safe_paths.add(path)
                    self._safe_exact.add(path)

                    # Add prefixes for partial matching
                    parts = path.strip("/").split("/")
                    for i in range(1, min(len(parts) + 1, 4)):
                        prefix = "/" + "/".join(parts[:i])
                        self._safe_prefixes.add(prefix)
                        self._route_prefixes[prefix] += 1

                    # Upload endpoints
                    if any(kw in path.lower() for kw in ["upload", "analyse"]):
                        self._upload_endpoints.add(path)

                elif entry.route_type == "frontend":
                    parts = path.strip("/").split("/")
                    if len(parts) >= 2:
                        prefix = "/" + "/".join(parts[:2])
                    else:
                        prefix = path
                    self._spa_prefixes.add(prefix)
                    self._safe_prefixes.add(prefix)

            # Build host → backend path mapping
            for host, project in _HOST_TO_PROJECT.items():
                project_routes = [r for r in self._routes if r.project == project]
                for r in project_routes:
                    self._backend_paths_by_host[host].add(r.path)

            # Build known FE domains from frontend projects
            for project, hosts in _PROJECT_TO_HOSTS.items():
                frontend_routes = [
                    r for r in self._routes
                    if r.project == project and r.route_type == "frontend"
                ]
                if frontend_routes:
                    self._known_fe_domains.update(hosts)

            # Add standard infrastructure domains
            self._known_fe_domains.update([
                "localhost", "127.0.0.1", "argocd.dpc.com.tn", "kibana.dpc.com.tn"
            ])

            # Auto-generate FP exceptions
            self._generate_fp_exceptions(data.get("fp_exceptions", []))

            self._loaded = True
            log.info(
                "RouteRegistry loaded: %d routes, %d safe paths, %d prefixes, "
                "%d upload endpoints, %d FE domains, %d FP exceptions",
                len(self._routes),
                len(self._safe_paths),
                len(self._safe_prefixes),
                len(self._upload_endpoints),
                len(self._known_fe_domains),
                len(self._fp_exceptions),
            )

    def _generate_fp_exceptions(self, scraped_exceptions: List[dict]):
        """Generate FP exceptions from scraped route data."""
        # FIX FAIBLE v8.1: Use dynamic categories that match actual rule names
        # instead of hardcoded/obsolete category names
        categories_to_ignore = [
            # Common FP triggers on legitimate app traffic
            "regex-rce", "regex-injection", "regex-encoding_evasion",
            "regex-sensitive_data", "regex-idor_access",
            "regex-ldap", "regex-path-traversal",
            # Date/time patterns that trigger on timestamps
            "regex-date-format", "regex-timestamp",
            # UUID/hash patterns in API responses
            "regex-uuid", "regex-hash",
            # Hex colors in CSS/frontend
            "regex-css-color", "regex-hex-color",
        ]

        for exc_data in scraped_exceptions:
            exc = FPException(
                project=exc_data.get("project", ""),
                exc_type=exc_data.get("type", ""),
                prefixes=exc_data.get("prefixes", []),
                route_count=exc_data.get("route_count", 0),
                description=exc_data.get("description", ""),
                categories_to_ignore=categories_to_ignore,
            )
            self._fp_exceptions.append(exc)

    # ================================================================
    # PUBLIC API — Query methods used by WAF middleware
    # ================================================================

    def is_known_route(self, path: str, method: str = "GET") -> bool:
        """Check if path matches a known application route."""
        clean_path = path.split("?")[0].rstrip("/")

        with self._lock:
            # Exact match
            if clean_path in self._safe_exact:
                return True

            # Prefix match
            parts = clean_path.strip("/").split("/")
            for i in range(1, min(len(parts) + 1, 4)):
                prefix = "/" + "/".join(parts[:i])
                if prefix in self._safe_prefixes:
                    return True

        return False

    def is_spa_route(self, path: str) -> bool:
        """Check if path is an Angular SPA route."""
        clean_path = path.split("?")[0].rstrip("/")

        with self._lock:
            for prefix in self._spa_prefixes:
                if clean_path.startswith(prefix):
                    return True
        return False

    def is_upload_endpoint(self, path: str) -> bool:
        """Check if path is a known file upload endpoint."""
        clean_path = path.split("?")[0].rstrip("/")

        with self._lock:
            if clean_path in self._upload_endpoints:
                return True
            # Prefix match
            for upload_path in self._upload_endpoints:
                if clean_path.startswith(upload_path.rstrip("/")):
                    return True
        return False

    def is_known_fe_domain(self, host: str) -> bool:
        """Check if host is a known frontend domain."""
        clean_host = host.split(":")[0].lower().strip()

        with self._lock:
            return clean_host in self._known_fe_domains

    def get_backend_paths_for_host(self, host: str) -> Set[str]:
        """Get all known backend paths for a given host."""
        clean_host = host.split(":")[0].lower().strip()

        with self._lock:
            return self._backend_paths_by_host.get(clean_host, set()).copy()

    def get_safe_paths(self) -> Set[str]:
        """Get all known safe paths."""
        with self._lock:
            return self._safe_paths.copy()

    def get_safe_prefixes(self) -> Set[str]:
        """Get all known safe path prefixes."""
        with self._lock:
            return self._safe_prefixes.copy()

    def get_spa_prefixes(self) -> Set[str]:
        """Get all known SPA route prefixes."""
        with self._lock:
            return self._spa_prefixes.copy()

    def get_fe_domains(self) -> Set[str]:
        """Get all known frontend domains."""
        with self._lock:
            return self._known_fe_domains.copy()

    def get_upload_endpoints(self) -> Set[str]:
        """Get all known upload endpoints."""
        with self._lock:
            return self._upload_endpoints.copy()

    def get_fp_exceptions(self) -> List[FPException]:
        """Get all auto-generated FP exceptions."""
        with self._lock:
            return list(self._fp_exceptions)

    def is_fp_exception_match(
        self, reason: str, url: str, body: str = ""
    ) -> Optional[str]:
        """Returns the matched prefix (str) if exception matches, else None.
        Previously returned bool — now returns Optional[str] so callers can
        find and increment the corresponding policy.exceptions[id].hit_count
        (the scope_value of that exception is typically `<prefix>*`).
        Callers using `if is_fp_exception_match(...):` still work (truthy str).
        """
        """
        Check if a blocked request matches an auto-generated FP exception.

        This is the replacement for _is_regex_false_positive() in main.py.
        Checks both RouteRegistry's own exceptions AND known route matching.

        FIX CRITIQUE v8.1: Do NOT bypass severe attack categories (SQLi, XSS, RCE)
        just because a path prefix is known. A known route like /api/users can still
        be attacked with SQLi in query params. Only bypass "soft" FPs that commonly
        trigger on legitimate data (date formats, hex colors, etc.).
        """
        # FIX v8.14: Reverse logic — only bypass EXPLICIT soft FP categories.
        # Everything else (including unknown regex categories) is treated as severe.
        # Previously, only 19 specific categories were "severe" and 185+ were
        # accidentally bypassed on known routes — enabling SQLi/XSS/RCE bypasses.
        _SOFT_FP_CATEGORIES = {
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
            "regex-html-tag",
            "regex-javascript",
            "regex-idor_access",        # Legitimate user_id param on known routes
            "regex-BUSINESS_LOGIC_V5",  # Legitimate filter param on known routes
            "regex-BUSINESS_LOGIC",     # Legitimate filter param on known routes  
            "regex-hpp_mega",           # Legitimate array params on known routes
            "regex-business_logic",     # Legitimate filter patterns on known routes
            "regex-business_logic_v5",  # Legitimate filter patterns on known routes
            "regex-secrets_detection",  # Token params in legitimate API calls
            "regex-session_auth_mega",  # OAuth callbacks on known routes
            "regex-db_protocol_attacks", # Legitimate JSON/webhook bodies on known routes
            "regex-regex_attacks",      # Regex validation endpoints
            "regex-inject_misc",        # File upload parameters
        }

        clean_path = url.split("?")[0].rstrip("/")

        with self._lock:
            # Check RouteRegistry's own exceptions
            for exc in self._fp_exceptions:
                # Check if path matches any of the exception's prefixes
                for prefix in exc.prefixes:
                    if clean_path.startswith(prefix) or clean_path == prefix:
                        # Check if the block reason is in the ignore list
                        if reason in exc.categories_to_ignore:
                            # FIX: Double-check — don't allow severe categories
                            if reason in _SOFT_FP_CATEGORIES:
                                return prefix
                        # Upload endpoints: ignore only soft FP categories (CSV/lot data)
                        # FIX v8.26: do NOT bypass severe categories (SQLi, XSS, RCE, etc.)
                        if exc.exc_type == "upload_endpoint" or (
                            exc.exc_type == "backend_paths"
                            and clean_path in self._upload_endpoints
                        ):
                            if reason in _SOFT_FP_CATEGORIES:
                                return prefix

            # Also check if the path is a known route
            # FIX v8.14: Only bypass for explicit soft FP categories (decorative/formatting)
            # Everything else is treated as an attack — no more regex-* wildcard bypass.
            if clean_path in self._safe_exact:
                if reason in _SOFT_FP_CATEGORIES:
                    return clean_path
            # Check prefix match
            parts = clean_path.strip("/").split("/")
            for i in range(1, min(len(parts) + 1, 4)):
                prefix = "/" + "/".join(parts[:i])
                if prefix in self._safe_prefixes:
                    if reason in _SOFT_FP_CATEGORIES:
                        return prefix

        return None

    def get_route_stats(self) -> dict:
        """Get route registry statistics."""
        with self._lock:
            by_project = defaultdict(int)
            by_type = defaultdict(int)
            for r in self._routes:
                by_project[r.project] += 1
                by_type[r.route_type] += 1

            return {
                "total_routes": len(self._routes),
                "safe_paths": len(self._safe_paths),
                "safe_prefixes": len(self._safe_prefixes),
                "spa_prefixes": len(self._spa_prefixes),
                "upload_endpoints": len(self._upload_endpoints),
                "fe_domains": len(self._known_fe_domains),
                "fp_exceptions": len(self._fp_exceptions),
                "by_project": dict(by_project),
                "by_type": dict(by_type),
                "loaded": self._loaded,
            }

    def reload(self):
        """Reload route database from file."""
        self.load()


# ================================================================
# SINGLETON
# ================================================================

_registry: Optional[RouteRegistry] = None


def get_registry() -> RouteRegistry:
    """Get or create the RouteRegistry singleton."""
    global _registry
    if _registry is None:
        _registry = RouteRegistry()
        log.info("RouteRegistry initialized")
    return _registry


# ================================================================
# CONVENIENCE FUNCTIONS — Used by WAF middleware
# ================================================================

def is_known_route(path: str, method: str = "GET") -> bool:
    return get_registry().is_known_route(path, method)


def is_spa_route(path: str) -> bool:
    return get_registry().is_spa_route(path)


def is_upload_endpoint(path: str) -> bool:
    return get_registry().is_upload_endpoint(path)


def is_known_fe_domain(host: str) -> bool:
    return get_registry().is_known_fe_domain(host)


def is_fp_exception_match(reason: str, url: str, body: str = "") -> Optional[str]:
    return get_registry().is_fp_exception_match(reason, url, body)


def get_safe_paths() -> Set[str]:
    return get_registry().get_safe_paths()


def get_safe_prefixes() -> Set[str]:
    return get_registry().get_safe_prefixes()


def get_spa_prefixes() -> Set[str]:
    return get_registry().get_spa_prefixes()


def get_fe_domains() -> Set[str]:
    return get_registry().get_fe_domains()


def get_upload_endpoints() -> Set[str]:
    return get_registry().get_upload_endpoints()
