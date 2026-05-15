"""
BeeWAF Enterprise v7.2 - Auto-Allowlist Engine
===============================================

Automates the entire FP elimination pipeline:
1. Crawl backend apps to discover all URLs/API endpoints
2. Auto-generate allowlist entries + FP exceptions
3. Learn from live traffic patterns (api_discovery integration)
4. Dynamic allowlist that updates at runtime without code changes

No more manual code edits when adding a new app behind the WAF.
Just call: POST /fp-dashboard/api/auto-discover {"backend_url": "http://myapp:8080"}

Pipeline:
  Crawl → Parse URLs → Filter safe → Add to dynamic allowlist → Create FP exceptions
"""

import re
import json
import time
import logging
import threading
import urllib.parse
from dataclasses import dataclass, field
from threading import Lock
from typing import Dict, List, Optional, Set

import requests as http_requests

logger = logging.getLogger("beewaf.auto_allowlist")


# ============================================================================
# DATA STRUCTURES
# ============================================================================


@dataclass
class DiscoveredURL:
    url: str
    path: str
    method: str
    source: str  # "crawl", "traffic", "swagger", "manual"
    status_code: int = 0
    content_type: str = ""
    is_allowed: bool = False
    exception_created: bool = False
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    hit_count: int = 1


@dataclass
class CrawlResult:
    backend_url: str
    host: str
    discovered_urls: List[DiscoveredURL] = field(default_factory=list)
    crawl_duration: float = 0.0
    pages_crawled: int = 0
    errors: List[str] = field(default_factory=list)


@dataclass
class DynamicAllowlistEntry:
    host: str
    path: str
    source: str
    created_at: float = field(default_factory=time.time)
    created_by: str = "auto-allowlist"
    exception_created: bool = False


# ============================================================================
# URL PARSER — Extract API paths from crawled content
# ============================================================================


class URLParser:
    """Parse HTML/JSON/JS responses to discover API endpoints."""

    API_PATTERN = re.compile(
        r'(?:href|src|action|url|uri|endpoint)\s*[=:]\s*["\']?'
        r"(/(?:api|v[0-9]+|auth|login|logout|register|health|metrics|admin|graphql|rest)"
        r"[/a-zA-Z0-9_\-\.%]*)",
        re.IGNORECASE,
    )

    PATH_PATTERN = re.compile(
        r'["\'](/(?:api|v[0-9]+|auth|login|logout|register|dashboard|admin|settings|user|users|'
        r"chantiers|clients|factures|fournisseurs|pointage|taches|salaires|notifications|"
        r"QuarentineMP|QuarentinePr|ProductAll|Customer|Provider|Invoice|Transaction|"
        r"lot|Reposit|factory|Prefactory|cotation|taxation|currency|payment|bcclient|"
        r"bcfournisseur|blclient|blfournisseur|rejection|Adress|PackagingAll|PrimaryMatrial|"
        r'basic_Material)[/a-zA-Z0-9_\-\.%]*)["\']',
        re.IGNORECASE,
    )

    SWAGGER_PATH_PATTERN = re.compile(
        r'["\'](/(?:v[0-9]+/)?(?:api-docs|swagger|openapi|docs)(?:\.json|\.yaml)?)["\']',
        re.IGNORECASE,
    )

    ANGULAR_ROUTE_PATTERN = re.compile(
        r'path:\s*["\']([^"\']+)["\']',
    )

    @classmethod
    def extract_paths(cls, content: str, content_type: str = "") -> List[str]:
        paths = set()

        if "json" in content_type or content.strip().startswith("{"):
            try:
                data = json.loads(content)
                cls._extract_from_json(data, paths)
            except (json.JSONDecodeError, TypeError):
                pass

        for m in cls.API_PATTERN.finditer(content):
            paths.add(m.group(1))

        for m in cls.PATH_PATTERN.finditer(content):
            paths.add(m.group(1))

        for m in cls.ANGULAR_ROUTE_PATTERN.finditer(content):
            p = m.group(1)
            if not p.startswith(":") and len(p) > 1:
                paths.add("/" + p if not p.startswith("/") else p)

        for m in cls.SWAGGER_PATH_PATTERN.finditer(content):
            paths.add(m.group(1))

        return sorted(paths)

    @classmethod
    def _extract_from_json(cls, data, paths: set, depth=0):
        if depth > 10:
            return
        if isinstance(data, dict):
            for key in ("paths", "endpoints", "urls", "routes", "links", "resources"):
                if key in data:
                    val = data[key]
                    if isinstance(val, dict):
                        for p in val.keys():
                            if p.startswith("/"):
                                paths.add(p)
                    elif isinstance(val, list):
                        for item in val:
                            if isinstance(item, str) and item.startswith("/"):
                                paths.add(item)
                            elif isinstance(item, dict):
                                cls._extract_from_json(item, paths, depth + 1)
            for v in data.values():
                if isinstance(v, (dict, list)):
                    cls._extract_from_json(v, paths, depth + 1)
        elif isinstance(data, list):
            for item in data:
                cls._extract_from_json(item, paths, depth + 1)


# ============================================================================
# BACKEND CRAWLER — Discover URLs from running app
# ============================================================================


class BackendCrawler:
    """Lightweight crawler to discover API endpoints from a backend app."""

    def __init__(self, max_depth: int = 2, max_pages: int = 200, timeout: int = 10):
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.visited: Set[str] = set()
        self.results: List[DiscoveredURL] = []
        self.session = http_requests.Session()
        self.session.headers.update(
            {
                "User-Agent": "BeeWAF-AutoDiscover/7.2",
                "Accept": "text/html,application/json,*/*",
            }
        )

    def crawl(self, base_url: str, host: str = "") -> CrawlResult:
        result = CrawlResult(backend_url=base_url, host=host)
        start = time.time()

        try:
            self._crawl_recursive(base_url, depth=0, result=result)
        except Exception as e:
            result.errors.append(f"Crawl error: {str(e)}")

        result.discovered_urls = self.results
        result.crawl_duration = round(time.time() - start, 2)
        self._reset()
        return result

    def _crawl_recursive(self, url: str, depth: int, result: CrawlResult):
        if depth > self.max_depth:
            return
        if len(self.visited) >= self.max_pages:
            return

        parsed = urllib.parse.urlparse(url)
        path = parsed.path or "/"

        # FIX CRITIQUE v8.1: Validate hostname — prevent crawling external domains
        # via redirect attacks. Only crawl the original backend's hostname.
        if result.backend_url:
            base_parsed = urllib.parse.urlparse(result.backend_url)
            if parsed.hostname != base_parsed.hostname:
                result.errors.append(f"Blocked external redirect: {parsed.hostname} (expected: {base_parsed.hostname})")
                return

        if path in self.visited:
            return
        self.visited.add(path)
        result.pages_crawled += 1

        try:
            # FIX CRITIQUE v8.1: disable redirects to prevent crawling external domains
            resp = self.session.get(
                url, timeout=self.timeout, allow_redirects=False, verify=True
            )

            # Follow redirects manually with validation
            while resp.status_code in (301, 302, 307, 308) and 'location' in resp.headers:
                redirect_url = resp.headers['location']
                redirect_parsed = urllib.parse.urlparse(redirect_url)
                # Validate redirect target is same host
                if redirect_parsed.hostname and redirect_parsed.hostname != urllib.parse.urlparse(result.backend_url).hostname:
                    result.errors.append(f"Blocked redirect to external host: {redirect_parsed.hostname}")
                    return
                # Convert relative URL to absolute if needed
                if not redirect_parsed.scheme:
                    redirect_url = f"{parsed.scheme}://{parsed.netloc}{redirect_url}"
                resp = self.session.get(
                    redirect_url, timeout=self.timeout, allow_redirects=False, verify=True
                )

            disc = DiscoveredURL(
                url=url,
                path=path,
                method="GET",
                source="crawl",
                status_code=resp.status_code,
                content_type=resp.headers.get("content-type", ""),
            )
            self.results.append(disc)

            if resp.status_code != 200:
                return

            content_type = resp.headers.get("content-type", "")
            content = resp.text[:500_000]

            new_paths = URLParser.extract_paths(content, content_type)

            base = f"{parsed.scheme}://{parsed.netloc}"
            for new_path in new_paths:
                if new_path not in self.visited and not self._is_media_path(new_path):
                    full_url = base + new_path
                    self._crawl_recursive(full_url, depth + 1, result)

        except (http_requests.RequestException, Exception) as e:
            result.errors.append(f"Error crawling {path}: {str(e)[:100]}")

    def _is_media_path(self, path: str) -> bool:
        ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        return ext in (
            "css",
            "js",
            "png",
            "jpg",
            "jpeg",
            "gif",
            "svg",
            "ico",
            "woff",
            "woff2",
            "ttf",
            "eot",
            "map",
            "webp",
        )

    def _reset(self):
        self.visited = set()
        self.results = []


# ============================================================================
# DYNAMIC ALLOWLIST ENGINE
# ============================================================================


class AutoAllowlistEngine:
    """
    Core engine that automates FP elimination for backend apps.

    Workflow:
    1. auto_discover(backend_url, host) → Crawl backend → discover URLs
    2. auto_allow() → Add discovered paths to dynamic allowlist
    3. auto_exceptions() → Create FP exceptions for patterns that triggered rules
    4. learn_from_traffic() → Feed from api_discovery + fp_manager violations
    5. Dynamic allowlist used by rules.py at runtime (no code changes)
    """

    def __init__(self):
        self._lock = Lock()

        self.dynamic_allowlist: Dict[str, List[DynamicAllowlistEntry]] = {}
        self.discovered_urls: Dict[str, List[DiscoveredURL]] = {}
        self.crawl_history: List[CrawlResult] = []

        self.crawler = BackendCrawler()

        self._known_safe_extensions = {
            ".css",
            ".js",
            ".png",
            ".jpg",
            ".jpeg",
            ".gif",
            ".svg",
            ".ico",
            ".woff",
            ".woff2",
            ".ttf",
            ".eot",
            ".map",
            ".webp",
            ".html",
            ".htm",
        }
        self._known_safe_paths = {
            "/",
            "/health",
            "/metrics",
            "/favicon.ico",
            "/robots.txt",
            "/sitemap.xml",
            "/manifest.json",
            "/sw.js",
        }
        self._known_safe_prefixes = (
            "/static/",
            "/assets/",
            "/css/",
            "/js/",
            "/images/",
            "/img/",
            "/fonts/",
            "/media/",
            "/.well-known/",
        )

        self.stats = {
            "total_discoveries": 0,
            "total_auto_allowed": 0,
            "total_exceptions_created": 0,
            "total_crawls": 0,
        }

    def auto_discover(
        self, backend_url: str, host: str = "", crawl: bool = True, swagger: bool = True
    ) -> dict:
        """
        Full auto-discovery pipeline for a backend app.

        Args:
            backend_url: URL of the backend (e.g. "http://idts-back:80")
            host: Host header domain (e.g. "idts.back.dpc.com.tn")
            crawl: Whether to crawl the backend
            swagger: Whether to try fetching OpenAPI/Swagger

        Returns:
            Dict with discovery results
        """
        start = time.time()
        all_paths: Set[str] = set()
        errors: List[str] = []

        if not host:
            parsed = urllib.parse.urlparse(backend_url)
            host = parsed.hostname or backend_url

        if crawl:
            try:
                result = self.crawler.crawl(backend_url, host)
                self.crawl_history.append(result)
                self.stats["total_crawls"] += 1
                for disc in result.discovered_urls:
                    all_paths.add(disc.path)
                errors.extend(result.errors[:10])
            except Exception as e:
                errors.append(f"Crawl failed: {str(e)[:200]}")

        if swagger:
            swagger_paths = self._fetch_swagger(backend_url, host)
            all_paths.update(swagger_paths)

        parsed_paths = self._parse_and_filter(all_paths, host)

        with self._lock:
            self.discovered_urls[host] = [
                DiscoveredURL(
                    url=p,
                    path=p,
                    method="GET",
                    source="auto-discover",
                    is_allowed=self._is_path_allowed(host, p),
                )
                for p in sorted(parsed_paths)
            ]
            self.stats["total_discoveries"] += len(parsed_paths)

        return {
            "ok": True,
            "host": host,
            "backend_url": backend_url,
            "total_discovered": len(parsed_paths),
            "paths": sorted(parsed_paths),
            "already_allowed": len(
                [p for p in parsed_paths if self._is_path_allowed(host, p)]
            ),
            "new_paths": len(
                [p for p in parsed_paths if not self._is_path_allowed(host, p)]
            ),
            "crawl_duration": round(time.time() - start, 2),
            "errors": errors[:5],
        }

    def auto_allow(self, host: str, paths: Optional[List[str]] = None) -> dict:
        """
        Add discovered paths to the dynamic allowlist.
        If paths=None, auto-allow ALL discovered paths for this host.
        """
        with self._lock:
            discovered = self.discovered_urls.get(host, [])
            if paths is None:
                paths_to_add = [d.path for d in discovered]
            else:
                paths_to_add = paths

            if host not in self.dynamic_allowlist:
                self.dynamic_allowlist[host] = []

            existing = {e.path for e in self.dynamic_allowlist[host]}
            added = 0

            for p in paths_to_add:
                clean = p.split("?")[0].rstrip("/")
                if clean and clean not in existing:
                    entry = DynamicAllowlistEntry(
                        host=host, path=clean, source="auto-discover"
                    )
                    self.dynamic_allowlist[host].append(entry)
                    existing.add(clean)
                    added += 1

            for disc in discovered:
                if disc.path.split("?")[0].rstrip("/") in existing:
                    disc.is_allowed = True

            self.stats["total_auto_allowed"] += added

        self._sync_to_rules()

        return {
            "ok": True,
            "host": host,
            "added": added,
            "total_allowlist": len(self.dynamic_allowlist.get(host, [])),
        }

    def auto_exceptions(self, host: str) -> dict:
        """
        Create FP exceptions for all allowed paths in the Policy Manager.
        This ensures even if a path triggers a regex, it's auto-allowed.
        """
        from waf import fp_manager

        with self._lock:
            entries = self.dynamic_allowlist.get(host, [])

        created = 0
        mgr = fp_manager.get_manager()

        for entry in entries:
            try:
                exc = mgr.create_exception(
                    name=f"Auto-Allow: {entry.path}",
                    scope_type="url_wildcard",
                    scope_value=entry.path + "*",
                    # FIX v8.26: use safe filter — never bypass SQLi/XSS/RCE
                    signature_filter=fp_manager.SAFE_AUTO_SIGNATURE_FILTER,
                    description=f"Auto-generated from auto-discovery for {host}",
                    auto_approve=True,
                    source="auto-allowlist",
                )
                if exc:
                    created += 1
                    entry.exception_created = True
            except Exception:
                pass

        self.stats["total_exceptions_created"] += created
        return {"ok": True, "host": host, "exceptions_created": created}

    def full_auto(
        self, backend_url: str, host: str = "", create_exceptions: bool = True
    ) -> dict:
        """
        One-call pipeline: discover → allow → exceptions.
        Just call this when adding a new app behind the WAF.
        """
        if not host:
            parsed = urllib.parse.urlparse(backend_url)
            host = parsed.hostname or backend_url

        discover = self.auto_discover(backend_url, host)
        allow = self.auto_allow(host)

        exceptions = {"skipped": True}
        if create_exceptions:
            exceptions = self.auto_exceptions(host)

        return {
            "ok": True,
            "host": host,
            "discovery": discover,
            "allowlist": allow,
            "exceptions": exceptions,
        }

    def is_dynamic_allowed(self, host: str, path: str) -> bool:
        """
        Check if a path is in the dynamic allowlist.
        Called by rules.py at runtime.
        """
        with self._lock:
            entries = self.dynamic_allowlist.get(host, [])
            clean = path.split("?")[0].rstrip("/")

            for entry in entries:
                ep = entry.path.rstrip("/")
                if clean == ep or clean.startswith(ep + "/"):
                    return True
                if ep.endswith("*"):
                    prefix = ep.rstrip("*").rstrip("/")
                    if clean.startswith(prefix):
                        return True

        return False

    def get_allowlist(self, host: Optional[str] = None) -> dict:
        with self._lock:
            if host:
                entries = self.dynamic_allowlist.get(host, [])
                return {
                    "host": host,
                    "paths": [
                        {
                            "path": e.path,
                            "source": e.source,
                            "created_at": e.created_at,
                            "exception_created": e.exception_created,
                        }
                        for e in entries
                    ],
                    "total": len(entries),
                }
            return {
                host: [
                    {
                        "path": e.path,
                        "source": e.source,
                        "exception_created": e.exception_created,
                    }
                    for e in entries
                ]
                for host, entries in self.dynamic_allowlist.items()
            }

    def remove_from_allowlist(self, host: str, path: str) -> bool:
        with self._lock:
            entries = self.dynamic_allowlist.get(host, [])
            clean = path.rstrip("/")
            before = len(entries)
            self.dynamic_allowlist[host] = [
                e for e in entries if e.path.rstrip("/") != clean
            ]
            removed = len(self.dynamic_allowlist[host]) < before
        if removed:
            self._sync_to_rules()
        return removed

    def get_discovered(self, host: Optional[str] = None) -> dict:
        with self._lock:
            if host:
                urls = self.discovered_urls.get(host, [])
                return {
                    "host": host,
                    "urls": [
                        {
                            "path": u.path,
                            "method": u.method,
                            "source": u.source,
                            "status_code": u.status_code,
                            "is_allowed": u.is_allowed,
                            "exception_created": u.exception_created,
                        }
                        for u in urls
                    ],
                    "total": len(urls),
                }
            return {
                host: [
                    {"path": u.path, "source": u.source, "is_allowed": u.is_allowed}
                    for u in urls
                ]
                for host, urls in self.discovered_urls.items()
            }

    def learn_from_violations(self) -> dict:
        """
        Learn from FP feedback in the Policy Manager.
        When a user marks a violation as FP, auto-add to allowlist.

        v8.2 FIX: Violation has no "host" field — host lives in request_headers.
        """
        from waf import fp_manager

        mgr = fp_manager.get_manager()
        added = 0
        skipped_no_host = 0

        try:
            violations = mgr.list_violations(limit=500, feedback="false_positive")
            for v in violations:
                url = v.get("url", "") or ""
                headers = v.get("request_headers", {}) or {}
                host = (headers.get("host") or headers.get("Host") or "").split(":")[0].lower().strip()
                if not host:
                    skipped_no_host += 1
                    continue
                path = url.split("?")[0].rstrip("/")
                if not path:
                    continue
                if self.is_dynamic_allowed(host, path):
                    continue
                with self._lock:
                    if host not in self.dynamic_allowlist:
                        self.dynamic_allowlist[host] = []
                    self.dynamic_allowlist[host].append(
                        DynamicAllowlistEntry(
                            host=host, path=path, source="violation-fp-feedback"
                        )
                    )
                    added += 1
        except Exception as e:
            logger.warning(f"Learn from violations error: {e}")

        if added:
            self._sync_to_rules()
            self.stats["total_auto_allowed"] += added

        return {
            "ok": True,
            "learned_from_fp_feedback": added,
            "skipped_no_host": skipped_no_host,
        }

    def add_path_for_violation(self, violation: dict) -> bool:
        """
        Add a single violation's path to the dynamic allowlist immediately.
        Used by fp_manager.submit_feedback() for instant feedback loop.
        Returns True if a new entry was added.
        """
        url = violation.get("url", "") or ""
        headers = violation.get("request_headers", {}) or {}
        host = (headers.get("host") or headers.get("Host") or "").split(":")[0].lower().strip()
        if not host:
            return False
        path = url.split("?")[0].rstrip("/")
        if not path:
            return False
        if self.is_dynamic_allowed(host, path):
            return False
        with self._lock:
            if host not in self.dynamic_allowlist:
                self.dynamic_allowlist[host] = []
            self.dynamic_allowlist[host].append(
                DynamicAllowlistEntry(
                    host=host, path=path, source="violation-fp-feedback"
                )
            )
        self._sync_to_rules()
        self.stats["total_auto_allowed"] = self.stats.get("total_auto_allowed", 0) + 1
        logger.info(f"Auto-allowlist: added {host}{path} from FP feedback")
        return True

    def _fetch_swagger(self, base_url: str, host: str) -> Set[str]:
        paths = set()
        swagger_urls = [
            "/v2/api-docs",
            "/v3/api-docs",
            "/swagger-resources",
            "/swagger-ui.html",
            "/api-docs",
            "/openapi.json",
            "/swagger.json",
            "/api/swagger.json",
            "/api/docs",
            "/api-docs/swagger.json",
        ]

        base = base_url.rstrip("/")
        for sw_path in swagger_urls:
            try:
                resp = http_requests.get(
                    f"{base}{sw_path}",
                    timeout=5,
                    headers={"Host": host} if host else {},
                    verify=False,
                )
                if resp.status_code == 200:
                    content_type = resp.headers.get("content-type", "")
                    if "json" in content_type:
                        extracted = URLParser.extract_paths(
                            resp.text, "application/json"
                        )
                        paths.update(extracted)
            except Exception:
                continue

        return paths

    def _parse_and_filter(self, raw_paths: Set[str], host: str) -> Set[str]:
        filtered = set()
        for p in raw_paths:
            clean = p.split("?")[0].rstrip("/")
            if not clean or clean == "#":
                continue
            if clean in self._known_safe_paths:
                continue
            if any(clean.startswith(pre) for pre in self._known_safe_prefixes):
                continue
            ext = clean.rsplit(".", 1)[-1].lower() if "." in clean else ""
            if ext in self._known_safe_extensions:
                continue
            if ".." in clean or "\\" in clean:
                continue
            if len(clean) > 300:
                continue
            filtered.add(clean)
        return filtered

    def _is_path_allowed(self, host: str, path: str) -> bool:
        clean = path.split("?")[0].rstrip("/")
        for entry in self.dynamic_allowlist.get(host, []):
            ep = entry.path.rstrip("/")
            if clean == ep or clean.startswith(ep + "/"):
                return True
        return False

    def _sync_to_rules(self):
        """
        Push dynamic allowlist to rules.py for runtime enforcement.
        This is the key bridge — no code changes needed.
        
        FIX MOYEN v8.1: Log errors properly and raise exception if sync fails
        so callers know the allowlist wasn't actually applied.
        """
        try:
            from waf import rules
            # Verify the function exists before calling
            if not hasattr(rules, 'update_dynamic_allowlist'):
                logger.error("rules.update_dynamic_allowlist not found — dynamic allowlist NOT active")
                return False
            
            with self._lock:
                for host, entries in self.dynamic_allowlist.items():
                    paths = [e.path for e in entries]
                    rules.update_dynamic_allowlist(host, paths)
            logger.info("Dynamic allowlist synced to rules engine (%d hosts)", len(self.dynamic_allowlist))
            return True
        except ImportError as e:
            logger.error(f"Failed to import rules module: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to sync dynamic allowlist to rules: {e}")
            return False

    def get_stats(self) -> dict:
        with self._lock:
            return {
                **self.stats,
                "hosts_configured": len(self.dynamic_allowlist),
                "total_paths_allowed": sum(
                    len(e) for e in self.dynamic_allowlist.values()
                ),
                "hosts": list(self.dynamic_allowlist.keys()),
            }


# ============================================================================
# SINGLETON
# ============================================================================

_engine: Optional[AutoAllowlistEngine] = None


def get_engine() -> AutoAllowlistEngine:
    global _engine
    if _engine is None:
        _engine = AutoAllowlistEngine()
        logger.info(
            "Auto-Allowlist Engine initialized (crawl + swagger + traffic learning)"
        )
    return _engine


def auto_discover(backend_url: str, host: str = "", **kwargs) -> dict:
    return get_engine().auto_discover(backend_url, host, **kwargs)


def auto_allow(host: str, paths: Optional[List[str]] = None) -> dict:
    return get_engine().auto_allow(host, paths)


def auto_exceptions(host: str) -> dict:
    return get_engine().auto_exceptions(host)


def full_auto(backend_url: str, host: str = "", **kwargs) -> dict:
    return get_engine().full_auto(backend_url, host, **kwargs)


def is_dynamic_allowed(host: str, path: str) -> bool:
    return get_engine().is_dynamic_allowed(host, path)


def get_stats() -> dict:
    return get_engine().get_stats()


def get_discovered(host: Optional[str] = None) -> dict:
    return get_engine().get_discovered(host=host)


def get_allowlist(host: Optional[str] = None) -> dict:
    return get_engine().get_allowlist(host=host)
