#!/usr/bin/env python3
"""
BeeWAF FP Exception Auto-Populator
====================================

Populates the FP Manager (F5 ASM) with exceptions auto-generated from
scraped application routes. This replaces manual exception creation.

Workflow:
  1. Scrape routes: python scripts/scrape_backend_routes.py
  2. Populate FP: python scripts/populate_fp_exceptions.py
  3. Restart BeeWAF → all known routes are FP-protected

Usage:
    python scripts/populate_fp_exceptions.py
    python scripts/populate_fp_exceptions.py --dry-run
    python scripts/populate_fp_exceptions.py --force
"""

import os
import sys
import json
import time

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from waf import route_registry
from waf import fp_manager

# Categories that commonly trigger FPs on legitimate app traffic.
# NOTE: regex-sqli and regex-xss are deliberately NOT listed here. Bypassing
# them at scope level would let a real SQLi/XSS through whenever the URL
# matches a known route. If date/email patterns trigger SQLi rules, fix the
# rule rather than whitelisting the URL. RouteRegistry already refuses to
# bypass severe categories at runtime; we keep fp_manager consistent.
_FP_CATEGORIES = [
    "regex-rce",
    "regex-injection",
    "regex-encoding_evasion",
    "regex-sensitive_data",
    "regex-cve_2025_v5",
    "regex-idor_access",
    "regex-cms",
    "regex-ldap",
    "regex-path-traversal",
]

# Upload endpoints that need full RCE bypass (CSV/lot data triggers patterns)
_UPLOAD_KEYWORDS = ["uploadanalyse", "uploadanaly", "upload"]


def populate_fp_exceptions(dry_run=False, force=False):
    """
    Auto-populate FP Manager with exceptions from scraped routes.

    Creates exceptions for:
    1. All backend API endpoints (per project)
    2. All SPA frontend routes (per project)
    3. Upload endpoints (special handling for CSV/lot data)
    """
    registry = route_registry.get_registry()
    manager = fp_manager.get_manager()

    stats = registry.get_route_stats()
    print(f"📊 RouteRegistry stats: {json.dumps(stats, indent=2)}")

    # Get existing exceptions
    existing = manager.list_exceptions()
    existing_count = len([e for e in existing if e.get("source") == "route_scraper"])
    print(f"📋 Existing scraper-sourced exceptions: {existing_count}")

    if existing_count > 0 and not force:
        print("⚠️  Exceptions already exist. Use --force to overwrite.")
        return

    # Clear old scraper exceptions if force
    if force and existing_count > 0:
        for exc in existing:
            if exc.get("source") == "route_scraper":
                manager.delete_exception(exc["exception_id"])
        print(f"🗑️  Cleared {existing_count} old scraper exceptions")

    exceptions_created = 0

    # ── 1. Backend API exceptions (per project) ──
    # Auto-discover all backend projects from the registry
    backend_projects = set()
    for r in registry._routes:
        if r.route_type == "backend":
            backend_projects.add(r.project)

    for project in sorted(backend_projects):
        project_routes = [
            r for r in registry._routes
            if r.project == project and r.route_type == "backend"
        ]
        if not project_routes:
            continue

        # Extract unique path prefixes
        prefixes = set()
        for r in project_routes:
            parts = r.path.strip("/").split("/")
            if len(parts) >= 2:
                prefix = "/" + "/".join(parts[:2])
            else:
                prefix = r.path
            prefixes.add(prefix)

        # FIX BLOCKER B1: PolicyException.matches() treats scope_value as a single
        # regex pattern, so comma-joining prefixes produced exceptions that never
        # matched. Create one exception per prefix instead.
        exc_desc_template = (
            f"API endpoint prefix from {project} "
            f"(auto-generated from source code scraping)"
        )

        if dry_run:
            for prefix in sorted(prefixes):
                exc_name = f"Auto: {project} API {prefix}"
                print(f"  [DRY RUN] Would create: {exc_name}")
                exceptions_created += 1
            continue

        for prefix in sorted(prefixes):
            exc_name = f"Auto: {project} API {prefix}"
            # Match the prefix and anything below it: "/api/users" and "/api/users/123"
            # PolicyException SCOPE_URL_WILDCARD anchors with ^...$, so we add /.* explicitly.
            scope_value = prefix.rstrip("/") + "*"
            manager.create_exception(
                name=exc_name,
                scope_type=fp_manager.SCOPE_URL_WILDCARD,
                scope_value=scope_value,
                signature_filter=_FP_CATEGORIES,
                description=exc_desc_template,
                created_by="route_scraper",
                auto_approve=True,
                source="route_scraper",
                learning_score=1.0,
            )
            exceptions_created += 1
        print(f"  ✅ Created {len(prefixes)} exceptions for {project} ({len(project_routes)} routes covered)")

    # ── 2. SPA Frontend route exceptions (per project) ──
    # Auto-discover all frontend projects
    frontend_projects = set()
    for r in registry._routes:
        if r.route_type == "frontend":
            frontend_projects.add(r.project)

    for project in sorted(frontend_projects):
        project_routes = [
            r for r in registry._routes
            if r.project == project and r.route_type == "frontend"
        ]
        if not project_routes:
            continue

        # Extract module-level prefixes
        prefixes = set()
        for r in project_routes:
            parts = r.path.strip("/").split("/")
            if len(parts) >= 2:
                prefix = "/" + "/".join(parts[:2])
            else:
                prefix = r.path
            prefixes.add(prefix)

        exc_desc_template = (
            f"Angular SPA route prefix from {project} "
            f"(auto-generated from source code scraping)"
        )

        if dry_run:
            for prefix in sorted(prefixes):
                exc_name = f"Auto: {project} SPA {prefix}"
                print(f"  [DRY RUN] Would create: {exc_name}")
                exceptions_created += 1
            continue

        for prefix in sorted(prefixes):
            exc_name = f"Auto: {project} SPA {prefix}"
            scope_value = prefix.rstrip("/") + "*"
            manager.create_exception(
                name=exc_name,
                scope_type=fp_manager.SCOPE_URL_WILDCARD,
                scope_value=scope_value,
                signature_filter=_FP_CATEGORIES,
                description=exc_desc_template,
                created_by="route_scraper",
                auto_approve=True,
                source="route_scraper",
                learning_score=1.0,
            )
            exceptions_created += 1
        print(f"  ✅ Created {len(prefixes)} SPA exceptions for {project} ({len(project_routes)} routes covered)")

    # ── 3. Upload endpoint special exceptions (one per endpoint) ──
    # Note: regex-cmdi is intentionally NOT bypassed here either. CSV/lot data
    # should not contain shell metacharacters; if it does, the regex needs
    # tightening, not the URL whitelisted.
    upload_endpoints = registry.get_upload_endpoints()
    if upload_endpoints:
        for endpoint in sorted(upload_endpoints):
            exc_name = f"Auto: Upload endpoint {endpoint}"
            exc_desc = (
                f"Upload endpoint accepting CSV/lot analysis data. "
                f"Naturally contains patterns that look like injections "
                f"(chemical formulas, lot names, etc.)."
            )
            if dry_run:
                print(f"  [DRY RUN] Would create: {exc_name}")
                exceptions_created += 1
                continue
            scope_value = endpoint.rstrip("/") + "*"
            manager.create_exception(
                name=exc_name,
                scope_type=fp_manager.SCOPE_URL_WILDCARD,
                scope_value=scope_value,
                signature_filter=_FP_CATEGORIES,
                description=exc_desc,
                created_by="route_scraper",
                auto_approve=True,
                source="route_scraper",
                learning_score=1.0,
            )
            exceptions_created += 1
        print(f"  ✅ Created {len(upload_endpoints)} upload endpoint exceptions")

    # ── Summary ──
    print(f"\n{'='*60}")
    print(f"🎉 FP Exception Auto-Population Complete")
    print(f"{'='*60}")
    print(f"  Exceptions created: {exceptions_created}")
    print(f"  Total routes covered: {stats['total_routes']}")
    print(f"  Total safe paths: {stats['safe_paths']}")
    print(f"  Total safe prefixes: {stats['safe_prefixes']}")

    if not dry_run:
        manager.force_save()
        print(f"  Policy saved to: {fp_manager.POLICY_FILE}")

    return exceptions_created


def main():
    dry_run = "--dry-run" in sys.argv
    force = "--force" in sys.argv

    print("="*60)
    print("🐝 BeeWAF FP Exception Auto-Populator")
    print("="*60)
    print()

    populate_fp_exceptions(dry_run=dry_run, force=force)

    print()
    print("💡 Next steps:")
    print("  1. Restart BeeWAF to load new exceptions")
    print("  2. Test: curl http://localhost:8000/fp-dashboard/api/route-registry/fp-exceptions")
    print("  3. Monitor: curl http://localhost:8000/fp-dashboard/api/violation-stats")


if __name__ == "__main__":
    main()
