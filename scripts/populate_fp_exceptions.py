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

# Categories that commonly trigger FPs on legitimate app traffic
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
    "regex-sqli",  # Date patterns like 2026-03-14
    "regex-xss",  # @ in emails, pipe in params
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

        exc_name = f"Auto: {project} API endpoints"
        exc_desc = (
            f"All {len(project_routes)} API endpoints from {project} "
            f"(auto-generated from source code scraping)"
        )

        if dry_run:
            print(f"  [DRY RUN] Would create: {exc_name}")
            print(f"    Prefixes: {sorted(prefixes)[:5]}...")
            exceptions_created += 1
            continue

        manager.create_exception(
            name=exc_name,
            scope_type=fp_manager.SCOPE_URL_WILDCARD,
            scope_value=",".join(sorted(prefixes)),
            signature_filter=_FP_CATEGORIES,
            description=exc_desc,
            created_by="route_scraper",
            auto_approve=True,
            source="route_scraper",
            learning_score=1.0,
        )
        exceptions_created += 1
        print(f"  ✅ Created: {exc_name} ({len(prefixes)} prefixes, {len(project_routes)} routes)")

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

        exc_name = f"Auto: {project} SPA routes"
        exc_desc = (
            f"All {len(project_routes)} Angular SPA routes from {project} "
            f"(auto-generated from source code scraping)"
        )

        if dry_run:
            print(f"  [DRY RUN] Would create: {exc_name}")
            print(f"    Prefixes: {sorted(prefixes)[:5]}...")
            exceptions_created += 1
            continue

        manager.create_exception(
            name=exc_name,
            scope_type=fp_manager.SCOPE_URL_WILDCARD,
            scope_value=",".join(sorted(prefixes)),
            signature_filter=_FP_CATEGORIES,
            description=exc_desc,
            created_by="route_scraper",
            auto_approve=True,
            source="route_scraper",
            learning_score=1.0,
        )
        exceptions_created += 1
        print(f"  ✅ Created: {exc_name} ({len(prefixes)} prefixes, {len(project_routes)} routes)")

    # ── 3. Upload endpoint special exception ──
    upload_endpoints = registry.get_upload_endpoints()
    if upload_endpoints:
        exc_name = "Auto: Upload endpoints (CSV/lot data)"
        exc_desc = (
            f"Upload endpoints that accept CSV/lot analysis data. "
            f"These endpoints naturally contain patterns that look like injections "
            f"(chemical formulas, lot names, etc.). "
            f"Endpoints: {', '.join(sorted(upload_endpoints))}"
        )

        if dry_run:
            print(f"  [DRY RUN] Would create: {exc_name}")
            exceptions_created += 1
        else:
            manager.create_exception(
                name=exc_name,
                scope_type=fp_manager.SCOPE_URL_WILDCARD,
                scope_value=",".join(sorted(upload_endpoints)),
                signature_filter=_FP_CATEGORIES + ["regex-cmdi"],  # Extra: command injection
                description=exc_desc,
                created_by="route_scraper",
                auto_approve=True,
                source="route_scraper",
                learning_score=1.0,
            )
            exceptions_created += 1
            print(f"  ✅ Created: {exc_name} ({len(upload_endpoints)} endpoints)")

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
