#!/usr/bin/env python3
"""
BeeWAF Route Scraper — Extract ALL routes from application source code.

Scrapes routes from:
- idts_back (Spring Boot Java)
- kairos_back (Spring Boot Java)
- idts_front (Angular)
- kairos_front (Angular)

Generates a unified route database for BeeWAF FP management.

Usage:
    python scripts/scrape_backend_routes.py
    python scripts/scrape_backend_routes.py --output waf/route_database.json
"""

import os
import re
import json
import sys
from pathlib import Path
from collections import defaultdict

# Project root
PFE_DIR = "/home/kali/pfe"
BEEWAF_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Output
DEFAULT_OUTPUT = os.path.join(BEEWAF_DIR, "waf", "route_database.json")


def scrape_java_spring_controllers(project_dir):
    """Extract routes from Java Spring Boot @RestController/@Controller classes."""
    routes = []
    controllers_dir = None

    # Find controllers directory — prefer src/ over bin/src/ (compiled)
    for root, dirs, files in os.walk(project_dir):
        if "controllers" in root and "src" in root and "/bin/" not in root:
            controllers_dir = root
            break

    # Fallback: try known Spring Boot paths
    if not controllers_dir:
        for subdir in ["src/main/java", "src"]:
            test_dir = os.path.join(project_dir, subdir)
            for r, d, f in os.walk(test_dir):
                if "controllers" in r:
                    controllers_dir = r
                    break
            if controllers_dir:
                break

    if not controllers_dir or not os.path.exists(controllers_dir):
        return routes

    for java_file in Path(controllers_dir).glob("*.java"):
        content = java_file.read_text(encoding="utf-8", errors="ignore")

        # Extract class-level @RequestMapping — handle value=, quotes, no-quotes
        class_mapping = ""
        class_patterns = [
            r'@RequestMapping\s*\(\s*value\s*=\s*["\']([^"\']*)["\']',
            r'@RequestMapping\s*\(\s*["\']([^"\']*)["\']',
        ]
        for cp in class_patterns:
            class_match = re.search(cp, content, re.DOTALL)
            if class_match:
                class_mapping = class_match.group(1).strip("/")
                break

        # Find controller name — handle @RestController/line break/public class
        class_name_match = re.search(
            r"(?:@RestController|@Controller)\s*\n?\s*public\s+class\s+(\w+)", content, re.DOTALL
        )
        if not class_name_match:
            class_name_match = re.search(
                r"(?:@RestController|@Controller).*?class\s+(\w+)", content, re.DOTALL
            )
        controller_name = class_name_match.group(1) if class_name_match else java_file.stem

        # Extract method-level mappings
        method_patterns = [
            # @GetMapping("/path") or @GetMapping(value = "/path")
            (r'@GetMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)["\']', "GET"),
            (r'@PostMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)["\']', "POST"),
            (r'@PutMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)["\']', "PUT"),
            (r'@DeleteMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)["\']', "DELETE"),
            (r'@PatchMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']*)["\']', "PATCH"),
            # @RequestMapping(value = "/path", method = RequestMethod.GET)
            (
                r'@RequestMapping\s*\(\s*value\s*=\s*["\']([^"\']*)["\'].*?method\s*=\s*(?:RequestMethod\.)?(\w+)',
                None,
            ),
            # @RequestMapping("/path") — default is all methods
            (r'@RequestMapping\s*\(\s*["\']([^"\']*)["\']', None),
        ]

        for pattern, default_method in method_patterns:
            for match in re.finditer(pattern, content, re.DOTALL):
                path = match.group(1).strip("/")
                method = default_method
                if default_method is None and len(match.groups()) > 1 and match.group(2):
                    method = match.group(2).upper()
                if method is None:
                    method = "ALL"

                full_path = f"/{class_mapping}/{path}".replace("//", "/").rstrip("/")
                if full_path == "/":
                    full_path = f"/{class_mapping}" if class_mapping else "/"

                # Normalize: avoid duplicate paths like /auth/auth when class_mapping=auth and path=auth
                # This happens when both @RequestMapping("auth") and @RequestMapping("auth") exist
                parts = full_path.strip("/").split("/")
                if len(parts) >= 2 and parts[-1] == parts[-2]:
                    full_path = "/" + "/".join(parts[:-1])

                routes.append(
                    {
                        "path": full_path,
                        "method": method,
                        "source": f"{controller_name}",
                        "project": os.path.basename(project_dir),
                        "type": "backend",
                    }
                )

    return routes


def scrape_angular_routes(project_dir):
    """Extract routes from Angular routing modules."""
    routes = []
    prefix_map = {}

    # Find all routing files
    for routing_file in Path(project_dir).glob("**/*routing*.ts"):
        content = routing_file.read_text(encoding="utf-8", errors="ignore")

        # Determine route prefix from file path
        rel_path = routing_file.relative_to(project_dir)
        parts = rel_path.parts

        # Extract module prefix
        module_name = None
        for p in parts:
            if "module" in p.lower() and "routing" not in p.lower():
                module_name = p.replace("-routing.module.ts", "").replace(
                    ".routing.ts", ""
                )
                break

        # Extract path prefix from children array structure
        # Look for: { path: 'admin', loadChildren: ... }
        parent_match = re.search(
            r"path\s*:\s*['\"]([^'\"]*)['\"].*?loadChildren", content, re.DOTALL
        )
        parent_path = parent_match.group(1) if parent_match else ""

        # Extract all child routes
        child_matches = re.finditer(
            r"path\s*:\s*['\"]([^'\"]*)['\"]", content
        )

        for child_match in child_matches:
            path = child_match.group(1)
            if path in ("", "**"):
                continue

            full_path = f"/{parent_path}/{path}".replace("//", "/").rstrip("/")

            routes.append(
                {
                    "path": full_path,
                    "method": "GET",
                    "source": f"Angular/{routing_file.name}",
                    "project": os.path.basename(project_dir),
                    "type": "frontend",
                }
            )

    return routes


def extract_route_prefixes(routes):
    """Extract common path prefixes for efficient matching."""
    prefix_counts = defaultdict(int)
    for route in routes:
        parts = route["path"].strip("/").split("/")
        for i in range(1, min(len(parts) + 1, 4)):
            prefix = "/" + "/".join(parts[:i])
            prefix_counts[prefix] += 1
    return dict(prefix_counts)


def scrape_all():
    """
    Auto-discover and scrape routes from ALL projects in /home/kali/pfe/.

    Auto-detects:
    - Spring Boot Java projects (has src/**/controllers/*.java)
    - Angular projects (has src/**/*routing*.ts)

    No manual configuration needed — just add your project to /home/kali/pfe/
    and the scraper will find it automatically.
    """
    all_routes = []

    # Auto-discover projects from PFE_DIR env var or default to /home/kali/pfe/
    # On production server, set PFE_DIR=/opt/beewaf-projects
    pfe_dir = os.environ.get("BEEWAF_PROJECTS_DIR", "/home/kali/pfe")
    if not os.path.exists(pfe_dir):
        # Fallback: try /opt/beewaf-projects (production server)
        pfe_dir = "/opt/beewaf-projects"
    if not os.path.exists(pfe_dir):
        print(f"⚠️  Projects directory not found: {pfe_dir}")
        print("   Set BEEWAF_PROJECTS_DIR env var to override")
        return all_routes

    for project_dir in sorted(os.listdir(pfe_dir)):
        full_path = os.path.join(pfe_dir, project_dir)
        if not os.path.isdir(full_path):
            continue

        # Skip non-project directories
        if project_dir in ("beewaf", ".git", ".idea", ".vscode", ".kaggle"):
            continue

        # Detect Java Spring Boot project
        java_controllers = None
        for root, dirs, files in os.walk(full_path):
            if "controllers" in root and "src" in root and "/bin/" not in root:
                java_files = [f for f in files if f.endswith(".java")]
                if java_files:
                    java_controllers = root
                    break

        if java_controllers:
            print(f"🔍 Detected Java project: {project_dir}")
            routes = scrape_java_spring_controllers(full_path)
            if routes:
                all_routes.extend(routes)
                print(f"   ✅ {len(routes)} routes scraped")
            continue

        # Detect Angular project
        angular_routing = None
        for root, dirs, files in os.walk(full_path):
            if "src" in root:
                routing_files = [f for f in files if "routing" in f and f.endswith(".ts")]
                if routing_files:
                    angular_routing = full_path
                    break

        if angular_routing:
            print(f"🔍 Detected Angular project: {project_dir}")
            routes = scrape_angular_routes(full_path)
            if routes:
                all_routes.extend(routes)
                print(f"   ✅ {len(routes)} routes scraped")
            continue

        # Skip if no known project type
        has_src = os.path.exists(os.path.join(full_path, "src"))
        has_package = os.path.exists(os.path.join(full_path, "package.json"))
        has_pom = os.path.exists(os.path.join(full_path, "pom.xml"))
        if has_src or has_package or has_pom:
            print(f"⚠️  Skipping {project_dir} (unknown project type)")

    if not all_routes:
        print("⚠️  No projects found with scrapable routes")
        return all_routes

    # FIX FAIBLE v8.1: Deduplicate routes to avoid redundant entries
    seen = set()
    unique_routes = []
    for r in all_routes:
        key = (r["path"], r["method"], r["project"])
        if key not in seen:
            seen.add(key)
            unique_routes.append(r)
    
    dup_count = len(all_routes) - len(unique_routes)
    if dup_count > 0:
        print(f"🧹 Deduplicated: removed {dup_count} duplicate routes ({len(all_routes)} → {len(unique_routes)})")
    
    return unique_routes


def generate_fp_exceptions(routes):
    """Generate FP exceptions from scraped routes."""
    exceptions = []

    # Group by project
    by_project = defaultdict(list)
    for r in routes:
        by_project[r["project"]].append(r)

    # Backend routes → path exceptions
    for project, project_routes in by_project.items():
        backend_routes = [r for r in project_routes if r["type"] == "backend"]
        if not backend_routes:
            continue

        # Extract unique paths
        paths = set()
        for r in backend_routes:
            paths.add(r["path"])

        # Create a single exception per route prefix
        prefixes = set()
        for path in sorted(paths):
            parts = path.strip("/").split("/")
            if len(parts) >= 2:
                prefix = "/" + "/".join(parts[:2])
            else:
                prefix = path
            prefixes.add(prefix)

        exceptions.append(
            {
                "project": project,
                "type": "backend_paths",
                "prefixes": sorted(prefixes),
                "route_count": len(paths),
                "description": f"All API endpoints from {project}",
            }
        )

    # Frontend routes → SPA path exceptions
    for project, project_routes in by_project.items():
        frontend_routes = [r for r in project_routes if r["type"] == "frontend"]
        if not frontend_routes:
            continue

        # Extract module-level prefixes
        prefixes = set()
        for r in frontend_routes:
            parts = r["path"].strip("/").split("/")
            if len(parts) >= 2:
                prefix = "/" + "/".join(parts[:2])
            else:
                prefix = r["path"]
            prefixes.add(prefix)

        exceptions.append(
            {
                "project": project,
                "type": "spa_routes",
                "prefixes": sorted(prefixes),
                "route_count": len(frontend_routes),
                "description": f"All Angular SPA routes from {project}",
            }
        )

    return exceptions


def main():
    print("=" * 70)
    print("🐝 BeeWAF Route Scraper")
    print("=" * 70)
    print()

    all_routes = scrape_all()
    print(f"\n📊 Total routes scraped: {len(all_routes)}")

    # Generate FP exceptions
    exceptions = generate_fp_exceptions(all_routes)
    print(f"📋 FP exception groups generated: {len(exceptions)}")

    # Build output
    projects_dir = os.environ.get("BEEWAF_PROJECTS_DIR", "/opt/beewaf-projects")
    from datetime import datetime
    output = {
        "version": "1.0",
        "generated_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_projects": {
            p: os.path.join(projects_dir, p)
            for p in ("idts_back", "idts_front", "kairos_back", "kairos_front",
                      "association_back", "association_front")
        },
        "routes": all_routes,
        "fp_exceptions": exceptions,
        "stats": {
            "total_routes": len(all_routes),
            "backend_routes": len([r for r in all_routes if r["type"] == "backend"]),
            "frontend_routes": len([r for r in all_routes if r["type"] == "frontend"]),
            "by_project": {
                p: len([r for r in all_routes if r["project"] == p])
                for p in set(r["project"] for r in all_routes)
            },
        },
    }

    # Write output
    output_file = DEFAULT_OUTPUT
    if len(sys.argv) > 1:
        output_file = sys.argv[1]

    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\n💾 Route database saved to: {output_file}")
    print(f"📊 Stats: {json.dumps(output['stats'], indent=2)}")

    return output


if __name__ == "__main__":
    main()
