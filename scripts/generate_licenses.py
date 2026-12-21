#!/usr/bin/env python3
"""Generate third-party license & NOTICE bundles for secret-git releases.

Uses only Python 3 stdlib + `cargo metadata --locked` + `browser-extension/package-lock.json`
so CI and local builds require zero extra external tools or marketplace actions.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

DISALLOWED_SUBSTRINGS = ("GPL", "AGPL", "LGPL", "SSPL", "BUSL")
LICENSE_GLOBS = ("LICENSE*", "LICENCE*", "COPYING*", "NOTICE*")


def run_cargo_metadata(repo_root: Path) -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def collect_rust_runtime_deps(metadata: dict, root_pkg_name: str) -> list[dict]:
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}

    root_id = next(
        (p["id"] for p in metadata["packages"] if p["name"] == root_pkg_name),
        None,
    )
    if root_id is None:
        raise RuntimeError(f"Cargo package '{root_pkg_name}' not found in workspace")

    visited: set[str] = set()
    stack = [root_id]
    while stack:
        pkg_id = stack.pop()
        if pkg_id in visited:
            continue
        visited.add(pkg_id)
        node = nodes.get(pkg_id, {})
        for dep in node.get("deps", []):
            # Exclude dev-only dependencies (keep normal and build deps)
            kinds = [dk.get("kind") for dk in dep.get("dep_kinds", [])]
            if kinds and all(k == "dev" for k in kinds):
                continue
            stack.append(dep["pkg"])

    workspace_ids = set(metadata.get("workspace_members", []))
    third_party = [
        packages[pid]
        for pid in visited
        if pid not in workspace_ids and pid in packages
    ]
    third_party.sort(key=lambda p: (p["name"], p["version"]))
    return third_party


def read_license_files(directory: Path) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not directory.is_dir():
        return found
    seen: set[Path] = set()
    for pattern in LICENSE_GLOBS:
        for path in sorted(directory.glob(pattern)):
            if path.is_file() and path not in seen:
                seen.add(path)
                try:
                    text = path.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    continue
                if text:
                    found.append((path.name, text))
    return found


def collect_npm_runtime_deps(ext_dir: Path) -> list[dict]:
    lock_path = ext_dir / "package-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})

    deps: list[dict] = []
    for rel_path, info in sorted(packages.items()):
        if not rel_path or info.get("dev", False):
            continue
        name = rel_path.split("node_modules/")[-1]
        pkg_dir = ext_dir / rel_path
        lic = info.get("license")
        if not lic:
            pkg_json = pkg_dir / "package.json"
            if pkg_json.is_file():
                try:
                    lic = json.loads(pkg_json.read_text(encoding="utf-8")).get("license")
                except OSError:
                    lic = None
        deps.append(
            {
                "name": name,
                "version": info.get("version", "unknown"),
                "license": lic or "UNKNOWN",
                "dir": pkg_dir,
            }
        )
    return deps


def validate_license(name: str, version: str, lic: str | None) -> str:
    if not lic or lic.strip().upper() == "UNKNOWN":
        raise RuntimeError(f"Dependency {name}@{version} is missing SPDX license metadata")
    # Support SPDX disjunctive expressions (`A OR B`, legacy `A / B`): compliant if any option is permissive.
    normalized = lic.replace(" / ", " OR ")
    alternatives = [alt.strip("() ") for alt in normalized.split(" OR ")]
    for alt in alternatives:
        upper = alt.upper()
        if not any(bad in upper for bad in DISALLOWED_SUBSTRINGS):
            return lic
    raise RuntimeError(
        f"Disallowed copyleft/non-permissive license on {name}@{version}: {lic}"
    )


def render_section(title: str, entries: list[dict], check_only: bool) -> str:
    lines = [f"================================================================================", title, "================================================================================", ""]
    for entry in entries:
        lic = validate_license(entry["name"], entry["version"], entry.get("license"))
        if check_only:
            continue
        lines.append(f"Package : {entry['name']} {entry['version']}")
        lines.append(f"License : {lic}")
        if entry.get("repository"):
            lines.append(f"Source  : {entry['repository']}")
        files = read_license_files(entry["dir"])
        if files:
            for fname, text in files:
                lines.append(f"--- {fname} ---")
                lines.append(text)
        else:
            lines.append("(No standalone LICENSE/NOTICE file bundled in package directory)")
        lines.append("")
        lines.append("--------------------------------------------------------------------------------")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate third-party license bundles.")
    parser.add_argument(
        "--target",
        choices=("cli", "extension", "all"),
        default="all",
        help="Which distribution artifact to collect licenses for.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output file path (prints summary if omitted).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Audit licenses only (fails on missing or copyleft licenses).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    metadata = run_cargo_metadata(repo_root)

    sections: list[str] = [
        "THIRD-PARTY SOFTWARE NOTICES AND LICENSES",
        "This file was generated automatically from Cargo.lock and package-lock.json.",
        "",
    ]

    if args.target in ("cli", "all"):
        cli_crates = collect_rust_runtime_deps(metadata, "secret-git-cli")
        entries = [
            {
                "name": p["name"],
                "version": p["version"],
                "license": p.get("license"),
                "repository": p.get("repository"),
                "dir": Path(p["manifest_path"]).parent,
            }
            for p in cli_crates
        ]
        sections.append(render_section("Rust Crates (secret-git-cli)", entries, args.check))
        print(f"[licenses] secret-git-cli: {len(entries)} third-party crates verified")

    if args.target in ("extension", "all"):
        wasm_crates = collect_rust_runtime_deps(metadata, "secret-git-wasm")
        wasm_entries = [
            {
                "name": p["name"],
                "version": p["version"],
                "license": p.get("license"),
                "repository": p.get("repository"),
                "dir": Path(p["manifest_path"]).parent,
            }
            for p in wasm_crates
        ]
        npm_entries = collect_npm_runtime_deps(repo_root / "browser-extension")
        sections.append(
            render_section("Rust Crates Compiled into WASM (secret-git-wasm)", wasm_entries, args.check)
        )
        sections.append(
            render_section("npm Runtime Dependencies (browser-extension)", npm_entries, args.check)
        )
        print(
            f"[licenses] extension: {len(wasm_entries)} WASM crates + {len(npm_entries)} npm runtime deps verified"
        )

    if args.output and not args.check:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("\n".join(sections), encoding="utf-8")
        print(f"[licenses] wrote {args.output}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
