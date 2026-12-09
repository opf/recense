#!/usr/bin/env python3
"""Compare candidate recense-worker JSONL events against pinned Syft and Grype outputs.

Usage:
  python3 scripts/verify-parity.py --ref-syft syft.json --ref-grype grype.json --candidate events.jsonl
  python3 scripts/verify-parity.py --ref-syft syft.json --ref-findings findings.jsonl --candidate events.jsonl
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any


def _sorted_unique(values: list[str] | None) -> tuple[str, ...]:
    return tuple(sorted(set(values or ())))


def _load_ref_packages(path: Path) -> Counter[tuple[Any, ...]]:
    counts: Counter[tuple[Any, ...]] = Counter()
    with path.open("r", encoding="utf-8") as handle:
        doc = json.load(handle)
    for artifact in doc.get("artifacts", []):
        paths = _sorted_unique([loc.get("path", "") for loc in artifact.get("locations", [])])
        counts[
            (
                artifact.get("name", ""),
                artifact.get("version", ""),
                artifact.get("type", ""),
                artifact.get("purl", ""),
                paths,
            )
        ] += 1
    return counts


def _load_ref_findings_from_grype(path: Path) -> Counter[tuple[Any, ...]]:
    counts: Counter[tuple[Any, ...]] = Counter()
    with path.open("r", encoding="utf-8") as handle:
        doc = json.load(handle)
    for match in doc.get("matches", []):
        artifact = match.get("artifact", {})
        vuln = match.get("vulnerability", {})
        fix = vuln.get("fix", {})
        paths = _sorted_unique([loc.get("path", "") for loc in artifact.get("locations", [])])
        counts[
            (
                artifact.get("name", ""),
                artifact.get("version", ""),
                artifact.get("type", ""),
                artifact.get("purl", ""),
                paths,
                vuln.get("id", ""),
                vuln.get("severity", ""),
                vuln.get("namespace", ""),
                fix.get("state", ""),
                tuple(sorted(fix.get("versions") or ())),
            )
        ] += 1
    return counts


def _load_ref_findings_from_jsonl(path: Path) -> Counter[tuple[Any, ...]]:
    counts: Counter[tuple[Any, ...]] = Counter()
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            counts[
                (
                    row.get("package_name", ""),
                    row.get("package_version", ""),
                    row.get("package_type", ""),
                    row.get("package_purl", ""),
                    _sorted_unique(row.get("package_paths")),
                    row.get("vulnerability_id", ""),
                    row.get("vulnerability_severity", ""),
                    row.get("vulnerability_namespace", ""),
                    row.get("fix_state", ""),
                    tuple(sorted(row.get("fix_versions") or ())),
                )
            ] += 1
    return counts


def _load_candidate(path: Path) -> tuple[Counter[tuple[Any, ...]], Counter[tuple[Any, ...]]]:
    packages: Counter[tuple[Any, ...]] = Counter()
    findings: Counter[tuple[Any, ...]] = Counter()
    summary = None
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            event = json.loads(line)
            kind = event.get("type")
            if summary is not None:
                raise ValueError(f"candidate stream has event {kind!r} after summary")
            if kind == "package":
                pkg = event["package"]
                packages[
                    (
                        pkg.get("name", ""),
                        pkg.get("version", ""),
                        pkg.get("type", ""),
                        pkg.get("purl", ""),
                        _sorted_unique(pkg.get("paths")),
                    )
                ] += 1
            elif kind == "finding":
                finding = event["finding"]
                pkg = finding["package"]
                findings[
                    (
                        pkg.get("name", ""),
                        pkg.get("version", ""),
                        pkg.get("type", ""),
                        pkg.get("purl", ""),
                        _sorted_unique(pkg.get("paths")),
                        finding.get("vulnerability_id", ""),
                        finding.get("vulnerability_severity", ""),
                        finding.get("vulnerability_namespace", ""),
                        finding.get("fix_state", ""),
                        tuple(sorted(finding.get("fix_versions") or ())),
                    )
                ] += 1
            elif kind == "summary":
                if summary is not None:
                    raise ValueError("candidate stream contains multiple summary events")
                summary = event.get("summary")
                if not isinstance(summary, dict):
                    raise ValueError("candidate summary event is missing its summary object")
    if summary is None:
        raise ValueError("candidate stream is missing a summary event")
    package_count = sum(packages.values())
    if summary.get("package_count") != package_count:
        raise ValueError(
            f"summary package_count is {summary.get('package_count')!r}, but streamed {package_count} packages"
        )
    finding_count = sum(findings.values())
    # The worker protocol calls the vulnerability count finding_count.
    count_field = "vulnerability_count" if "vulnerability_count" in summary else "finding_count"
    if summary.get(count_field) != finding_count:
        raise ValueError(f"summary {count_field} is {summary.get(count_field)!r}, but streamed {finding_count} findings")
    return packages, findings


def _report_diff(label: str, ref: Counter[tuple[Any, ...]], cand: Counter[tuple[Any, ...]], limit: int) -> bool:
    missing = ref - cand
    extra = cand - ref
    print(
        f"{label}: ref={sum(ref.values())} cand={sum(cand.values())} "
        f"missing={sum(missing.values())} extra={sum(extra.values())}"
    )
    for item, count in list(missing.items())[:limit]:
        print(f"  MISSING (x{count}): {item}")
    for item, count in list(extra.items())[:limit]:
        print(f"  EXTRA   (x{count}): {item}")
    return not missing and not extra


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref-syft", type=Path, required=True, help="Pinned Syft JSON output")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ref-grype", type=Path, help="Pinned raw Grype JSON output")
    group.add_argument("--ref-findings", type=Path, help="Normalized reference findings JSONL")
    parser.add_argument("--candidate", type=Path, required=True, help="Candidate recense-worker JSONL output")
    parser.add_argument("--max-diffs", type=int, default=10, help="Maximum sample diffs to print per category")
    args = parser.parse_args()

    ref_packages = _load_ref_packages(args.ref_syft)
    if args.ref_grype is not None:
        ref_findings = _load_ref_findings_from_grype(args.ref_grype)
    else:
        ref_findings = _load_ref_findings_from_jsonl(args.ref_findings)
    try:
        cand_packages, cand_findings = _load_candidate(args.candidate)
    except ValueError as exc:
        parser.exit(1, f"{args.candidate}: {exc}\n")

    ok_packages = _report_diff("packages", ref_packages, cand_packages, args.max_diffs)
    ok_findings = _report_diff("findings", ref_findings, cand_findings, args.max_diffs)

    ref_go = Counter({k: v for k, v in ref_findings.items() if k[2] == "go-module"})
    cand_go = Counter({k: v for k, v in cand_findings.items() if k[2] == "go-module"})
    ok_go = _report_diff("go-module findings", ref_go, cand_go, args.max_diffs)

    return 0 if (ok_packages and ok_findings and ok_go) else 1


if __name__ == "__main__":
    sys.exit(main())
