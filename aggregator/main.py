import csv
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "results" / "aggregated"

SCENARIOS = ("secure", "vulnerable", "mixed")

# Identifiants des deux contrôles Checkov.
CHECKOV_RULES = {
    "CKV_SCL_1": {
        "risk_id": "SCL-SSH-001",
        "title": "SSH exposé à toutes les adresses IPv4",
        "description": "TCP/22 est accessible depuis 0.0.0.0/0.",
    },
    "CKV_SCL_2": {
        "risk_id": "SCL-POLICY-001",
        "title": "Politique entrante permissive par défaut",
        "description": "La politique entrante par défaut est accept.",
    },
}

# Identifiants UUID des deux requêtes KICS.
KICS_RULES = {
    "a74d9f2c-6b12-4a31-8f27-3e5d91c0ab64": {
        **CHECKOV_RULES["CKV_SCL_1"],
        "query_name": "Scaleway SSH Port Exposed to Internet",
    },
    "b85e9c31-74a2-4f60-9d28-6c13e7a04251": {
        **CHECKOV_RULES["CKV_SCL_2"],
        "query_name": "Scaleway Permissive Inbound Default Policy",
    },
}


def load_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None, f"Le rapport n'est pas un objet JSON : {path}"
        return data, None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Lecture impossible de {path} : {exc}"


def resource_from_checkov(item: dict[str, Any]) -> str:
    return str(item.get("resource", "unknown")).rsplit(".", 1)[-1]


def resource_from_kics(item: dict[str, Any]) -> str:
    match = re.search(r"\[([^\]]+)\]", str(item.get("search_key", "")))
    return match.group(1) if match else "unknown"


def analyze_checkov(
    data: dict[str, Any] | None,
) -> tuple[str, dict[str, str], list[dict[str, Any]], list[str]]:
    if data is None:
        return "ERROR", {}, [], ["Rapport Checkov indisponible."]

    results = data.get("results", {})
    summary = data.get("summary", {})
    passed = results.get("passed_checks", [])
    failed = results.get("failed_checks", [])

    seen_ids = {
        item.get("check_id")
        for item in passed + failed
        if item.get("check_id")
    }

    rule_status: dict[str, str] = {}
    findings: list[dict[str, Any]] = []
    errors: list[str] = []

    for check_id, info in CHECKOV_RULES.items():
        failed_items = [
            item for item in failed if item.get("check_id") == check_id
        ]
        passed_items = [
            item for item in passed if item.get("check_id") == check_id
        ]

        if failed_items:
            rule_status[check_id] = "FAILED"
        elif passed_items:
            rule_status[check_id] = "PASSED"
        else:
            rule_status[check_id] = "UNKNOWN"

        for item in failed_items:
            findings.append({
                **info,
                "resource": resource_from_checkov(item),
                "tool": "Checkov",
                "rule_id": check_id,
                "location": {
                    "file": item.get("file_path"),
                    "lines": item.get("file_line_range"),
                },
            })

    parsing_errors = summary.get("parsing_errors", 0)
    has_parsing_errors = (
        len(parsing_errors) > 0
        if isinstance(parsing_errors, (list, dict))
        else bool(parsing_errors)
    )

    missing = set(CHECKOV_RULES) - seen_ids
    if has_parsing_errors:
        errors.append("Checkov signale des erreurs d'analyse.")
    if missing:
        errors.append(
            "Contrôles Checkov absents du rapport : "
            + ", ".join(sorted(missing))
        )

    if has_parsing_errors:
        status = "ERROR"
    elif missing:
        status = "UNKNOWN"
    elif findings:
        status = "FAILED"
    else:
        status = "PASSED"

    return status, rule_status, findings, errors


def analyze_kics(
    data: dict[str, Any] | None,
) -> tuple[str, dict[str, str], list[dict[str, Any]], list[str]]:
    if data is None:
        return "ERROR", {}, [], ["Rapport KICS indisponible."]

    query_errors = data.get("queries_failed_to_execute", 0)
    queries_total = data.get("queries_total", 0)
    complete = query_errors == 0 and queries_total >= len(KICS_RULES)

    findings: list[dict[str, Any]] = []

    for query in data.get("queries", []):
        info = KICS_RULES.get(query.get("query_id"))

        if info is None:
            continue

        for item in query.get("files", []):
            findings.append({
                **info,
                "resource": resource_from_kics(item),
                "tool": "KICS",
                "rule_id": query.get("query_id"),
                "location": {
                    "file": item.get("file_name"),
                    "line": item.get("line"),
                },
            })

    rule_status = {}
    for info in KICS_RULES.values():
        detected = any(
            finding["risk_id"] == info["risk_id"]
            for finding in findings
        )
        rule_status[info["risk_id"]] = (
            "FAILED" if detected
            else "PASSED" if complete
            else "UNKNOWN"
        )

    errors = []
    if query_errors:
        errors.append(f"{query_errors} requête(s) KICS en échec.")
    if queries_total < len(KICS_RULES):
        errors.append(
            f"{queries_total} requête(s) exécutée(s), "
            f"{len(KICS_RULES)} attendues."
        )

    if not complete:
        status = "ERROR"
    elif findings:
        status = "FAILED"
    else:
        status = "PASSED"

    return status, rule_status, findings, errors


def consolidate(
    checkov_findings: list[dict[str, Any]],
    kics_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    # La fusion repose sur le type de risque ET la ressource,
    # et non sur l'outil qui a produit le signalement.
    merged: dict[tuple[str, str], dict[str, Any]] = {}

    for item in checkov_findings + kics_findings:
        key = (item["risk_id"], item["resource"])

        finding = merged.setdefault(key, {
            "risk_id": item["risk_id"],
            "title": item["title"],
            "description": item["description"],
            "severity": "HIGH",
            "resource": item["resource"],
            "sources": [],
            "locations": [],
        })

        if item["tool"] not in finding["sources"]:
            finding["sources"].append(item["tool"])

        if item["location"] not in finding["locations"]:
            finding["locations"].append(item["location"])

    return list(merged.values())


def overall_status(checkov_status: str, kics_status: str) -> str:
    statuses = (checkov_status, kics_status)

    if any(status in ("ERROR", "UNKNOWN") for status in statuses):
        return "INCOMPLETE"

    if checkov_status != kics_status:
        return "TOOL_DISAGREEMENT"

    if checkov_status == "FAILED":
        return "ISSUES_FOUND"

    return "NO_FINDING_FOR_TESTED_RULES"


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    report = {
        "project": "Cloud Security Scanner",
        "scope": (
            "Deux contrôles personnalisés : SSH exposé et "
            "politique entrante par défaut permissive."
        ),
        "scenarios": {},
    }
    csv_rows = []

    for scenario in SCENARIOS:
        checkov_path = ROOT / "results" / "checkov" / f"{scenario}.json"
        kics_path = (
            ROOT / "results" / "kics" /
            f"two-rules-final-{scenario}" / "results.json"
        )

        checkov_data, checkov_load_error = load_json(checkov_path)
        kics_data, kics_load_error = load_json(kics_path)

        cs, crules, chits, cerrors = analyze_checkov(checkov_data)
        ks, krules, khits, kerrors = analyze_kics(kics_data)
        merged = consolidate(chits, khits)

        errors = (
            ([checkov_load_error] if checkov_load_error else [])
            + cerrors
            + ([kics_load_error] if kics_load_error else [])
            + kerrors
        )

        status = overall_status(cs, ks)

        report["scenarios"][scenario] = {
            "checkov": {
                "status": cs,
                "rules": crules,
                "raw_findings": len(chits),
            },
            "kics": {
                "status": ks,
                "rules": krules,
                "raw_findings": len(khits),
                "queries_total": (
                    kics_data.get("queries_total") if kics_data else None
                ),
                "queries_failed_to_execute": (
                    kics_data.get("queries_failed_to_execute")
                    if kics_data else None
                ),
            },
            "overall_status": status,
            "unique_findings": merged,
            "errors": errors,
        }

        csv_rows.append({
            "scenario": scenario,
            "checkov_status": cs,
            "checkov_detections": len(chits),
            "kics_status": ks,
            "kics_detections": len(khits),
            "unique_detections": len(merged),
            "overall_status": status,
            "errors": " | ".join(errors),
        })

    json_path = OUTPUT_DIR / "report.json"
    csv_path = OUTPUT_DIR / "summary.csv"

    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    columns = [
        "scenario", "checkov_status", "checkov_detections",
        "kics_status", "kics_detections", "unique_detections",
        "overall_status", "errors",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(csv_rows)

    print("\n=== CLOUD SECURITY SCANNER ===\n")
    print(
        f"{'Scénario':<12} {'Checkov':<12} {'KICS':<12} "
        f"{'Statut global':<28} {'Risques uniques'}"
    )
    print("-" * 82)

    for scenario, item in report["scenarios"].items():
        unique = item["unique_findings"]
        print(
            f"{scenario:<12} "
            f"{item['checkov']['status']:<12} "
            f"{item['kics']['status']:<12} "
            f"{item['overall_status']:<28} {len(unique)}"
        )

        for finding in unique:
            print(
                f"  - [{finding['severity']}] {finding['risk_id']} : "
                f"{finding['title']}"
            )
            print(f"    Ressource : {finding['resource']}")
            print(f"    Sources   : {', '.join(finding['sources'])}")

        for error in item["errors"]:
            print(f"  ! {error}")

    print(f"\nRapport JSON : {json_path}")
    print(f"Résumé CSV   : {csv_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
