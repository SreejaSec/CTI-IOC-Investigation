
import csv
from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_ROOT / "reports"

IOC_FILE = REPORTS_DIR / "virustotal_results.csv"
RISK_FILE = REPORTS_DIR / "ioc_risk_assessment.csv"
MITRE_FILE = REPORTS_DIR / "mitre_attack_mapping.csv"

OUTPUT_FILE = REPORTS_DIR / "CTI_Master_Investigation_Report.md"


def read_csv(file_path):
    if not file_path.exists():
        raise FileNotFoundError(f"Missing file: {file_path.name}")

    with file_path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def make_table(headers, rows):
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |"
    ]

    for row in rows:
        # Escape table separators inside individual values.
        clean_values = [
            str(value).replace("|", "\\|").replace("\n", " ")
            for value in row
        ]
        lines.append("| " + " | ".join(clean_values) + " |")

    return "\n".join(lines)


def generate_report():
    ioc_results = read_csv(IOC_FILE)
    risk_results = read_csv(RISK_FILE)
    mitre_results = read_csv(MITRE_FILE)

    if not ioc_results or not risk_results or not mitre_results:
        print("One or more input reports are empty.")
        return

    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Unclassified": 0
    }

    for row in risk_results:
        risk = row.get("risk_level", "Unclassified")
        if risk in risk_counts:
            risk_counts[risk] += 1

    report = []

    report.append("# Cyber Threat Intelligence - Master Investigation Report")
    report.append("")
    report.append(
        f"**Report generated:** "
        f"{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}"
    )
    report.append("")
    report.append(
        "**Project:** Automated IOC Investigation and Threat Intelligence Analysis"
    )

    report.append("\n## 1. Executive Summary")
    report.append(
        f"A total of **{len(ioc_results)} IOC records** were processed "
        "using automated validation and VirusTotal enrichment."
    )

    report.append("\n## 2. Risk Assessment Summary")
    report.append(make_table(
        ["Risk Level", "Number of IOCs"],
        [[risk, count] for risk, count in risk_counts.items()]
    ))

    report.append("\n## 3. IOC Investigation Results")
    report.append(make_table(
        ["Indicator", "Type", "Malicious", "Suspicious", "Status"],
        [
            [
                row.get("indicator", ""),
                row.get("indicator_type", ""),
                row.get("malicious", "") or "N/A",
                row.get("suspicious", "") or "N/A",
                row.get("status", "")
            ]
            for row in ioc_results
        ]
    ))

    report.append("\n## 4. Detection Percentage Analysis")
    detection_rows = []

    for row in risk_results:
        percentage = row.get("detection_percentage", "").strip()
        display_percentage = f"{percentage}%" if percentage else "N/A"

        detection_rows.append([
            row.get("indicator", ""),
            display_percentage,
            row.get("risk_level", "")
        ])

    report.append(make_table(
        ["Indicator", "Detection Percentage", "Risk Level"],
        detection_rows
    ))

    report.append("\n## 5. MITRE ATT&CK Reference Mapping")
    report.append(
        "These are educational reference mappings, not confirmed detections "
        "or evidence of attacker activity."
    )
    report.append(make_table(
        ["Tactic", "Technique", "Technique ID", "Mapping Status"],
        [
            [
                row.get("tactic", ""),
                row.get("technique", ""),
                row.get("technique_id", ""),
                row.get("mapping_status", "")
            ]
            for row in mitre_results
        ]
    ))

    report.append("\n## 6. Analyst Findings")
    report.append(
        "- One detection was reported for 8.8.8.8. This is a legitimate "
        "Google Public DNS address; a single detection is not proof of malicious activity."
    )
    report.append(
        "- The tested Google domain and URL had no malicious or suspicious "
        "detections at the time of lookup."
    )
    report.append(
        "- The synthetic SHA-256 hash was not found in VirusTotal."
    )
    report.append(
        "- The invalid IP address was rejected during format validation."
    )

    report.append("\n## 7. Analyst Recommendations")
    report.append(
        "1. Correlate suspicious indicators with endpoint and network logs.\n"
        "2. Review multiple threat intelligence sources before making decisions.\n"
        "3. Investigate potential false positives and validate indicator context.\n"
        "4. Monitor indicator reputation for changes over time.\n"
        "5. Preserve timestamps and supporting evidence for future investigations."
    )

    report.append("\n## 8. Limitations")
    report.append(
        "- VirusTotal results reflect available engine observations at lookup time.\n"
        "- Low detection percentages do not guarantee an indicator is safe.\n"
        "- MITRE mappings are references, not confirmed adversary activity.\n"
        "- Risk classifications use project-defined screening thresholds."
    )

    report.append("\n## 9. Conclusion")
    report.append(
        "This project demonstrates an automated CTI workflow involving IOC "
        "validation, VirusTotal enrichment, preliminary risk assessment, "
        "MITRE ATT&CK reference mapping, and structured reporting."
    )

    OUTPUT_FILE.write_text("\n\n".join(report) + "\n", encoding="utf-8")

    print("\nCTI MASTER REPORT GENERATED")
    print("--------------------------------")
    print(f"IOC records: {len(ioc_results)}")
    print(f"MITRE reference techniques: {len(mitre_results)}")
    print(f"Low risk: {risk_counts['Low']}")
    print(f"Medium risk: {risk_counts['Medium']}")
    print(f"High risk: {risk_counts['High']}")
    print(f"Unclassified: {risk_counts['Unclassified']}")
    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    generate_report()
