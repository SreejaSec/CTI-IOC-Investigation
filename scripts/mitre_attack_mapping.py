import csv
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_ROOT / "reports" / "ioc_risk_assessment.csv"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "mitre_attack_mapping.csv"

# Educational reference mappings.
# These are investigation leads, not confirmed detections.
MITRE_MAPPINGS = [
    {
        "tactic": "Initial Access",
        "technique": "Phishing",
        "technique_id": "T1566",
        "description": "Investigate email and web evidence for phishing activity."
    },
    {
        "tactic": "Execution",
        "technique": "Command and Scripting Interpreter",
        "technique_id": "T1059",
        "description": "Investigate endpoint logs for suspicious command execution."
    },
    {
        "tactic": "Persistence",
        "technique": "Scheduled Task/Job",
        "technique_id": "T1053",
        "description": "Investigate scheduled tasks for persistence mechanisms."
    },
    {
        "tactic": "Credential Access",
        "technique": "OS Credential Dumping",
        "technique_id": "T1003",
        "description": "Investigate evidence of credential dumping on endpoints."
    },
    {
        "tactic": "Discovery",
        "technique": "System Network Configuration Discovery",
        "technique_id": "T1016",
        "description": "Investigate commands and logs showing network discovery."
    },
    {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over C2 Channel",
        "technique_id": "T1041",
        "description": "Investigate evidence of data transfer over command-and-control channels."
    }
]


def main():
    if not INPUT_FILE.exists():
        print("IOC risk assessment report not found.")
        return

    with INPUT_FILE.open("r", newline="", encoding="utf-8") as file:
        iocs = list(csv.DictReader(file))

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as file:
        fieldnames = [
            "tactic",
            "technique",
            "technique_id",
            "description",
            "mapping_status"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for mapping in MITRE_MAPPINGS:
            writer.writerow({
                **mapping,
                "mapping_status": "Reference mapping - not detected"
            })

    print("\nMITRE ATT&CK REFERENCE MAPPING")
    print("--------------------------------")

    for mapping in MITRE_MAPPINGS:
        print(
            f"{mapping['technique_id']} | "
            f"{mapping['tactic']} | "
            f"{mapping['technique']}"
        )

    print(f"\nIOC records reviewed: {len(iocs)}")
    print("These mappings are educational investigation references.")
    print(f"Report saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
