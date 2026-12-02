
import csv
from pathlib import Path


# -----------------------------------
# PROJECT CONFIGURATION
# -----------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = (
    PROJECT_ROOT / "reports" / "virustotal_results.csv"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "reports" / "ioc_risk_assessment.csv"
)


# -----------------------------------
# RISK CLASSIFICATION
# -----------------------------------

def classify_risk(malicious, suspicious):

    total_detections = malicious + suspicious

    if total_detections == 0:
        return "Low"

    elif total_detections <= 2:
        return "Medium"

    else:
        return "High"


# -----------------------------------
# DETECTION PERCENTAGE
# -----------------------------------

def calculate_detection_percentage(
    malicious,
    suspicious,
    harmless,
    undetected
):

    total_engines = (
        malicious + suspicious + harmless + undetected
    )

    if total_engines == 0:
        return 0.0

    detection_percentage = (
        (malicious + suspicious) / total_engines
    ) * 100

    return round(detection_percentage, 2)


# -----------------------------------
# MAIN ASSESSMENT
# -----------------------------------

def main():

    if not INPUT_FILE.exists():
        print("ERROR: VirusTotal results file not found.")
        return

    assessed_results = []

    with INPUT_FILE.open(
        "r",
        newline="",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            status = row["status"]

            if status != "Completed":

                malicious = ""
                suspicious = ""
                detection_percentage = ""
                total_detections = ""
                risk_level = "Unclassified"

            else:

                malicious = int(row["malicious"] or 0)
                suspicious = int(row["suspicious"] or 0)
                harmless = int(row["harmless"] or 0)
                undetected = int(row["undetected"] or 0)

                total_detections = malicious + suspicious

                detection_percentage = (
                    calculate_detection_percentage(
                        malicious,
                        suspicious,
                        harmless,
                        undetected
                    )
                )

                risk_level = classify_risk(
                    malicious,
                    suspicious
                )

            assessed_results.append({
                "investigation_time": row["investigation_time"],
                "indicator": row["indicator"],
                "indicator_type": row["indicator_type"],
                "malicious": malicious,
                "suspicious": suspicious,
                "total_detections": total_detections,
                "detection_percentage": detection_percentage,
                "risk_level": risk_level,
                "status": status
            })

    # -----------------------------------
    # EXPORT ASSESSMENT REPORT
    # -----------------------------------

    fieldnames = [
        "investigation_time",
        "indicator",
        "indicator_type",
        "malicious",
        "suspicious",
        "total_detections",
        "detection_percentage",
        "risk_level",
        "status"
    ]

    with OUTPUT_FILE.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(assessed_results)

    # -----------------------------------
    # DISPLAY RESULTS
    # -----------------------------------

    print("\nIOC RISK ASSESSMENT")
    print("-" * 50)

    for item in assessed_results:

        print("\nIndicator:", item["indicator"])
        print("Risk:", item["risk_level"])
        print("Detection percentage:",
              item["detection_percentage"])

    print("\nTotal IOCs assessed:", len(assessed_results))
    print("Report saved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
