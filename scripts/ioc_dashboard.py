
import csv
import matplotlib.pyplot as plt
from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_ROOT / "reports" / "ioc_risk_assessment.csv"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "ioc_analysis_dashboard.png"


def main():
    if not INPUT_FILE.exists():
        print("Risk assessment CSV not found!")
        return

    with INPUT_FILE.open("r", newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    if not rows:
        print("No IOC records found!")
        return

    # Count risk levels
    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Unclassified": 0
    }

    indicators = []
    percentages = []

    for row in rows:
        risk = row["risk_level"].strip()
        if risk in risk_counts:
            risk_counts[risk] += 1

        indicators.append(row["indicator"])

        value = row["detection_percentage"].strip()
        percentages.append(float(value) if value else 0.0)

    # Create dashboard
    figure, axes = plt.subplots(1, 2, figsize=(14, 6))

    # Risk distribution chart
    axes[0].bar(
        risk_counts.keys(),
        risk_counts.values()
    )
    axes[0].set_title("IOC Risk Distribution")
    axes[0].set_xlabel("Risk Level")
    axes[0].set_ylabel("Number of Indicators")

    # Detection percentage chart
    axes[1].barh(indicators, percentages)
    axes[1].set_title("IOC Detection Percentages")
    axes[1].set_xlabel("Detection Percentage (%)")
    axes[1].set_ylabel("Indicators")

    figure.suptitle(
        f"Cyber Threat Intelligence - IOC Dashboard\n"
        f"Total Indicators Investigated: {len(rows)}",
        fontsize=14
    )

    figure.tight_layout()

    # Save dashboard
    figure.savefig(OUTPUT_FILE, dpi=300, bbox_inches="tight")

    print("\nIOC DASHBOARD GENERATED")
    print("--------------------------------")
    print(f"Total indicators: {len(rows)}")
    print(f"Low risk: {risk_counts['Low']}")
    print(f"Medium risk: {risk_counts['Medium']}")
    print(f"High risk: {risk_counts['High']}")
    print(f"Unclassified: {risk_counts['Unclassified']}")
    print(f"\nDashboard saved: {OUTPUT_FILE}")

    plt.show()


if __name__ == "__main__":
    main()
