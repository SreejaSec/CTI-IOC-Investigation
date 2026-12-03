
import csv
import matplotlib.pyplot as plt
from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = PROJECT_ROOT / "reports" / "ioc_risk_assessment.csv"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "ioc_analysis_dashboard.png"


def shorten_indicator(indicator, max_length=28):
    """Shorten long IOC values for better chart readability."""
    if len(indicator) > max_length:
        return indicator[:12] + "..." + indicator[-10:]
    return indicator


def main():

    # Check input file
    if not INPUT_FILE.exists():
        print("Risk assessment CSV not found!")
        return

    # Read IOC assessment results
    with INPUT_FILE.open("r", newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    if not rows:
        print("No IOC records found!")
        return

    # Risk level counts
    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Unclassified": 0
    }

    indicators = []
    percentages = []

    # Process records
    for row in rows:

        risk = row["risk_level"].strip()

        if risk in risk_counts:
            risk_counts[risk] += 1
        else:
            risk_counts["Unclassified"] += 1

        indicator = row["indicator"].strip()
        indicators.append(shorten_indicator(indicator))

        value = row["detection_percentage"].strip()
        percentages.append(float(value) if value else 0.0)

    # Create dashboard with improved spacing
    figure, axes = plt.subplots(
        1,
        2,
        figsize=(20, max(7, len(rows) * 0.8)),
        gridspec_kw={"width_ratios": [1, 1.5]}
    )

    figure.patch.set_facecolor("#f4f6f9")

    # -------------------------------
    # Chart 1: IOC Risk Distribution
    # -------------------------------

    risk_labels = list(risk_counts.keys())
    risk_values = list(risk_counts.values())

    bars = axes[0].bar(
        risk_labels,
        risk_values,
        width=0.6
    )

    axes[0].set_title(
        "IOC Risk Distribution",
        fontsize=15,
        fontweight="bold",
        pad=18
    )

    axes[0].set_xlabel("Risk Level", fontsize=11)
    axes[0].set_ylabel("Number of Indicators", fontsize=11)

    axes[0].bar_label(
        bars,
        padding=4,
        fontsize=10
    )

    axes[0].grid(
        axis="y",
        linestyle="--",
        alpha=0.3
    )

    axes[0].set_axisbelow(True)

    axes[0].set_ylim(
        bottom=0,
        top=max(1, max(risk_values)) + 0.5
    )

    # ----------------------------------------
    # Chart 2: VirusTotal Detection Percentages
    # ----------------------------------------

    bars = axes[1].barh(
        indicators,
        percentages,
        height=0.55
    )

    axes[1].set_title(
        "VirusTotal Detection Percentages",
        fontsize=15,
        fontweight="bold",
        pad=18
    )

    axes[1].set_xlabel(
        "Detection Percentage (%)",
        fontsize=11
    )

    axes[1].set_ylabel(
        "Indicators",
        fontsize=11
    )

    axes[1].bar_label(
        bars,
        labels=[
            f"{value:.2f}%"
            for value in percentages
        ],
        padding=5,
        fontsize=9
    )

    axes[1].grid(
        axis="x",
        linestyle="--",
        alpha=0.3
    )

    axes[1].set_axisbelow(True)

    max_percentage = max(percentages, default=0)

    axes[1].set_xlim(
        left=0,
        right=max(5, max_percentage * 1.25)
    )

    # ----------------------------------------
    # Dashboard heading
    # ----------------------------------------

    figure.suptitle(
        "CYBER THREAT INTELLIGENCE",
        fontsize=19,
        fontweight="bold",
        y=0.97
    )

    figure.text(
        0.5,
        0.91,
        "IOC INVESTIGATION DASHBOARD | "
        f"Total Indicators: {len(rows)}",
        ha="center",
        fontsize=12
    )

    # Adjust layout
    figure.subplots_adjust(
        left=0.08,
        right=0.96,
        top=0.82,
        bottom=0.12,
        wspace=0.65
    )

    # Save dashboard
    figure.savefig(
        OUTPUT_FILE,
        dpi=300,
        bbox_inches="tight",
        facecolor=figure.get_facecolor()
    )

    # Display summary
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
