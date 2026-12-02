
import os
import csv
import re
import ipaddress
import base64
import requests

from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse
from dotenv import load_dotenv


# -----------------------------------
# PROJECT CONFIGURATION
# -----------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

load_dotenv(PROJECT_ROOT / ".env")

API_KEY = os.getenv("VT_API_KEY")

BASE_URL = "https://www.virustotal.com/api/v3"

HEADERS = {
    "x-apikey": API_KEY
}


# -----------------------------------
# IOC VALIDATION
# -----------------------------------

def validate_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_domain(value):
    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    return bool(re.fullmatch(pattern, value))


def validate_url(value):
    try:
        parsed = urlparse(value)

        if parsed.scheme not in ("http", "https"):
            return False

        hostname = parsed.hostname

        if not hostname:
            return False

        return validate_ip(hostname) or validate_domain(hostname)

    except ValueError:
        return False


def validate_sha256(value):
    return bool(re.fullmatch(r"[a-fA-F0-9]{64}", value))


def validate_ioc(indicator_type, indicator):

    if indicator_type == "ip":
        return validate_ip(indicator)

    elif indicator_type == "domain":
        return validate_domain(indicator)

    elif indicator_type == "url":
        return validate_url(indicator)

    elif indicator_type == "sha256":
        return validate_sha256(indicator)

    return False


# -----------------------------------
# VIRUSTOTAL INVESTIGATION
# -----------------------------------

def investigate_ioc(indicator_type, indicator):

    if indicator_type == "ip":
        endpoint = f"{BASE_URL}/ip_addresses/{indicator}"

    elif indicator_type == "domain":
        endpoint = f"{BASE_URL}/domains/{indicator}"

    elif indicator_type == "url":

        encoded_url = base64.urlsafe_b64encode(
            indicator.encode()
        ).decode().rstrip("=")

        endpoint = f"{BASE_URL}/urls/{encoded_url}"

    elif indicator_type == "sha256":
        endpoint = f"{BASE_URL}/files/{indicator}"

    else:
        return None, "Unsupported indicator type"

    try:
        response = requests.get(
            endpoint,
            headers=HEADERS,
            timeout=20
        )

        if response.status_code == 404:
            return None, "Not found in VirusTotal"

        response.raise_for_status()

        data = response.json()

        stats = data["data"]["attributes"].get(
            "last_analysis_stats", {}
        )

        result = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

        return result, "Completed"

    except requests.exceptions.RequestException as error:

        status_code = (
            response.status_code
            if "response" in locals()
            else "Connection error"
        )

        print("VirusTotal request error:", error)

        return None, f"API error ({status_code})"

    except (KeyError, ValueError, TypeError) as error:

        print("Unexpected API response:", error)

        return None, "Invalid API response"


# -----------------------------------
# MAIN INVESTIGATION
# -----------------------------------

def main():

    if not API_KEY:
        print("ERROR: VirusTotal API key not found.")
        print("Check your .env file.")
        return

    input_file = PROJECT_ROOT / "data" / "raw_iocs.csv"

    output_file = (
        PROJECT_ROOT / "reports" / "virustotal_results.csv"
    )

    results = []

    print("\nCYBER THREAT INTELLIGENCE")
    print("AUTOMATED IOC INVESTIGATION")
    print("-" * 50)

    with input_file.open(
        "r",
        newline="",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            indicator_type = (
                row["indicator_type"].strip().lower()
            )

            indicator = row["indicator"].strip()

            # Record local date and time for this IOC
            investigation_time = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )

            print(f"\nInvestigating: {indicator}")
            print("Investigation time:", investigation_time)

            # Validate before API lookup

            if not validate_ioc(indicator_type, indicator):

                if indicator_type not in (
                    "ip", "domain", "url", "sha256"
                ):
                    status = "Unsupported indicator type"
                else:
                    status = "Invalid IOC format"

                print(status)

                result = None

            else:

                result, status = investigate_ioc(
                    indicator_type,
                    indicator
                )

            # Display results

            if result:

                print("Malicious:", result["malicious"])
                print("Suspicious:", result["suspicious"])
                print("Harmless:", result["harmless"])
                print("Undetected:", result["undetected"])

            else:

                print("Status:", status)

            # Save every IOC

            results.append({
                "investigation_time": investigation_time,
                "indicator": indicator,
                "indicator_type": indicator_type,
                "malicious": (
                    result["malicious"] if result else ""
                ),
                "suspicious": (
                    result["suspicious"] if result else ""
                ),
                "harmless": (
                    result["harmless"] if result else ""
                ),
                "undetected": (
                    result["undetected"] if result else ""
                ),
                "status": status
            })

    # Create reports folder if necessary

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Export results to CSV

    fieldnames = [
        "investigation_time",
        "indicator",
        "indicator_type",
        "malicious",
        "suspicious",
        "harmless",
        "undetected",
        "status"
    ]

    with output_file.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(results)

    print("\n" + "-" * 50)
    print("INVESTIGATION COMPLETED")
    print("Total IOCs investigated:", len(results))
    print("Report saved successfully!")
    print("Report location:", output_file)


if __name__ == "__main__":
    main()
