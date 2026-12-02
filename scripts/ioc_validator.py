import csv
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse


def validate_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_domain(value):
    pattern = r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"
    return bool(re.fullmatch(pattern, value))


def validate_url(value):
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
        )
    except ValueError:
        return False


def validate_sha256(value):
    return bool(re.fullmatch(r"[a-fA-F0-9]{64}", value))


validators = {
    "ip": validate_ip,
    "domain": validate_domain,
    "url": validate_url,
    "sha256": validate_sha256
}


def main():
    input_file = Path("data/raw_iocs.csv")

    print("\nCYBER THREAT INTELLIGENCE")
    print("IOC VALIDATION REPORT")
    print("-" * 55)

    with input_file.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            indicator_type = row["indicator_type"].strip().lower()
            indicator = row["indicator"].strip()

            validator = validators.get(indicator_type)

            if validator and validator(indicator):
                status = "VALID FORMAT"
            else:
                status = "INVALID FORMAT"

            print(f"{indicator_type:10} | {indicator:25} | {status}")


if __name__ == "__main__":
    main()