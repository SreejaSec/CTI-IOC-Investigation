# Cyber Threat Intelligence Investigation & IOC Analysis

An automated Cyber Threat Intelligence (CTI) project built with Python to validate Indicators of Compromise (IOCs), enrich threat intelligence using the VirusTotal API, assess preliminary risk, and generate investigation reports.

## Project Overview

This project demonstrates a practical CTI workflow for investigating different IOC types, including IP addresses, domains, URLs, and SHA-256 hashes.

It combines Python automation, threat intelligence enrichment, risk assessment, MITRE ATT&CK reference mapping, and visual reporting.

## Features

- **IOC Validation:** Validates IP addresses, domains, URLs, and SHA-256 hashes.
- **VirusTotal Integration:** Retrieves threat intelligence using VirusTotal API v3.
- **Automated IOC Investigation:** Processes indicators from a CSV input file.
- **Risk Classification:** Assigns preliminary Low, Medium, High, or Unclassified risk levels.
- **Detection Percentage:** Calculates the percentage of malicious and suspicious detections.
- **MITRE ATT&CK Mapping:** Provides educational references to selected ATT&CK techniques.
- **Visual Dashboard:** Generates charts showing IOC risk distribution and detection percentages.
- **Automated Reporting:** Generates detailed CSV and Markdown investigation reports.

## Project Structure

```text
CTI-IOC-Investigation/
│
├── data/
│   └── raw_iocs.csv
│
├── scripts/
│   ├── ioc_validator.py
│   ├── virustotal_lookup.py
│   ├── ioc_risk_classifier.py
│   ├── ioc_dashboard.py
│   ├── mitre_attack_mapping.py
│   └── cti_master_report.py
│
├── reports/
│   ├── virustotal_results.csv
│   ├── ioc_risk_assessment.csv
│   ├── ioc_analysis_dashboard.png
│   ├── mitre_attack_mapping.csv
│   ├── CTI_Investigation_Report.md
│   └── CTI_Master_Investigation_Report.md
│
├── screenshots/
│
├── .gitignore
├── .env
└── README.md
```

## Technologies Used

- Python 3
- VirusTotal API v3
- Requests
- Python-dotenv
- Matplotlib
- CSV processing
- MITRE ATT&CK
- Visual Studio Code
- Windows 11

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/SreejaSec/CTI-IOC-Investigation.git
cd CTI-IOC-Investigation
```

### 2. Install dependencies

```bash
python -m pip install requests python-dotenv matplotlib
```

### 3. Configure VirusTotal API

Create a `.env` file in the project root directory.

Add your API key:

```text
VT_API_KEY=your_virustotal_api_key
```

Never upload your actual API key to GitHub.

### 4. Prepare IOC input

Add indicators to:

`data/raw_iocs.csv`

Expected CSV columns:

```csv
indicator_type,indicator,source,context
ip,8.8.8.8,Manual,Public DNS example
domain,google.com,Manual,Example domain
```

### 5. Run the investigation scripts

Run the scripts from the project root directory:

```bash
python scripts/ioc_validator.py
python scripts/virustotal_lookup.py
python scripts/ioc_risk_classifier.py
python scripts/ioc_dashboard.py
python scripts/mitre_attack_mapping.py
python scripts/cti_master_report.py
```

## Sample Investigation Results

The initial test dataset contained five indicators.

| Indicator | Risk | Detection Percentage |
|---|---|---:|
| 8.8.8.8 | Medium | 1.09% |
| google.com | Low | 0% |
| https://google.com | Low | 0% |
| Synthetic SHA-256 | Unclassified | N/A |
| Invalid IP | Unclassified | N/A |

Results reflect the VirusTotal observations from the investigation date and may change over time.

## Dashboard

The project generates a visual dashboard containing:

- IOC risk distribution
- IOC detection percentages

![IOC Analysis Dashboard](reports/ioc_analysis_dashboard.png)

## MITRE ATT&CK Reference Mapping

The project includes six educational MITRE ATT&CK references:

| Technique ID | Technique |
|---|---|
| T1566 | Phishing |
| T1059 | Command and Scripting Interpreter |
| T1053 | Scheduled Task/Job |
| T1003 | OS Credential Dumping |
| T1016 | System Network Configuration Discovery |
| T1041 | Exfiltration Over C2 Channel |

These are reference mappings for investigation learning. They are not confirmed detections from the sample IOC dataset.

## Risk Classification Methodology

The project uses preliminary, project-defined screening thresholds:

- 0 detections: Low
- 1–2 detections: Medium
- 3 or more detections: High
- Invalid or unavailable results: Unclassified

These thresholds are not official VirusTotal risk ratings. Detection counts require analyst interpretation and contextual validation.

## Limitations

- VirusTotal results depend on available scanning engine observations.
- A low detection percentage does not guarantee an indicator is safe.
- A single detection does not establish malicious activity.
- MITRE ATT&CK mappings are educational references, not confirmed attacker techniques.
- The project performs IOC validation and enrichment, not full incident response or malware analysis.

## Learning Outcomes

Through this project, I gained practical experience in:

- Python scripting and automation
- Threat intelligence API integration
- IOC validation and enrichment
- Threat reputation analysis
- Preliminary risk assessment
- MITRE ATT&CK framework
- Security reporting and visualization

## Author

**Sreeja Dokala**

M.Sc. Digital Forensics & Information Security

GitHub: [SreejaSec](https://github.com/SreejaSec)

---

*This project was developed for cybersecurity learning and portfolio demonstration.*