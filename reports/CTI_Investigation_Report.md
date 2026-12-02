# Cyber Threat Intelligence Investigation & IOC Analysis

**Analyst:** Sreeja Dokala  
**Investigation Date:** 2 December 2026  
**Project Type:** Cyber Threat Intelligence (CTI)  
**Tools:** Python, VirusTotal API, CSV, VS Code

## 1. Executive Summary

This project demonstrates an automated Cyber Threat Intelligence (CTI) workflow for validating and investigating Indicators of Compromise (IOCs).

The Python scripts validate IOC formats, retrieve available threat intelligence from VirusTotal, calculate detection percentages, and assign preliminary risk levels.

A total of five test indicators were processed, including IP addresses, domains, URLs, and a SHA-256 hash.

## 2. Investigation Methodology

The investigation followed these stages:

1. IOC collection from a CSV input file.
2. IOC format validation using Python.
3. Threat intelligence enrichment through VirusTotal API v3.
4. Extraction of malicious, suspicious, harmless, and undetected statistics.
5. Calculation of detection percentages.
6. Preliminary risk classification.
7. Export of results into CSV reports.

## 3. Investigation Results

| Indicator | Type | Malicious detections | Detection % | Risk |
|---|---|---:|---:|---|
| 8.8.8.8 | IP | 1 | 1.09% | Medium |
| google.com | Domain | 0 | 0% | Low |
| https://google.com | URL | 0 | 0% | Low |
| Synthetic SHA-256 | Hash | N/A | N/A | Unclassified |
| 999.999.999.999 | IP | N/A | N/A | Unclassified |

## 4. Analyst Findings

### 8.8.8.8
- One VirusTotal engine reported a malicious detection.
- Detection percentage: 1.09%.
- Preliminary project classification: Medium.
- Analyst interpretation: This is a legitimate Google Public DNS address. A single detection is insufficient evidence to establish malicious activity. Further contextual validation is required.

### google.com
- No malicious or suspicious detections were reported in this lookup.
- Preliminary classification: Low.
- No safety guarantee should be inferred from this result.

### https://google.com
- No malicious or suspicious detections were reported in this lookup.
- Preliminary classification: Low.

### SHA-256 test indicator
- The synthetic hash was not found in VirusTotal.
- No reputation conclusion can be drawn from this result.

### Invalid IP address
- The address failed IP format validation.
- It was excluded from VirusTotal investigation.

## 5. Risk Classification Method

The project uses these preliminary screening rules:

- 0 detections: Low
- 1–2 detections: Medium
- 3 or more detections: High
- Invalid or unavailable results: Unclassified

Detection percentage is calculated as:

(Malicious + Suspicious) / (Malicious + Suspicious + Harmless + Undetected) × 100

These are project-defined thresholds, not official VirusTotal risk ratings.

## 6. Recommendations

1. Correlate suspicious indicators with network and endpoint logs.
2. Review multiple threat intelligence sources before making a final decision.
3. Investigate detection context and false-positive possibilities.
4. Monitor indicators for changes in reputation.
5. Document investigation timestamps and supporting evidence.

## 7. Tools and Technologies

- Python 3
- VirusTotal API v3
- Requests library
- Python-dotenv
- CSV processing
- Visual Studio Code
- Windows 11

## 8. Limitations

- VirusTotal results depend on available scanning engines and their latest observations.
- A low detection percentage does not guarantee that an indicator is safe.
- Unavailable indicators cannot be assigned a reliable reputation.
- Risk levels are preliminary project classifications.
- This project performs IOC validation and enrichment; it does not independently confirm compromise or perform full incident response.

## 9. Conclusion

This project demonstrates a basic automated CTI investigation workflow, combining IOC validation, threat intelligence enrichment, detection percentage calculation, and preliminary risk classification.

It provides practical experience in Python automation, API integration, IOC analysis, and security reporting.

**Project Status:** IOC validation, VirusTotal enrichment, and risk classification implemented.