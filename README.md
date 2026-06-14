# Threat Intelligence Dashboard

A lightweight OSINT tool for analyzing Indicators of Compromise (IOCs). Enter an IP, domain, URL, or file hash to get back consolidated threat intelligence from multiple sources in one place.

Built as a practical alternative to expensive enterprise tools, aimed at students, entry-level analysts, and anyone doing quick IOC lookups.

---

## What It Does

Security investigations often require jumping between VirusTotal, AbuseIPDB, and WHOIS separately. This tool consolidates all three into a single Streamlit dashboard.

- Automatically detects the IOC type (IP / domain / URL / file hash) using regex pattern matching
- Pulls malware detection stats from 70+ antivirus engines via VirusTotal
- Retrieves abuse confidence scores and historical abuse data from AbuseIPDB (IPs only)
- Fetches WHOIS, ASN, and geolocation data via IPWhois (IPs only)
- Handles API failures, rate limits, invalid inputs, and network errors gracefully

---

## Tech Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)

- **VirusTotal API v3** — malware and reputation analysis
- **AbuseIPDB API** — IP abuse scoring
- **IPWhois** — WHOIS/RDAP lookups

---

## How It Works

```
User Input (IP / Domain / URL / Hash)
        │
        ▼
IOC Classification (regex pattern matching)
        │
        ├──► IP ──► VirusTotal + AbuseIPDB + IPWhois
        ├──► Domain ──► VirusTotal
        ├──► URL ──► VirusTotal (Base64 encoded)
        └──► Hash ──► VirusTotal
        │
        ▼
Results rendered in Streamlit dashboard
```

---

## Getting Started

### Prerequisites
- Python 3.x
- API keys for VirusTotal and AbuseIPDB (both have free tiers)

### Installation

```bash
git clone https://github.com/deIorean/Threat-Intelligence-Dashboard.git
cd Threat-Intelligence-Dashboard
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```env
VIRUSTOTAL_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
```

### Run

```bash
streamlit run app.py
```

The dashboard opens in your browser at `http://localhost:8501`.

---

## Author

**Keshav** · [github.com/deIorean](https://github.com/deIorean)
