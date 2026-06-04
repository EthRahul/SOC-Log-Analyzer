# SOC Log Analyzer & Threat Intel Fetcher

An automated Security Operations Center (SOC) tool designed to parse Linux authentication logs (`auth.log`), detect malicious/unauthorized access attempts, and enrich the extracted source IP addresses with threat intelligence reputation metrics from the **AbuseIPDB API**.

## Features

- **Automated Parsing**: Scan Linux `auth.log` files for failed passwords or invalid SSH login attempts using optimized, precise regular expressions.
- **Incident Aggregation**: Automatically count and rank IPs by their total number of failed attempts.
- **Threat Intel Enrichment**: Query the AbuseIPDB database for the abuse confidence score, total reports, country of origin, and Internet Service Provider (ISP).
- **Secure Configuration**: Uses `python-dotenv` to manage the AbuseIPDB API key securely without hardcoding secrets.
- **Dual Reporting**: Outputs professional threat reports in both raw **CSV** and readable **Markdown** formats, with built-in visual urgency indicator markers (🔴/🟡/🟢) for high-risk IPs.
- **Rate-Limit Resilience**: Handles network timeouts gracefully and respects AbuseIPDB rate-limiting policies via built-in request spacing and back-off delays.
- **Test Mode**: Includes a fully functional `--mock` mode to audit parsing logic and output formatting without requiring live API keys.

---

## Log Parsing Regex Details

To target brute-force and credential-stuffing attacks, the analyzer isolates occurrences where SSH connections are rejected or target nonexistent accounts. It uses the following regex pattern:

```python
r"(?:Failed password for (?:invalid user )?\S+|Invalid user \S+) from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
```

This pattern matches:
1. `Failed password for root from 192.0.2.110 port 40012 ssh2` (Failed password for existing user)
2. `Failed password for invalid user admin from 198.51.100.12 port 50430 ssh2` (Failed password for invalid user)
3. `Invalid user guest from 198.51.100.12 port 51200 ssh2` (Invalid user attempt)

---

## Prerequisites

- Python 3.8+
- Active AbuseIPDB API Key (Free tier yields 1,000 requests/day).

---

## Installation & Setup

1. **Clone or Copy** the tool folder into your workspace directory.
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
3. **Configure Environment Variables**:
   Copy the example environment file:
   ```bash
   cp .env.example .env
   ```
   Open the newly created `.env` file and insert your API key:
   ```env
   ABUSEIPDB_API_KEY=your_actual_abuseipdb_api_key
   ```

---

## Usage Guide

The tool takes the path of the log file as a positional argument.

### 1. Instant Testing (Offline / Demo Mode)
If you want to try the tool instantly without setting up an AbuseIPDB account or configuring an API key, you can run the analyzer on any log file (like the included `mock_auth.log`):
```bash
python3 analyzer.py mock_auth.log
```
The script will detect that no API key has been configured, print `[!] No API key found. Running in OFFLINE / DEMO mode.`, and generate high-quality synthetic threat intelligence data to populate the report outputs successfully.

### 2. Live Scan with AbuseIPDB Key
To run the analyzer against a live system log file using real threat intelligence queries (requires root access or appropriate read permissions to `/var/log/auth.log`):
```bash
python3 analyzer.py /var/log/auth.log
```

### 3. Custom Output Configurations
You can specify custom destinations for the threat intelligence output reports:
```bash
python3 analyzer.py /var/log/auth.log \
  --csv-out /tmp/daily_report.csv \
  --md-out /tmp/daily_report.md \
  --delay 1.0
```

### Options Help
```text
positional arguments:
  log_file     Path to the auth.log file to analyze.

options:
  -h, --help   show this help message and exit
  --csv-out    Destination path for the CSV report (default: threat_report.csv)
  --md-out     Destination path for the Markdown report (default: threat_report.md)
  --mock       Use local mock data instead of live queries
  --delay      Delay in seconds between successive API calls to prevent rate limiting (default: 0.5)
```

---

## Output Reports

### 1. Markdown Threat Report (`threat_report.md`)
Includes visual risk markers to help analysts triage highest-threat IPs:
- 🔴 **Abuse Score >= 80%**: Severe threat, immediate block/investigation recommended.
- 🟡 **Abuse Score 40-79%**: Suspicious IP, monitor behavior.
- 🟢 **Abuse Score < 40%**: Low reputation threat score.

*Example Output Table:*
| IP Address | Incident Count | Abuse Confidence Score | Total Reports | Country | ISP |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 203.0.113.45 | 4 | 🔴 **100%** | 1821 | CN | Mock ISP Telecom |
| 198.51.100.12 | 4 | 🔴 **85%** | 342 | US | Mock Cloud Services |
| 192.0.2.110 | 3 | 🟢 15% | 3 | DE | Mock Hosting Provider |

### 2. CSV Threat Report (`threat_report.csv`)
A raw database format structured for ingestion into SIEMs (e.g. Splunk, ELK) or spreadsheets:
```csv
IP Address,Incident Count,Abuse Confidence Score,Total Reports,Country Code,ISP
203.0.113.45,4,100,1821,CN,Mock ISP Telecom
198.51.100.12,4,85,342,US,Mock Cloud Services
192.0.2.110,3,15,3,DE,Mock Hosting Provider
```
