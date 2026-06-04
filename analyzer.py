#!/usr/bin/env python3
"""SOC Log Analyzer and Threat Intel Fetcher.

This script parses a Linux auth.log file, extracts unique IPv4 addresses
associated with SSH failed authentication and invalid user events, queries
their threat reputation from the AbuseIPDB API, and generates detailed
threat reports in CSV and Markdown formats.
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter
from typing import Dict, Any, Optional

import requests
from dotenv import load_dotenv

# Regular expression pattern to extract IPv4 addresses from failed password or invalid user events
# Examples matched:
#   sshd[20110]: Invalid user admin from 198.51.100.12 port 50430
#   sshd[20110]: Failed password for invalid user admin from 198.51.100.12 port 50430
#   sshd[20115]: Failed password for root from 203.0.113.45 port 49152
AUTH_EVENT_PATTERN = re.compile(
    r"(?:Failed password for (?:invalid user )?\S+|Invalid user \S+) from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
)


def parse_log_file(filepath: str) -> Counter:
    """Parse a Linux auth.log file and count malicious event occurrences per IP.

    Args:
        filepath (str): The system path to the log file.

    Returns:
        Counter: A collection mapping each extracted IP address to its incident count.

    Raises:
        FileNotFoundError: If the specified log file does not exist.
        PermissionError: If the user lacks permissions to read the log file.
    """
    ip_counter = Counter()
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                match = AUTH_EVENT_PATTERN.search(line)
                if match:
                    ip_address = match.group(1)
                    ip_counter[ip_address] += 1
    except FileNotFoundError as err:
        print(f"[-] Error: Log file not found at {filepath}", file=sys.stderr)
        raise err
    except PermissionError as err:
        print(f"[-] Error: Permission denied reading log file at {filepath}", file=sys.stderr)
        raise err
    return ip_counter


def fetch_ip_reputation(
    ip_address: str, api_key: Optional[str], use_mock: bool = False
) -> Dict[str, Any]:
    """Query AbuseIPDB API for the reputation of a specific IP address.

    Args:
        ip_address (str): The IP address to query.
        api_key (Optional[str]): The AbuseIPDB API key.
        use_mock (bool): If True, returns mock data without calling the external API.

    Returns:
        Dict[str, Any]: A dictionary containing key metrics like 'abuseConfidenceScore',
                        'totalReports', 'countryCode', and 'isp'.
    """
    # High-quality mock data for testing/fallback
    mock_db = {
        "198.51.100.12": {
            "abuseConfidenceScore": 85,
            "totalReports": 342,
            "countryCode": "US",
            "isp": "Mock Cloud Services",
        },
        "203.0.113.45": {
            "abuseConfidenceScore": 100,
            "totalReports": 1821,
            "countryCode": "CN",
            "isp": "Mock ISP Telecom",
        },
        "192.0.2.110": {
            "abuseConfidenceScore": 15,
            "totalReports": 3,
            "countryCode": "DE",
            "isp": "Mock Hosting Provider",
        },
    }

    if use_mock or not api_key:
        # If API key is missing or explicitly mocking, return high-quality mock data
        # Fall back to a synthetic response for other IPs
        if ip_address in mock_db:
            return mock_db[ip_address]
        # Generic synthetic response
        hasher = sum(int(octet) for octet in ip_address.split(".") if octet.isdigit())
        score = hasher % 101
        return {
            "abuseConfidenceScore": score,
            "totalReports": hasher * 2,
            "countryCode": "XX",
            "isp": "Synthetic Host Provider",
        }

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": api_key,
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": "90",
    }

    # API Request retry logic for rate limits and timeout exceptions
    max_retries = 3
    for attempt in range(max_retries):
        try:
            response = requests.get(url, headers=headers, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json().get("data", {})
                return {
                    "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
                    "totalReports": data.get("totalReports", 0),
                    "countryCode": data.get("countryCode", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                }
            elif response.status_code == 429:
                print(f"[!] Rate limit (429) hit checking IP {ip_address}. Backing off...", file=sys.stderr)
                time.sleep(2 ** (attempt + 1) * 2)  # Exponential backoff
            else:
                print(f"[-] API returned status code {response.status_code} for IP {ip_address}", file=sys.stderr)
                break
        except requests.exceptions.Timeout:
            print(f"[!] Timeout checking IP {ip_address}. Retrying (Attempt {attempt+1}/{max_retries})...", file=sys.stderr)
            time.sleep(2)
        except requests.exceptions.RequestException as err:
            print(f"[-] Network connection error for IP {ip_address}: {err}", file=sys.stderr)
            break

    # Fallback return in case of errors
    return {
        "abuseConfidenceScore": "Error",
        "totalReports": "Error",
        "countryCode": "N/A",
        "isp": "Lookup Failed",
    }


def generate_csv_report(report_data: list, output_path: str) -> None:
    """Generate a CSV report of the analyzed threat data.

    Args:
        report_data (list): A list of dictionaries containing threat info.
        output_path (str): The filesystem path where the CSV should be saved.
    """
    fieldnames = [
        "IP Address",
        "Incident Count",
        "Abuse Confidence Score",
        "Total Reports",
        "Country Code",
        "ISP",
    ]
    try:
        with open(output_path, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for row in report_data:
                writer.writerow(row)
        print(f"[+] CSV Threat Report generated successfully at: {output_path}")
    except OSError as err:
        print(f"[-] Error writing CSV report to {output_path}: {err}", file=sys.stderr)


def generate_md_report(report_data: list, output_path: str) -> None:
    """Generate a Markdown threat report containing a visual table.

    Args:
        report_data (list): A list of dictionaries containing threat info.
        output_path (str): The filesystem path where the Markdown file should be saved.
    """
    try:
        with open(output_path, "w", encoding="utf-8") as mdfile:
            mdfile.write("# SOC Threat Intel Report\n\n")
            mdfile.write(f"*Generated on: {time.strftime('%Y-%m-%d %H:%M:%S')}*\n\n")
            mdfile.write("Below is the summary of IPs with failed/invalid SSH attempts and their AbuseIPDB reputation scores:\n\n")
            mdfile.write("| IP Address | Incident Count | Abuse Confidence Score | Total Reports | Country | ISP |\n")
            mdfile.write("| :--- | :---: | :---: | :---: | :---: | :--- |\n")
            for row in report_data:
                score = row["Abuse Confidence Score"]
                # Add alert styling for high confidence abuse indicators
                if isinstance(score, int):
                    if score >= 80:
                        score_str = f"🔴 **{score}%**"
                    elif score >= 40:
                        score_str = f"🟡 **{score}%**"
                    else:
                        score_str = f"🟢 {score}%"
                else:
                    score_str = str(score)

                mdfile.write(
                    f"| {row['IP Address']} | {row['Incident Count']} | {score_str} | "
                    f"{row['Total Reports']} | {row['Country Code']} | {row['ISP']} |\n"
                )
        print(f"[+] Markdown Threat Report generated successfully at: {output_path}")
    except OSError as err:
        print(f"[-] Error writing Markdown report to {output_path}: {err}", file=sys.stderr)


def main() -> None:
    """Orchestrates log parsing, threat intel retrieval, and report generation."""
    parser = argparse.ArgumentParser(
        description="Parse auth.log files for SSH failures and query threat intelligence."
    )
    parser.add_argument(
        "log_file",
        help="Path to the auth.log file to analyze."
    )
    parser.add_argument(
        "--csv-out",
        default="threat_report.csv",
        help="Destination path for the CSV report (default: threat_report.csv)"
    )
    parser.add_argument(
        "--md-out",
        default="threat_report.md",
        help="Destination path for the Markdown report (default: threat_report.md)"
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use local mock data instead of live queries (useful for testing or if key is not configured)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="Delay in seconds between successive API calls to prevent rate limiting (default: 0.5)"
    )
    args = parser.parse_args()

    # Load environmental variables
    load_dotenv()
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    placeholder_keys = {"your_api_key_here", "your_actual_abuseipdb_api_key", ""}
    is_valid_key = api_key is not None and api_key.strip() not in placeholder_keys and not api_key.startswith("your_")

    if not is_valid_key:
        if not args.mock:
            print("[!] No API key found. Running in OFFLINE / DEMO mode.", file=sys.stderr)
            args.mock = True
        else:
            print("[*] Running in OFFLINE / DEMO mode (explicitly requested).", file=sys.stderr)

    # 1. Parse Log File
    print(f"[*] Parsing log file: {args.log_file}...")
    try:
        ip_counts = parse_log_file(args.log_file)
    except Exception:
        sys.exit(1)

    if not ip_counts:
        print("[-] No suspicious IPv4 addresses ('Failed password' or 'Invalid user') found in log file.")
        sys.exit(0)

    print(f"[+] Extracted {len(ip_counts)} unique suspicious IP addresses.")

    # 2. Fetch threat intelligence reports
    report_data = []
    for idx, (ip, count) in enumerate(ip_counts.most_common()):
        print(f"[*] Checking IP [{idx + 1}/{len(ip_counts)}]: {ip} (Incidents: {count})...")
        
        # Call API (or mock)
        intel = fetch_ip_reputation(ip, api_key, use_mock=args.mock)
        
        report_row = {
            "IP Address": ip,
            "Incident Count": count,
            "Abuse Confidence Score": intel["abuseConfidenceScore"],
            "Total Reports": intel["totalReports"],
            "Country Code": intel["countryCode"],
            "ISP": intel["isp"],
        }
        report_data.append(report_row)

        # Rate limit prevention delay
        if not args.mock and idx < len(ip_counts) - 1:
            time.sleep(args.delay)

    # 3. Generate outputs
    print("[*] Generating reports...")
    generate_csv_report(report_data, args.csv_out)
    generate_md_report(report_data, args.md_out)
    print("[+] All tasks completed successfully.")


if __name__ == "__main__":
    main()
