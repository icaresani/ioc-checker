import ipaddress
import os
import re

import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_PATTERN = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_URL = "https://www.virustotal.com/api/v3"
VT_ENDPOINTS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "md5": "files",
    "sha1": "files",
    "sha256": "files",
}


def detect_ioc_type(ioc):
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass

    if HEX_PATTERN.match(ioc) and len(ioc) in HASH_LENGTHS:
        return HASH_LENGTHS[len(ioc)]

    if DOMAIN_PATTERN.match(ioc):
        return "domain"

    return None


def check_abuseipdb(ip):
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
    response.raise_for_status()
    return response.json()["data"]


def show_abuseipdb(data):
    print("AbuseIPDB:")
    print(f"  Abuse score:   {data['abuseConfidenceScore']}/100")
    print(f"  Total reports: {data['totalReports']}")
    print(f"  Country:       {data['countryCode']}")
    print(f"  ISP:           {data['isp']}")
    print(f"  Usage type:    {data['usageType']}")


def check_virustotal(ioc, ioc_type):
    url = f"{VT_URL}/{VT_ENDPOINTS[ioc_type]}/{ioc}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()["data"]["attributes"]["last_analysis_stats"]


def show_virustotal(stats):
    print("VirusTotal:")
    if stats is None:
        print("  Not found in VirusTotal (no known analysis)")
        return
    total = sum(stats.values())
    print(f"  Malicious:  {stats['malicious']}/{total} engines")
    print(f"  Suspicious: {stats['suspicious']}/{total} engines")
    print(f"  Harmless:   {stats['harmless']}/{total} engines")


while True:
    ioc = input("\nEnter an IP, domain or hash (or 'exit'): ").strip()
    if ioc.lower() == "exit":
        break

    ioc_type = detect_ioc_type(ioc)
    if ioc_type is None:
        print("Unknown IOC type")
        continue

    print(f"Detected type: {ioc_type}")

    if ioc_type == "ip" and not ipaddress.ip_address(ioc).is_global:
        print("Private or reserved IP: not checked against public services")
        continue

    if ioc_type == "ip":
        try:
            show_abuseipdb(check_abuseipdb(ioc))
        except requests.HTTPError as error:
            print(f"AbuseIPDB error: HTTP {error.response.status_code}")
        except requests.RequestException:
            print("Could not connect to AbuseIPDB. Check your internet connection.")

    try:
        show_virustotal(check_virustotal(ioc, ioc_type))
    except requests.HTTPError as error:
        print(f"VirusTotal error: HTTP {error.response.status_code}")
    except requests.RequestException:
        print("Could not connect to VirusTotal. Check your internet connection.")
