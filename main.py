import ipaddress
import os
import re

import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

HASH_LENGTHS  = {32: "md5", 40 : "sha1", 64: "sha256"}
HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_PATTERN = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def detect_ioc_type(ioc):
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if HEX_PATTERN.match(ioc) and len(ioc) in HASH_LENGTHS:
        return HASH_LENGTHS [len(ioc)]

    if DOMAIN_PATTERN.match(ioc):
        return "domain"
    return None
def check_abuseipdb(ip):
    headers = {"Key" : ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
    response.raise_for_status()
    return response.json()["data"]


def show_abuseipdb(data):
    print(f"  Abuse score:   {data['abuseConfidenceScore']}/100")
    print(f"  Total reports: {data['totalReports']}")
    print(f"  Country:       {data['countryCode']}")
    print(f"  ISP:           {data['isp']}")
    print(f"  Usage type:    {data['usageType']}")
while True:
    ioc = input("\nEnter an IP, domain or hash (or 'exit'): ").strip()
    if ioc.lower() == "exit": 
        break

    ioc_type = detect_ioc_type(ioc)
    if ioc_type is None:
        print("Unknown IOC type")
        continue

    print (f"Detected type: {ioc_type}")

    if ioc_type == "ip":
        if not ipaddress.ip_address(ioc).is_global:
            print("Private or reserved IP: not checked against public services")
            continue
        try:
            data = check_abuseipdb(ioc)
            print("AbuseIPDB:")
            show_abuseipdb(data)
        except requests.HTTPError as error:
            print (f"AbuseIPDB error: HTTP {error.response.status_code}")
        except requests.RequestException:
            print("Could not connect to AbuseIPDB. Check yout internet conenction.")
            

