import ipaddress
import os
import re

from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

HASH_LENGTHS  = {32: "md5", 40 : "sha1", 64: "sha256"}
HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_PATTERN = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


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
while True:
    ioc = input("\nEnter an IP, domain or hash (or 'exit'): ").strip()
    if ioc.lower() == "exit": 
        break

    ioc_type = detect_ioc_type(ioc)
    if ioc_type is None:
        print("Unknown IOC type")
    else:
        print(f"Detected type: {ioc_type}")

