import argparse
import ipaddress
import os
import re
import time

import requests
from dotenv import load_dotenv
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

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

ABUSE_MALICIOUS_SCORE = 75
ABUSE_SUSPICIOUS_SCORE = 25
VT_MALICIOUS_ENGINES = 5
VT_SUSPICIOUS_ENGINES = 1
VT_DELAY_SECONDS = 15

VERDICT_COLORS = {
    "MALICIOUS": "bold red",
    "SUSPICIOUS": "yellow",
    "NO KNOWN REPORTS": "green",
    "NO DATA": "dim",
}

console = Console(highlight=False)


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


def check_virustotal(ioc, ioc_type):
    url = f"{VT_URL}/{VT_ENDPOINTS[ioc_type]}/{ioc}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()["data"]["attributes"]["last_analysis_stats"]


def show_abuseipdb(data):
    console.print("[bold]AbuseIPDB[/bold]")
    console.print(f"  Abuse score:   {data['abuseConfidenceScore']}/100")
    console.print(f"  Total reports: {data['totalReports']}")
    console.print(f"  Country:       {data['countryCode']}")
    console.print(f"  ISP:           {escape(str(data['isp']))}")
    console.print(f"  Usage type:    {escape(str(data['usageType']))}")


def show_virustotal(stats):
    console.print("[bold]VirusTotal[/bold]")
    if stats is None:
        console.print("  Not found in VirusTotal (no known analysis)")
        return
    total = sum(stats.values())
    console.print(f"  Malicious:  {stats['malicious']}/{total} engines")
    console.print(f"  Suspicious: {stats['suspicious']}/{total} engines")
    console.print(f"  Harmless:   {stats['harmless']}/{total} engines")
    console.print(f"  Undetected: {stats['undetected']}/{total} engines")


def get_verdict(abuse_data, vt_stats):
    reasons = []
    verdict = "NO KNOWN REPORTS"

    if abuse_data is None and vt_stats is None:
        return "NO DATA", ["No source returned information about this IOC"]

    if abuse_data is not None:
        score = abuse_data["abuseConfidenceScore"]
        if score >= ABUSE_MALICIOUS_SCORE:
            verdict = "MALICIOUS"
            reasons.append(f"AbuseIPDB score {score}/100")
        elif score >= ABUSE_SUSPICIOUS_SCORE:
            reasons.append(f"AbuseIPDB score {score}/100")
            if verdict != "MALICIOUS":
                verdict = "SUSPICIOUS"

    if vt_stats is not None:
        malicious = vt_stats["malicious"]
        suspicious = vt_stats["suspicious"]
        if malicious >= VT_MALICIOUS_ENGINES:
            verdict = "MALICIOUS"
            reasons.append(f"{malicious} VirusTotal engines flagged it as malicious")
        elif malicious >= VT_SUSPICIOUS_ENGINES or suspicious > 0:
            reasons.append(
                f"{malicious} malicious and {suspicious} suspicious VirusTotal engines"
            )
            if verdict != "MALICIOUS":
                verdict = "SUSPICIOUS"

    if not reasons:
        reasons.append("No detections in the consulted sources")

    return verdict, reasons


def show_verdict(verdict, reasons):
    color = VERDICT_COLORS[verdict]
    text = "\n".join(f"- {reason}" for reason in reasons)
    console.print(
        Panel(text, title=f"[{color}]{verdict}[/{color}]", border_style=color.split()[-1])
    )


def analyze(ioc):
    ioc_type = detect_ioc_type(ioc)
    if ioc_type is None:
        console.print("[red]Unknown IOC type[/red]")
        return

    console.print(f"Detected type: [cyan]{ioc_type}[/cyan]")

    if ioc_type == "ip" and not ipaddress.ip_address(ioc).is_global:
        console.print("Private or reserved IP: not checked against public services")
        return

    abuse_data = None
    vt_stats = None

    if ioc_type == "ip":
        try:
            abuse_data = check_abuseipdb(ioc)
            show_abuseipdb(abuse_data)
        except requests.HTTPError as error:
            console.print(f"[red]AbuseIPDB error: HTTP {error.response.status_code}[/red]")
        except requests.RequestException:
            console.print("[red]Could not connect to AbuseIPDB.[/red]")

    try:
        vt_stats = check_virustotal(ioc, ioc_type)
        show_virustotal(vt_stats)
    except requests.HTTPError as error:
        console.print(f"[red]VirusTotal error: HTTP {error.response.status_code}[/red]")
    except requests.RequestException:
        console.print("[red]Could not connect to VirusTotal.[/red]")

    verdict, reasons = get_verdict(abuse_data, vt_stats)
    show_verdict(verdict, reasons)


def read_iocs(path):
    iocs = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line and not line.startswith("#"):
                iocs.append(line)
    return iocs


def parse_args():
    parser = argparse.ArgumentParser(
        description="Check the reputation of IPs, domains and file hashes."
    )
    parser.add_argument("--file", help="text file with one IOC per line")
    return parser.parse_args()


def run_interactive():
    while True:
        ioc = input("\nEnter an IP, domain or hash (or 'exit'): ").strip()
        if ioc.lower() == "exit":
            break
        analyze(ioc)


def run_file(path):
    iocs = read_iocs(path)
    console.print(f"Loaded {len(iocs)} IOCs from {escape(path)}")
    for number, ioc in enumerate(iocs, start=1):
        if number > 1:
            console.print(f"[dim]Waiting {VT_DELAY_SECONDS}s (VirusTotal rate limit)...[/dim]")
            time.sleep(VT_DELAY_SECONDS)
        console.rule(f"{number}/{len(iocs)}: {escape(ioc)}")
        analyze(ioc)


args = parse_args()
if args.file:
    run_file(args.file)
else:
    run_interactive()
