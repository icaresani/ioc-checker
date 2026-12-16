# IOC Checker

A command-line threat intelligence tool written in Python that checks the reputation
of IP addresses, domains and file hashes against AbuseIPDB and VirusTotal, and combines
the results into a verdict with its reasons.



## Features

- Detects the IOC type automatically: IPv4/IPv6, domain, MD5, SHA-1 or SHA-256
- Checks public IPs against **AbuseIPDB** (abuse score, reports, country, ISP)
- Checks IPs, domains and hashes against **VirusTotal** (votes from 70+ security engines)
- Skips private and reserved IPs, which cannot be reported by external sources
- Combines both sources into a verdict: **MALICIOUS**, **SUSPICIOUS**, **NO KNOWN REPORTS** or **NO DATA**
- Explains the reasons behind each verdict
- Analyzes a list of IOCs from a file, respecting the VirusTotal free API rate limit
- API keys are loaded from a `.env` file and never stored in the code

## Requirements

- Python 3.10 or higher
- Free API keys from [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com)

## Installation

```
git clone https://github.com/icaresani/ioc-checker.git
cd ioc-checker
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

On Linux or macOS, activate the virtual environment with `source venv/bin/activate`.

Copy `.env.example` to `.env` and add your API keys:

```
VIRUSTOTAL_API_KEY=your-virustotal-api-key
ABUSEIPDB_API_KEY=your-abuseipdb-api-key
```

Never commit the `.env` file. It is already listed in `.gitignore`.

## Usage

```
python main.py                    # interactive mode
python main.py --file iocs.txt    # check every IOC in a file (one per line)
```

## Verdict rules

| Verdict | Condition |
| --- | --- |
| MALICIOUS | AbuseIPDB score >= 75, or 5+ VirusTotal engines flag it as malicious |
| SUSPICIOUS | AbuseIPDB score >= 25, or 1-4 engines flag it as malicious, or any engine flags it as suspicious |
| NO KNOWN REPORTS | Sources answered with no detections |
| NO DATA | No source returned information |

A single strong signal from any source is enough for a MALICIOUS verdict: signals are not
averaged. "No known reports" does not mean an IOC is safe, only that it has not been reported.

## Rate limits

The free VirusTotal API allows 4 requests per minute and 500 per day, and AbuseIPDB allows
1,000 checks per day. In file mode the program waits 15 seconds between IOCs. The free
VirusTotal API is for personal and educational use only.

## What I learned

- Managing API keys securely with `.env` files and `.gitignore`
- Consuming REST APIs with authentication headers and parsing nested JSON
- Handling HTTP errors such as 401, 404 and 429
- Detecting data types with regular expressions and the `ipaddress` module
- Interpreting threat intelligence: why sources disagree and why absence of evidence is not evidence of absence
- Designing detection rules and respecting API rate limits

## Disclaimer

This tool is for educational purposes.