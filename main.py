import os

from dotenv import load_dotenv

load_dotenv()

vt_key = os.getenv("VIRUSTOTAL_API_KEY")
abuse_key = os.getenv("ABUSEIPDB_API_KEY")

print ("VirusTotal key loaded:",vt_key is not None)
print("AbuseIPDB key loaded:", abuse_key is not None)
