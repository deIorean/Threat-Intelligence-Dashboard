import streamlit as st
import requests
from ipwhois import IPWhois
import base64
import re
from dotenv import load_dotenv
import os

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

st.title("🛡️ Threat Intelligence Tool")

ioc = st.text_input("Enter IP, Domain, URL, or Hash:")

def detect_ioc_type(value):
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", value):
        return "hash"
    if value.startswith("http://") or value.startswith("https://"):
        return "url"
    if "." in value:
        return "domain"
    return "unknown"

def vt_url_for(ioc_value, ioc_type):
    if ioc_type == "ip":
        return f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"
    if ioc_type == "domain":
        return f"https://www.virustotal.com/api/v3/domains/{ioc_value}"
    if ioc_type == "hash":
        return f"https://www.virustotal.com/api/v3/files/{ioc_value}"
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip("=")
        return f"https://www.virustotal.com/api/v3/urls/{url_id}"
    return None

if st.button("Analyze"):
    if not ioc:
        st.error("Please enter something.")
    else:
        ioc_type = detect_ioc_type(ioc)
        st.write(f"🔍 Detected IOC Type: **{ioc_type.upper()}**")

        # Fix 1: explicit guard for unknown IOC type
        if ioc_type == "unknown":
            st.error("Unrecognized IOC type. Please enter a valid IP, domain, URL, or hash.")
            st.stop()

        # WHOIS (only for IP)
        if ioc_type == "ip":
            st.subheader("📌 WHOIS Summary")
            try:
                whois = IPWhois(ioc).lookup_rdap()
                st.write("**Organization:**", whois.get("network", {}).get("name", "N/A"))
                st.write("**Country:**", whois.get("asn_country_code", "N/A"))
                st.write("**ASN:**", whois.get("asn", "N/A"))
            except Exception as e:
                st.error(f"WHOIS Error: {e}")

        # VirusTotal
        st.subheader("🛡️ VirusTotal Summary")
        vt_url = vt_url_for(ioc, ioc_type)
        vt_headers = {"x-apikey": VT_API_KEY}  # Fix 2: distinct variable name

        try:
            resp = requests.get(vt_url, headers=vt_headers)
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                harmless = stats.get("harmless", 0)
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)  # Fix 3: added suspicious
                st.write(f"**Harmless:** {harmless}")
                st.write(f"**Malicious:** {malicious}")
                st.write(f"**Suspicious:** {suspicious}")
            else:
                st.error(f"VirusTotal error: {resp.status_code}")
        except Exception as e:
            st.error(f"VirusTotal Error: {e}")

        # AbuseIPDB (only for IP)
        if ioc_type == "ip":
            st.subheader("⚠️ AbuseIPDB Summary")
            try:
                abuse_url = "https://api.abuseipdb.com/api/v2/check"
                abuse_headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}  # Fix 2: distinct variable name
                params = {"ipAddress": ioc, "maxAgeInDays": 90}
                resp = requests.get(abuse_url, headers=abuse_headers, params=params)
                if resp.status_code == 200:
                    abuse_score = resp.json()["data"].get("abuseConfidenceScore", 0)
                    st.write(f"**Abuse Score:** {abuse_score}/100")
                else:
                    st.error("AbuseIPDB lookup failed.")
            except Exception as e:
                st.error(f"AbuseIPDB Error: {e}")