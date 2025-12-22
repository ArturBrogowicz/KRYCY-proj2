import os
import requests
import geoip2.errors
from geoip2.database import Reader
from config import GEOIP_DB_PATH, ABUSEIPDB_API_KEY

class Enricher:
    def __init__(self):
        self.geo_reader = None
        if os.path.exists(GEOIP_DB_PATH):
            try:
                self.geo_reader = Reader(GEOIP_DB_PATH)
            except Exception as e:
                print(f"[!] Error opening GeoIP DB: {e}")
        else:
            print("[!] GeoLite2-City.mmdb not found. Geolocation disabled.")

    def get_geo(self, ip):
        if not self.geo_reader:
            return None, None
        try:
            response = self.geo_reader.city(ip)
            if response.location and response.location.latitude and response.location.longitude:
                return response.country.name, (response.location.latitude, response.location.longitude)
        except (geoip2.errors.AddressNotFoundError, ValueError, AttributeError):
            pass
        return None, None

    def check_reputation(self, ip):
        # Validate API key
        if not ABUSEIPDB_API_KEY or 'YOUR_API' in ABUSEIPDB_API_KEY:
            return 0

        # Skip private IPs
        if ip.startswith(('192.168.', '10.', '172.16.', '127.')):
            return 0

        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': 90}

        try:
            r = requests.get(url, headers=headers, params=params, timeout=5)
            if r.status_code == 200:
                return r.json().get('data', {}).get('abuseConfidenceScore', 0)
        except:
            pass
        return 0

    def enrich_alerts(self, alerts_df):
        if alerts_df.empty: return alerts_df

        print("[*] Enriching data...")
        unique_ips = alerts_df['src_ip'].unique()
        ip_context = {}

        print(f"[*] Fetching data for {len(unique_ips)} unique IPs...")

        for ip in unique_ips:
            country, coords = self.get_geo(ip)
            # Check reputation
            reputation = self.check_reputation(ip)

            ip_context[ip] = {'country': country if country else "Unknown", 'coords': coords, 'reputation': reputation}

        alerts_df['country'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['country'])
        alerts_df['coords'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['coords'])
        alerts_df['abuse_score'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['reputation'])

        return alerts_df