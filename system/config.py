import os

# Configuration constants
GEOIP_DB_PATH = '/resources/GeoLite2-City.mmdb'
# Default key provided in legacy code
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_KEY', 'd25ec725ffedb1137644a8e614fb04aa837495a0de8ab7cbc54d939867177d720f5c3e09482f7c77')
MODEL_PATH = './../rf_model.pkl'
RAPORT_TEMPLATE_PATH = '/resources/report_template.html'