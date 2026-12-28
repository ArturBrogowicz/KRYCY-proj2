import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

GEOIP_DB_PATH = str(BASE_DIR / 'resources' / 'GeoLite2-City.mmdb')

ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_KEY')

MODEL_PATH = str(BASE_DIR / 'rf_model.pkl')

RAPORT_TEMPLATE_PATH = 'resources/report_template.html'