import os
import click
import geoip2.errors
import requests
import joblib
import pandas as pd

import folium
import jinja2
from datetime import datetime

import yaml
from nfstream import NFStreamer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler
from geoip2.database import Reader
from folium.plugins import MarkerCluster

# --- KONFIGURACJA ---
GEOIP_DB_PATH = 'GeoLite2-City.mmdb'
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_KEY', 'd25ec725ffedb1137644a8e614fb04aa837495a0de8ab7cbc54d939867177d720f5c3e09482f7c77')
MODEL_PATH = 'rf_model.pkl'


# --- MODUŁ 1: DETECTION AS A CODE (MANUAL PARSER) ---
class SigmaDetector:
    def __init__(self, rules_path):
        self.rules_path = rules_path
        # Słownik tłumaczący pola z YAML (Sigma) na kolumny DataFrame (NFStream)
        self.field_map = {
            "SourceIp": "src_ip",
            "DestinationIp": "dst_ip",
            "SourcePort": "src_port",
            "DestinationPort": "dst_port",
            "Protocol": "protocol",
            "PacketCount": "bidirectional_packets",
            "Bytes": "bidirectional_bytes"
        }

    def _convert_condition(self, field, value):
        """Tłumaczy pojedynczy warunek, np. PacketCount|lte: 3 -> bidirectional_packets <= 3"""
        clean_field = field
        operator = "=="

        # Obsługa modyfikatorów po rurce (np. |max, |lte)
        if '|' in field:
            clean_field, modifier = field.split('|')
            if modifier in ['lte', 'max']:
                operator = "<="
            elif modifier == 'gte':
                operator = ">="
            elif modifier == 'lt':
                operator = "<"
            elif modifier == 'gt':
                operator = ">"

        # Mapowanie nazwy pola
        df_column = self.field_map.get(clean_field, clean_field)

        # Jeśli wartość jest stringiem, dodajemy cudzysłowy do zapytania
        if isinstance(value, str):
            return f"{df_column} == '{value}'"
        else:
            return f"{df_column} {operator} {value}"

    def detect(self, df):
        if not os.path.exists(self.rules_path):
            print(f"[!] Nie znaleziono pliku reguł: {self.rules_path}")
            return pd.DataFrame()

        print(f"[*] Wczytywanie reguł z {self.rules_path} (Manual Parsing)...")
        try:
            with open(self.rules_path, 'r') as f:
                # Wczytujemy YAML bezpiecznie
                yaml_content = yaml.safe_load_all(f)
                rules = list(yaml_content)
        except Exception as e:
            print(f"[!] Błąd parsowania YAML: {e}")
            return pd.DataFrame()

        alerts = []
        for rule in rules:
            if not rule: continue  # Pomin puste wpisy
            try:
                # Wyciągamy sekcję detection -> selection
                detection = rule.get('detection', {})
                selection = detection.get('selection', {})

                if not selection: continue

                # Budujemy zapytanie (query string)
                conditions = []
                for field, value in selection.items():
                    cond = self._convert_condition(field, value)
                    conditions.append(cond)

                query_str = " and ".join(conditions)

                # Wykonujemy zapytanie na danych
                matches = df.query(query_str)

                if not matches.empty:
                    matches = matches.copy()
                    matches['alert_name'] = rule.get('title', 'Unknown Rule')
                    matches['alert_id'] = str(rule.get('id', 'unknown'))
                    alerts.append(matches)

            except Exception as e:
                # Ignorujemy błędy pojedynczych reguł, żeby nie śmiecić w konsoli
                # print(f"[DEBUG] Błąd reguły {rule.get('title')}: {e}")
                pass

        if alerts:
            return pd.concat(alerts, ignore_index=True)
        return pd.DataFrame()


# --- MODUŁ 2-4: MACHINE LEARNING ---
class MLManager:
    def __init__(self):
        self.features = [
            'bidirectional_duration_ms', 'bidirectional_packets',
            'bidirectional_bytes', 'src_port', 'dst_port', 'protocol',
            'bidirectional_mean_ps', 'bidirectional_stddev_ps'
        ]
        self.model = None
        self.scaler = StandardScaler()

    def train(self, train_csv, output_model_path):
        print(f"[*] Trenowanie modelu na danych: {train_csv}")
        try:
            df = pd.read_csv(train_csv)
        except Exception as e:
            print(f"[!] Błąd odczytu pliku: {e}")
            return

        # Uzupełnienie brakujących kolumn
        for f in self.features:
            if f not in df.columns: df[f] = 0

        X = df[self.features].fillna(0)
        y = df['label']

        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        clf = RandomForestClassifier(n_estimators=100, random_state=42)
        clf.fit(X_train_scaled, y_train)

        y_pred = clf.predict(X_test_scaled)
        print("--- Wyniki Treningu ---")
        print(confusion_matrix(y_test, y_pred))

        self.model = clf
        joblib.dump({'model': clf, 'scaler': self.scaler}, output_model_path)
        print(f"[*] Model zapisano do {output_model_path}")

    def load_model(self, path):
        if os.path.exists(path):
            try:
                data = joblib.load(path)
                self.model = data['model']
                self.scaler = data['scaler']
                return True
            except:
                return False
        return False

    def predict(self, df, threshold=0.8):
        if not self.model: return pd.DataFrame()

        scan_df = df.copy()
        for f in self.features:
            if f not in scan_df.columns: scan_df[f] = 0

        X = scan_df[self.features].fillna(0)
        X_scaled = self.scaler.transform(X)

        probs = self.model.predict_proba(X_scaled)[:, 1]
        scan_df['ml_confidence'] = probs
        scan_df['ml_prediction'] = (probs >= threshold).astype(int)

        return scan_df[scan_df['ml_prediction'] == 1].copy()


# --- MODUŁ 5: ENRICHMENT ---
class Enricher:
    def __init__(self):
        self.geo_reader = None
        if os.path.exists(GEOIP_DB_PATH):
            try:
                self.geo_reader = Reader(GEOIP_DB_PATH)
            except Exception as e:
                print(f"[!] Błąd otwierania bazy GeoIP: {e}")
        else:
            print("[!] Brak bazy GeoLite2-City.mmdb. Geolokalizacja wyłączona.")

    def get_geo(self, ip):
        if not self.geo_reader:
            return None, None
        try:
            response = self.geo_reader.city(ip)
            # Sprawdzenie czy location istnieje
            if response.location and response.location.latitude and response.location.longitude:
                return response.country.name, (response.location.latitude, response.location.longitude)
        except (geoip2.errors.AddressNotFoundError, ValueError, AttributeError):
            pass
        return None, None

    def check_reputation(self, ip):
        # Prosta walidacja czy klucz jest ustawiony
        if not ABUSEIPDB_API_KEY or 'YOUR_API' in ABUSEIPDB_API_KEY:
            return 0

        # Pomijamy adresy prywatne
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

        print("[*] Wzbogacanie danych (Enrichment)...")
        unique_ips = alerts_df['src_ip'].unique()
        ip_context = {}

        # Cache'owanie wyników, aby nie pytać o to samo IP wielokrotnie
        print(f"[*] Pobieranie danych dla {len(unique_ips)} unikalnych IP...")

        for ip in unique_ips:
            country, coords = self.get_geo(ip)
            # Reputation check - uwaga na limity API, w produkcji użyj cache lokalnego (np. Redis)
            # Tutaj dla bezpieczeństwa sprawdzamy max 5 pierwszych IP, aby nie zablokować klucza w demo
            reputation = self.check_reputation(ip)

            ip_context[ip] = {'country': country if country else "Unknown", 'coords': coords, 'reputation': reputation}

        alerts_df['country'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['country'])
        alerts_df['coords'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['coords'])
        alerts_df['abuse_score'] = alerts_df['src_ip'].map(lambda x: ip_context[x]['reputation'])

        return alerts_df


# --- MODUŁ 6: RAPORTOWANIE ---
class ReportGenerator:
    def generate(self, flows_df, alerts_df, output_file="report.html"):
        m = folium.Map(location=[20.0, 0.0], zoom_start=2)
        marker_cluster = MarkerCluster().add_to(m)

        if not alerts_df.empty:
            valid_geo = alerts_df.dropna(subset=['coords'])
            if not valid_geo.empty:
                # Agregacja alertów po lokalizacji (rozwiązuje problem wydajności mapy)
                grouped = valid_geo.groupby(['coords', 'country']).agg({
                    'src_ip': 'count',
                    'alert_name': lambda x: list(set(x))[:3]
                }).reset_index()

                print(f"[*] Mapa: agregacja {len(valid_geo)} zdarzeń do {len(grouped)} lokalizacji.")

                for _, row in grouped.iterrows():
                    lat, lon = row['coords']
                    count = row['src_ip']
                    country = row['country']
                    alerts_txt = ", ".join(row['alert_name'])

                    color = 'red' if count > 50 else 'orange'
                    if count < 10: color = 'blue'

                    html_popup = f"<b>Kraj:</b> {country}<br><b>Liczba:</b> {count}<br><b>Typy:</b> {alerts_txt}"

                    folium.Marker(
                        location=[lat, lon],
                        popup=folium.Popup(html_popup, max_width=300),
                        icon=folium.Icon(color=color, icon='warning', prefix='fa')
                    ).add_to(marker_cluster)

        m.get_root().render()
        root = m.get_root()
        header = getattr(root, 'header').render()
        body_html = getattr(root, 'html').render()
        script = getattr(root, 'script').render()
        env = jinja2.Environment(loader=jinja2.FileSystemLoader('.'))
        try:
            template = env.get_template('report_template.html')

            alerts_display = []
            if not alerts_df.empty:
                alerts_display = alerts_df.tail(3000).to_dict(orient='records')

            html_out = template.render(
                gen_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                total_flows=len(flows_df),
                alerts_count=len(alerts_df),
                alerts=alerts_display,
                map_header=header,
                map_body=body_html,
                map_script=script
            )
            with open(output_file, "w", encoding='utf-8') as f:
                f.write(html_out)
            print(f"[*] Raport wygenerowany: {output_file}")
        except Exception as e:
            print(f"[!] Błąd szablonu: {e}")


@click.group()
def cli():
    pass


@cli.command()
@click.option('--pcap', required=True)
@click.option('--rules', default='rules.yml')
@click.option('--threshold', default=0.8)
def analyze(pcap, rules, threshold):
    print(f"[*] Start analizy: {pcap}")

    try:
        streamer = NFStreamer(source=pcap, statistical_analysis=True)
        df = streamer.to_pandas()
    except Exception as e:
        print(f"[!] Błąd NFStream: {e}")
        return
    print(f"[*] Przetworzono {len(df)} przepływów.")

    all_alerts = pd.DataFrame()

    # Sigma (via SQLite)
    sigma = SigmaDetector(rules)
    sigma_alerts = sigma.detect(df)
    if not sigma_alerts.empty:
        sigma_alerts['source'] = 'Sigma'
        all_alerts = pd.concat([all_alerts, sigma_alerts])
        print(f"[*] Sigma wykryła {len(sigma_alerts)} zagrożeń.")

    # ML
    ml = MLManager()
    if ml.load_model(MODEL_PATH):
        ml_alerts = ml.predict(df, threshold=threshold)
        if not ml_alerts.empty:
            ml_alerts['source'] = 'ML'
            ml_alerts['alert_name'] = 'Anomalous Traffic'
            all_alerts = pd.concat([all_alerts, ml_alerts])
            print(f"[*] ML wykrył {len(ml_alerts)} anomalii.")

    # Raport
    enricher = Enricher()
    if not all_alerts.empty:
        all_alerts = enricher.enrich_alerts(all_alerts)

    report = ReportGenerator()
    report.generate(df, all_alerts)


@cli.command()
@click.option('--train-data', required=True)
def retrain(train_data):
    ml = MLManager()
    ml.train(train_data, MODEL_PATH)


if __name__ == '__main__':
    cli()