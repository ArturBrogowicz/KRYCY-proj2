import click
import pandas as pd
from nfstream import NFStreamer

from config import MODEL_PATH
from sigma_detector import SigmaDetector
from ml_model import MLManager
from enrichment import Enricher
from report_generator import ReportGenerator

@click.group()
def cli():
    pass

@cli.command()
@click.option('--pcap', required=True)
@click.option('--rules', default='rules.yml')
@click.option('--threshold', default=0.8)
def analyze(pcap, rules, threshold):
    print(f"[*] Analysis started: {pcap}")

    try:
        streamer = NFStreamer(source=pcap, statistical_analysis=True)
        df = streamer.to_pandas()
    except Exception as e:
        print(f"[!] NFStream error: {e}")
        return
    print(f"[*] Processed {len(df)} flows.")

    all_alerts = pd.DataFrame()

    # Sigma Detection
    sigma = SigmaDetector(rules)
    sigma_alerts = sigma.detect(df)
    if not sigma_alerts.empty:
        sigma_alerts['source'] = 'Sigma'
        all_alerts = pd.concat([all_alerts, sigma_alerts])
        print(f"[*] Sigma detected {len(sigma_alerts)} threats.")

    # ML Detection
    ml = MLManager()
    if ml.load_model(MODEL_PATH):
        ml_alerts = ml.predict(df, threshold=threshold)
        if not ml_alerts.empty:
            ml_alerts['source'] = 'ML'
            ml_alerts['alert_name'] = 'Anomalous Traffic'
            all_alerts = pd.concat([all_alerts, ml_alerts])
            print(f"[*] ML detected {len(ml_alerts)} anomalies.")

    # Enrichment and Reporting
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