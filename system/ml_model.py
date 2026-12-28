import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler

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
        print(f"[*] Training model on data: {train_csv}")
        try:
            df = pd.read_csv(train_csv)
        except Exception as e:
            print(f"[!] File read error: {e}")
            return

        # Fill missing columns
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
        print("--- Training Results ---")
        print(confusion_matrix(y_test, y_pred))

        self.model = clf
        joblib.dump({'model': clf, 'scaler': self.scaler}, output_model_path)
        print(f"[*] Model saved to {output_model_path}")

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

        # classes_ is sorted alphabetically, so look up the 'malicious' column explicitly
        malicious_idx = list(self.model.classes_).index('malicious')
        probs = self.model.predict_proba(X_scaled)[:, malicious_idx]
        scan_df['ml_confidence'] = probs
        scan_df['ml_prediction'] = (probs >= threshold).astype(int)

        return scan_df[scan_df['ml_prediction'] == 1].copy()