import os
import yaml
import pandas as pd

class SigmaDetector:
    def __init__(self, rules_path):
        self.rules_path = rules_path
        # Mapping Sigma YAML fields to NFStream DataFrame columns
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
        """Translates a single condition, e.g., PacketCount|lte: 3 -> bidirectional_packets <= 3"""
        clean_field = field
        operator = "=="

        # Handle modifiers (e.g., |max, |lte)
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

        df_column = self.field_map.get(clean_field, clean_field)

        # Add quotes if value is a string
        if isinstance(value, str):
            return f"{df_column} == '{value}'"
        else:
            return f"{df_column} {operator} {value}"

    def detect(self, df):
        if not os.path.exists(self.rules_path):
            print(f"[!] Rules file not found: {self.rules_path}")
            return pd.DataFrame()

        print(f"[*] Loading rules from {self.rules_path} (Manual Parsing)...")
        try:
            with open(self.rules_path, 'r') as f:
                yaml_content = yaml.safe_load_all(f)
                rules = list(yaml_content)
        except Exception as e:
            print(f"[!] YAML parsing error: {e}")
            return pd.DataFrame()

        alerts = []
        for rule in rules:
            if not rule: continue
            try:
                detection = rule.get('detection', {})
                selection = detection.get('selection', {})

                if not selection: continue

                # Build query string
                conditions = []
                for field, value in selection.items():
                    cond = self._convert_condition(field, value)
                    conditions.append(cond)

                query_str = " and ".join(conditions)

                # Execute query
                matches = df.query(query_str)

                if not matches.empty:
                    matches = matches.copy()
                    matches['alert_name'] = rule.get('title', 'Unknown Rule')
                    matches['alert_id'] = str(rule.get('id', 'unknown'))
                    alerts.append(matches)

            except Exception:
                # Ignore errors for individual rules
                pass

        if alerts:
            return pd.concat(alerts, ignore_index=True)
        return pd.DataFrame()