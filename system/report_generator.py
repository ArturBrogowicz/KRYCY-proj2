import folium
import jinja2
from datetime import datetime
from folium.plugins import MarkerCluster
from config import RAPORT_TEMPLATE_PATH

class ReportGenerator:
    def generate(self, flows_df, alerts_df, output_file="report.html"):
        m = folium.Map(location=[20.0, 0.0], zoom_start=2)
        marker_cluster = MarkerCluster().add_to(m)

        if not alerts_df.empty:
            valid_geo = alerts_df.dropna(subset=['coords'])
            if not valid_geo.empty:
                # Aggregate alerts by location
                grouped = valid_geo.groupby(['coords', 'country']).agg({
                    'src_ip': 'count',
                    'alert_name': lambda x: list(set(x))[:3]
                }).reset_index()

                print(f"[*] Map: Aggregating {len(valid_geo)} events to {len(grouped)} locations.")

                for _, row in grouped.iterrows():
                    lat, lon = row['coords']
                    count = row['src_ip']
                    country = row['country']
                    alerts_txt = ", ".join(row['alert_name'])

                    color = 'red' if count > 50 else 'orange'
                    if count < 10: color = 'blue'

                    html_popup = f"<b>Country:</b> {country}<br><b>Count:</b> {count}<br><b>Types:</b> {alerts_txt}"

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
            template = env.get_template(RAPORT_TEMPLATE_PATH)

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
            print(f"[*] Report generated: {output_file}")
        except Exception as e:
            print(f"[!] Template error: {e}")