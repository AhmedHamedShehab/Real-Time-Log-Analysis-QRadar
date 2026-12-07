from flask import Flask, jsonify, render_template_string
from pathlib import Path
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"app"))
from detector import load_events,write_alerts
app=Flask(__name__)
HTML="""<!doctype html><html><head><title>Realtime SOC Lab</title><meta http-equiv="refresh" content="10"><style>
body{margin:0;background:#0b1220;color:#eaf0f8;font:15px Arial;padding:28px}h1{margin:0 0 8px}.muted{color:#9fb0c6}.cards{display:flex;gap:14px;flex-wrap:wrap;margin:24px 0}.card{background:#18283e;padding:18px 22px;border-radius:10px;min-width:170px}.num{font-size:32px;font-weight:bold;margin-top:8px}table{width:100%;border-collapse:collapse;background:#17263a;border-radius:10px;overflow:hidden}th,td{padding:13px;text-align:left;border-bottom:1px solid #31445c}th{color:#a9bdd4}.high{color:#ff8989;font-weight:bold}.medium{color:#ffd17d;font-weight:bold}.pill{background:#263d58;padding:4px 8px;border-radius:5px}footer{margin-top:24px;color:#8397af;font-size:12px}</style></head><body>
<h1>Real-Time Log Analysis & Threat Detection</h1><div class="muted">SOC monitoring lab · correlation rules · MITRE ATT&amp;CK context</div>
<div class="cards"><div class="card">LOG EVENTS<div class="num">{{total}}</div></div><div class="card">OPEN ALERTS<div class="num">{{count}}</div></div><div class="card">HIGH SEVERITY<div class="num">{{high}}</div></div><div class="card">DETECTION RULES<div class="num">3</div></div></div>
<h2>Triggered alerts</h2><table><tr><th>Alert / Rule</th><th>Detection</th><th>Severity</th><th>Source IP</th><th>ATT&amp;CK</th><th>Status</th></tr>
{% for a in alerts %}<tr><td>{{a.alert_id}}<br><span class="muted">{{a.rule_id}}</span></td><td>{{a.name}}<br><span class="muted">{{a.description}}</span></td><td class="{{a.severity}}">{{a.severity|upper}}</td><td>{{a.src_ip}}</td><td>{{a.mitre_attack}}</td><td><span class="pill">{{a.status}}</span></td></tr>{% else %}<tr><td colspan="6">No alerts yet. Run GENERATE_EVENTS.bat to create safe sample events.</td></tr>{% endfor %}</table>
<h2>Recent log events</h2><table><tr><th>Event ID</th><th>Timestamp</th><th>Type</th><th>User</th><th>Source IP</th><th>Details</th></tr>{% for e in events %}<tr><td>{{e.event_id}}</td><td>{{e.timestamp}}</td><td>{{e.event_type}}</td><td>{{e.get('username','-')}}</td><td>{{e.get('src_ip','-')}}</td><td>{{e.get('details','-')}}</td></tr>{% endfor %}</table>
<footer>Local synthetic telemetry only. This dashboard is a lab harness, not IBM QRadar or Wazuh. Auto-refresh: 10 seconds.</footer></body></html>"""
def read_alerts():
 p=ROOT/"data/logs/alerts.jsonl"
 if not p.exists(): return []
 out=[]
 for l in p.read_text().splitlines():
  try: out.append(json.loads(l))
  except: pass
 return out
@app.route("/")
def home():
 events=load_events(); alerts=write_alerts()
 return render_template_string(HTML,total=len(events),count=len(alerts),high=sum(a["severity"]=="high" for a in alerts),alerts=alerts,events=events[-20:][::-1])
@app.route("/api/alerts")
def api_alerts(): return jsonify(write_alerts())
@app.route("/api/events")
def api_events(): return jsonify(load_events())
@app.route("/health")
def health(): return jsonify(status="ok",events=len(load_events()),alerts=len(write_alerts()))
if __name__=="__main__": app.run(host="127.0.0.1",port=8090,debug=False)
