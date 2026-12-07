import json, re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOG=ROOT/"data/logs/security_events.jsonl"
ALERTS=ROOT/"data/logs/alerts.jsonl"
RULES=ROOT/"rules/detection_rules.json"

def load_events():
    if not LOG.exists(): return []
    rows=[]
    for line in LOG.read_text(encoding="utf-8").splitlines():
        try: rows.append(json.loads(line))
        except json.JSONDecodeError: continue
    return rows

def detect(events):
    rules=json.loads(RULES.read_text(encoding="utf-8"))
    alerts=[]
    # Excessive authentication failures grouped by source IP and account.
    threshold=rules["brute_force"]["threshold"]
    groups=defaultdict(list)
    for e in events:
        if e.get("event_type")=="auth_failure":
            groups[(e.get("src_ip"),e.get("username"))].append(e)
    for (ip,user),items in groups.items():
        if len(items)>=threshold:
            alerts.append(make_alert("QR-1001","Excessive failed logins", "high", "T1110.001",
              f"{len(items)} failed logins for {user} from {ip}; threshold {threshold}.",items))
    # Unauthorized access attempt / denied access to protected resource.
    for e in events:
        if e.get("event_type")=="access_denied" and e.get("resource_class")=="restricted":
            alerts.append(make_alert("QR-1002","Unauthorized access attempt","high","T1078",
              f"Denied access to restricted resource {e.get('resource')} by {e.get('username')} from {e.get('src_ip')}.",[e]))
    # Port scan heuristic: distinct destination ports per source within event batch.
    ports=defaultdict(set); port_events=defaultdict(list)
    for e in events:
        if e.get("event_type")=="network_connection_attempt":
            ports[e.get("src_ip")].add(e.get("dest_port")); port_events[e.get("src_ip")].append(e)
    for ip,seen in ports.items():
        if len(seen)>=rules["port_scan"]["distinct_ports"]:
            alerts.append(make_alert("QR-1003","Potential port scanning","medium","T1046",
              f"{len(seen)} distinct destination ports contacted by {ip}; threshold {rules['port_scan']['distinct_ports']}.",port_events[ip]))
    # De-duplicate same rule and evidence IDs on repeated refresh.
    unique={}
    for a in alerts:
        key=(a["rule_id"],tuple(sorted(a["event_ids"])))
        unique[key]=a
    return list(unique.values())

def make_alert(rule_id,name,severity,technique,description,events):
    return {"alert_id":rule_id+"-"+str(sum(sum(ord(c) for c in e.get("event_id","")) for e in events)%1000000).zfill(6),
      "rule_id":rule_id,"name":name,"severity":severity,"mitre_attack":technique,
      "description":description,"src_ip":events[0].get("src_ip","unknown"),
      "username":events[0].get("username","unknown"),
      "event_ids":[e.get("event_id") for e in events],
      "created_at":datetime.now(timezone.utc).isoformat(),"status":"Open"}

def write_alerts():
    alerts=detect(load_events())
    ALERTS.write_text("".join(json.dumps(a)+"\n" for a in alerts),encoding="utf-8")
    return alerts

if __name__=="__main__":
    result=write_alerts()
    print(f"Analyzed {len(load_events())} events; generated {len(result)} alerts.")
    for a in result: print(a["rule_id"],a["name"],a["severity"],a["mitre_attack"])
