import json,argparse
from pathlib import Path
from datetime import datetime,timezone,timedelta
ROOT=Path(__file__).resolve().parents[1]; OUT=ROOT/"data/logs/security_events.jsonl"
def events_for(scenario):
 now=datetime.now(timezone.utc); rows=[]
 def add(i,typ,**kw):
  rows.append({"event_id":f"LAB-{scenario.upper()}-{i:03}","timestamp":(now+timedelta(seconds=i)).isoformat(),"event_type":typ,"host":"LAB-SRV-01","src_ip":"192.0.2.44","username":"student.test","details":"Synthetic lab event",**kw})
 if scenario=="brute_force":
  for i in range(1,7): add(i,"auth_failure",username="student.test",auth_method="SSH",reason="invalid password")
  add(7,"auth_success",username="student.test",auth_method="SSH",reason="successful login after test sequence")
 elif scenario=="unauthorized":
  add(1,"access_denied",username="guest.test",resource="/admin/payroll",resource_class="restricted",reason="policy denied")
 elif scenario=="port_scan":
  for i,p in enumerate([21,22,23,25,53,80,443,445,3389],1): add(i,"network_connection_attempt",username="scanner.sim",dest_ip="198.51.100.10",dest_port=p,protocol="TCP",action="blocked")
 elif scenario=="all":
  for s in ["brute_force","unauthorized","port_scan"]: rows.extend(events_for(s))
 return rows
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--scenario",choices=["all","brute_force","unauthorized","port_scan"],default="all");ap.add_argument("--reset",action="store_true");a=ap.parse_args()
 OUT.parent.mkdir(parents=True,exist_ok=True)
 if a.reset or not OUT.exists(): OUT.write_text("",encoding="utf-8")
 rows=events_for(a.scenario)
 with OUT.open("a",encoding="utf-8") as f:
  for r in rows:f.write(json.dumps(r)+"\n")
 print(f"Generated {len(rows)} synthetic {a.scenario} events in {OUT}")
if __name__=="__main__":main()
