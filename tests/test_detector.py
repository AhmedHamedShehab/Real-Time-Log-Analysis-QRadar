import sys,unittest,json,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"app"))
from detector import detect
class DetectorTests(unittest.TestCase):
 def test_bruteforce_detected(self):
  ev=[{"event_id":str(i),"event_type":"auth_failure","src_ip":"192.0.2.1","username":"a"} for i in range(5)]
  a=detect(ev);self.assertTrue(any(x["rule_id"]=="QR-1001" for x in a))
 def test_unauthorized_detected(self):
  ev=[{"event_id":"x","event_type":"access_denied","resource_class":"restricted","resource":"/admin","src_ip":"192.0.2.2","username":"guest"}]
  self.assertTrue(any(x["rule_id"]=="QR-1002" for x in detect(ev)))
 def test_port_scan_detected(self):
  ev=[{"event_id":str(i),"event_type":"network_connection_attempt","src_ip":"192.0.2.3","dest_port":p} for i,p in enumerate(range(20,28))]
  self.assertTrue(any(x["rule_id"]=="QR-1003" for x in detect(ev)))
 def test_below_threshold_no_bruteforce(self):
  ev=[{"event_id":str(i),"event_type":"auth_failure","src_ip":"192.0.2.1","username":"a"} for i in range(4)]
  self.assertFalse(any(x["rule_id"]=="QR-1001" for x in detect(ev)))
if __name__=="__main__":unittest.main()
