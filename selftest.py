"""python selftest.py  - runs the whole scan chain on the sample scans. No network and no nmap needed."""
import copy, os, tempfile

import monitor, parser, rules, explain, scan_incidents

tmp = tempfile.mkdtemp()
monitor.INCIDENT_FILE = os.path.join(tmp, "incident_reports.csv")      # keep the real incident file untouched
scan_incidents.SCAN_DIR = os.path.join(tmp, "scans")
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
ok = True


def check(label, cond):
    global ok
    ok = ok and bool(cond)
    print(("PASS  " if cond else "FAIL  ") + label)


normal = parser.parse_xml(os.path.join(here, "normal_device.xml"))
risky = parser.parse_xml(os.path.join(here, "risky_device.xml"))
down = parser.parse_xml(os.path.join(here, "host_down.xml"))
broken = parser.parse_xml(os.path.join(here, "does_not_exist.xml"))

check("parser: normal device has 3 open ports and an OS guess", len(normal["ports"]) == 3 and normal["os_guess"] == "Linux 5.4")
check("parser: host down and broken file give a status, not a crash", down["status"] == "host_down" and broken["status"] == "error")

f_normal, f_risky = rules.evaluate(normal), rules.evaluate(risky)
check("rules: normal device has no risky services", rules.highest_risk(f_normal) == "Low")
check("rules: telnet is High and opens an incident", any(f["port"] == 23 and f["risk"] == "High" and f["opens_incident"] for f in f_risky))
check("rules: unknown port 7777 is Unverified (never Low)", any(f["port"] == 7777 and f["risk"] == "Unverified" and not f["known"] for f in f_risky))
check("explain: Hikvision is a likely camera", explain.device_type(risky) == "Likely IP camera")
check("explain: summary is plain English", "risky service" in explain.summary(risky, f_risky))

check("incidents: first scan of a normal device opens nothing", scan_incidents.process_scan("web1", normal, f_normal) == [])
check("incidents: risky device opens a Telnet incident", len(scan_incidents.process_scan("cam1", risky, f_risky)) == 1)
check("incidents: scanning again makes no duplicate", scan_incidents.process_scan("cam1", risky, f_risky) == [])
check("incidents: a failed scan opens nothing", scan_incidents.process_scan("x", down, []) == [])

changed = copy.deepcopy(normal)
changed["ports"].append({"port": 8080, "protocol": "tcp", "service": "http-proxy", "product": "", "version": ""})
check("incidents: a new open port opens an incident", len(scan_incidents.process_scan("web1", changed, rules.evaluate(changed))) == 1)
check("incidents: the incident closes when the port is closed again", len(scan_incidents.process_scan("web1", normal, f_normal)) == 1)
opened = [r for r in monitor.get_incident_reports() if r["device_name"] == "web1"]
check("incidents: it is marked Resolved", opened and opened[-1]["status"] == "Resolved")

monitor.create_incident("cam1", "192.168.1.20", monitor.now())
monitor.resolve_incident("cam1", monitor.now())
still = [r for r in monitor.get_incident_reports() if r["device_name"] == "cam1" and r["status"] == "Open"]
check("incidents: ping recovery does not close the Telnet incident", len(still) == 1)
print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
raise SystemExit(0 if ok else 1)
