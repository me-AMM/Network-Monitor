"""python test_v2.py  - checks the version 2 features. No network, no nmap and no window needed.
(test_extras.py checks email alerts, the tray, the service without a window and the Windows parts.)

Covers: incident cache, archive, change-only logs and rotation, Quick/Deep baselines, the scan timetable,
rules upload/restore, moved-device detection and the web page.
"""
import copy, csv, json, os, queue, shutil, tempfile, time
from datetime import datetime, timedelta

import device_ids, monitor, parser, rules, scan_incidents, scanflow, scheduler, shared, discovery

tmp = tempfile.mkdtemp()
here = os.path.dirname(os.path.abspath(__file__))
monitor.INCIDENT_FILE = os.path.join(tmp, "incident_reports.csv")
monitor.ARCHIVE_FILE = os.path.join(tmp, "incident_archive.csv")
monitor.LOG_FILE = os.path.join(tmp, "monitor_log.txt")
monitor.CSV_LOG = os.path.join(tmp, "monitor_log.csv")
monitor.LOG_DIR = os.path.join(tmp, "logs")
scan_incidents.SCAN_DIR = scanflow.SCAN_DIR = os.path.join(tmp, "scans")
shutil.copy(rules.RULES_FILE, os.path.join(tmp, "rules.csv"))
rules.RULES_FILE = os.path.join(tmp, "rules.csv")
rules.BACKUP_DIR = os.path.join(tmp, "backups", "rules")
ok = True


def check(label, cond):
    global ok
    ok = ok and bool(cond)
    print(("PASS  " if cond else "FAIL  ") + label)


def reset_incidents():
    for f in (monitor.INCIDENT_FILE, monitor.ARCHIVE_FILE):
        if os.path.exists(f):
            os.remove(f)
    monitor._cache.update(rows=None, stamp=None, path=None)
    shutil.rmtree(scan_incidents.SCAN_DIR, ignore_errors=True)


def opened(name):
    return {r["incident_type"]: r for r in monitor.open_incidents(name)}


# ---------------------------------------------------------------- incident cache
print("-- incident cache")
reset_incidents()
with open(monitor.INCIDENT_FILE, "w", newline="", encoding="utf-8") as f:       # a version 1 file
    w = csv.writer(f)
    w.writerow(monitor.FIELDS[:-1])
    w.writerow(["INC-1", "pc1", "10.0.0.1", "No ping response", "High", "Open", "2026-01-01 10:00:00", "", "x"])
    w.writerow(["INC-2", "pc1", "10.0.0.1", "Risky service open (port 23)", "High", "Open", "2026-01-01 10:00:00", "", "y"])
rows = monitor.get_incident_reports()
check("a version 1 file gets the found_by column (Ping / Deep)", [r["found_by"] for r in rows] == ["Ping", "Deep"])
with open(monitor.INCIDENT_FILE, encoding="utf-8") as f:
    check("the file itself is updated too", f.readline().strip().endswith("found_by"))

calls = {"n": 0}
real_read = monitor._read_file
monitor._read_file = lambda p: (calls.__setitem__("n", calls["n"] + 1), real_read(p))[1]
v = monitor.version()
for _ in range(200):
    monitor.get_open_incident("pc1")
check("200 lookups read the file 0 times (cache)", calls["n"] == 0)
monitor.create_incident("pc2", "10.0.0.2", monitor.now())
monitor.resolve_incident("pc2", monitor.now())
check("open and close do not re-read the file", calls["n"] == 0)
check("each change bumps the version", monitor.version() == v + 2)
time.sleep(0.05)
with open(monitor.INCIDENT_FILE, "a", newline="", encoding="utf-8") as f:     # someone edits the file
    csv.writer(f).writerow(["INC-9", "pc9", "10.0.0.9", "No ping response", "High", "Open", monitor.now(), "", "", "Ping"])
check("an outside edit of the file is noticed", monitor.get_open_incident("pc9") == "INC-9" and calls["n"] == 1)
monitor._read_file = real_read
check("one issue is still one incident", monitor.create_incident("pc1", "10.0.0.1", monitor.now()) is None)

print("-- archive")
reset_incidents()
old = (datetime.now() - timedelta(days=200)).strftime(monitor.TIME_FORMAT)
monitor.create_incident("a", "1.1.1.1", old)
monitor.resolve_incident("a", old)
monitor.create_incident("b", "1.1.1.2", monitor.now())
monitor.resolve_incident("b", monitor.now())
monitor.create_incident("c", "1.1.1.3", old)                                   # old but still open
check("old resolved incidents are archived", monitor.archive_old() == 1)
names = [r["device_name"] for r in monitor.get_incident_reports()]
check("recent and open incidents stay", names == ["b", "c"])
check("export includes the archive", [r["device_name"] for r in monitor.get_all_incidents()] == ["a", "b", "c"])

# ---------------------------------------------------------------- logs
print("-- logs")
monitor._log.update(day=None, changes=0)
monitor.start_logs()
check("same status is not logged", monitor.log_change("pc1", "10.0.0.1", "reachable", "reachable", monitor.now()) is False)
check("a change is logged", monitor.log_change("pc1", "10.0.0.1", "reachable", "no_response", monitor.now()) is True)
check("the first result after start counts as a change", monitor.log_change("pc2", "10.0.0.2", "not_checked", "reachable", monitor.now()))
monitor.log_summary([("pc1", "10.0.0.1", "no_response"), ("pc2", "10.0.0.2", "reachable")])
with open(monitor.CSV_LOG, encoding="utf-8") as f:
    lines = f.read().splitlines()
check("CSV log has the event column", lines[0] == monitor.CSV_LOG_HEADER)
check("2 changes + 2 hourly rows", sum(l.endswith(",change") for l in lines) == 2 and sum(l.endswith(",hourly") for l in lines) == 2)
with open(monitor.LOG_FILE, encoding="utf-8") as f:
    txt = f.read()
check("hourly summary line in the text log", "SUMMARY" in txt and "1 reachable, 1 no response" in txt)

yesterday = time.time() - 86400
os.utime(monitor.LOG_FILE, (yesterday, yesterday))
os.utime(monitor.CSV_LOG, (yesterday, yesterday))
os.makedirs(monitor.LOG_DIR, exist_ok=True)
for days in (3, 14, 15, 30):
    d = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    open(os.path.join(monitor.LOG_DIR, f"monitor_log_{d}.txt"), "w").close()
monitor._log["day"] = None
monitor.log_text("new day")
day = datetime.fromtimestamp(yesterday).strftime("%Y-%m-%d")
check("yesterday's logs moved to logs\\", os.path.exists(os.path.join(monitor.LOG_DIR, f"monitor_log_{day}.txt"))
      and os.path.exists(os.path.join(monitor.LOG_DIR, f"monitor_log_{day}.csv")))
left = sorted(os.listdir(monitor.LOG_DIR))
check("logs older than 14 days are deleted", not any((datetime.now() - timedelta(days=d)).strftime("%Y-%m-%d") in "".join(left) for d in (15, 30))
      and (datetime.now() - timedelta(days=14)).strftime("%Y-%m-%d") in "".join(left))
with open(monitor.CSV_LOG, encoding="utf-8") as f:
    check("today's CSV log starts fresh with a header", f.readline().strip() == monitor.CSV_LOG_HEADER)

# ---------------------------------------------------------------- Quick and Deep baselines
print("-- quick and deep baselines")
reset_incidents()
quick = parser.parse_xml(os.path.join(here, "samples", "quick_device.xml"))
check("parser: Quick sample lists the ports it looked at", parser.port_set(quick["scanned_ports"]) == {21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389})
quick["scan_type"] = "Quick"
deep = copy.deepcopy(quick)
deep.update(scan_type="Deep", scanned_ports="1-10000", os_guess="Linux 5.4")
deep["ports"].append({"port": 8080, "protocol": "tcp", "service": "http-proxy", "product": "", "version": ""})


def run(scan, name="web1"):
    return scan_incidents.process_scan(name, scan, rules.evaluate(scan))


run(deep)                                                          # Deep baseline: 22, 80, 443, 8080
run(quick)                                                         # Quick baseline: 22, 80, 443
check("a Quick scan does not report Deep-only port 8080 as missing or new", opened("web1") == {})
q2 = copy.deepcopy(quick)
q2["ports"].append({"port": 3389, "protocol": "tcp", "service": "ms-wbt-server", "product": "", "version": ""})
q2["ports"].append({"port": 110, "protocol": "tcp", "service": "pop3", "product": "", "version": ""})
run(q2)
o = opened("web1")
check("Quick finds risky RDP (3389) and new port 110", "Risky service open (port 3389)" in o and "New open port (port 110)" in o)
check("they are marked found_by Quick", {r["found_by"] for r in o.values()} == {"Quick"})
q3 = copy.deepcopy(q2)
q3["ports"] = [p for p in q3["ports"] if p["port"] != 110]
q3["ports"].append({"port": 9999, "protocol": "tcp", "service": "x", "product": "", "version": ""})   # outside its list
run(q3)
o = opened("web1")
check("Quick closes its own incident when the port is closed again", "New open port (port 110)" not in o)
check("Quick ignores ports outside the ports it looked at", not any("9999" in k for k in o))

reset_incidents()
run(deep)
run(quick)
d2 = copy.deepcopy(deep)
d2["ports"].append({"port": 5000, "protocol": "tcp", "service": "upnp", "product": "", "version": ""})
run(d2)
check("Deep finds new port 5000 against the Deep baseline", opened("web1").get("New open port (port 5000)", {}).get("found_by") == "Deep")
run(quick)
check("a Quick scan never closes what a Deep scan found", "New open port (port 5000)" in opened("web1"))
run(deep)
check("a later Deep scan matching the baseline closes it", "New open port (port 5000)" not in opened("web1"))

reset_incidents()
run(deep)
run(quick)
run(q2)                                                            # Quick: 3389 risky, 110 new
d3 = copy.deepcopy(deep)
d3["ports"].append({"port": 110, "protocol": "tcp", "service": "pop3", "product": "", "version": ""})
run(d3)                                                            # Deep: 110 still open, 3389 closed
o = opened("web1")
check("Deep closes a Quick incident it can judge (3389 is closed now)", "Risky service open (port 3389)" not in o)
check("Deep keeps a Quick incident that is still true (no flip-flop)", o.get("New open port (port 110)", {}).get("found_by") == "Quick")

print("-- accept as normal")
scan_incidents.accept_baseline("web1", q2)
check("Accept (Quick) closes the Quick change incident", "New open port (port 110)" not in opened("web1"))
reset_incidents()
run(deep)
run(quick)
run(q2)
run(d2)
before = opened("web1")
scan_incidents.accept_baseline("web1", d2)
after = opened("web1")
check("Accept (Deep) closes all change incidents", not any(k.startswith(scan_incidents.CHANGE_PREFIXES) for k in after)
      and any(k.startswith("New open port") for k in before))
check("Accept (Deep) starts a fresh Quick baseline", scan_incidents.load_baseline("web1", "Quick") is None)
d4 = copy.deepcopy(deep)
d4["ports"].append({"port": 23, "protocol": "tcp", "service": "telnet", "product": "", "version": ""})
run(d4)
scan_incidents.accept_baseline("web1", d4)
check("Accept keeps risky service incidents open (Telnet)", "Risky service open (port 23)" in opened("web1"))

mac = copy.deepcopy(quick)
mac["mac"] = "11:22:33:44:55:66"
run(mac)                                                           # becomes the new Quick baseline (fresh)
run(quick)
check("a different MAC at the same IP opens Device changed (MAC)", "Device changed (MAC)" in opened("web1"))

print("-- version 1 files")
res = scanflow.build_result("old1", "192.168.1.10", copy.deepcopy(deep))
reset_incidents()
os.makedirs(scan_incidents.SCAN_DIR, exist_ok=True)
with open(os.path.join(scan_incidents.SCAN_DIR, "baseline_old1.json"), "w") as f:
    json.dump(deep, f)
v1 = dict(res)
v1.pop("scan_type")
with open(os.path.join(scanflow.SCAN_DIR, "latest_old1.json"), "w") as f:
    json.dump(v1, f)
device_ids.sync(scanflow.SCAN_DIR, [("old1", deep["ip"])])            # what the program does when it starts
check("a version 1 baseline becomes the Deep baseline", scan_incidents.load_baseline("old1", "Deep")["ports"] == deep["ports"])
latest = scanflow.load_latest_all()
check("a version 1 scan result loads as Deep", latest["old1"]["Deep"] and latest["old1"]["Quick"] is None)
qres = scanflow.build_result("old1", "192.168.1.10", copy.deepcopy(quick))
qres["scan"]["scanned_at"] = "2099-01-01 00:00:00"
check("the newest result is shown; a newer Deep replaces Quick", scanflow.shown({"Quick": qres, "Deep": res}) is qres
      and scanflow.shown({"Quick": res and dict(res, scan=dict(res["scan"], scanned_at="2000-01-01 00:00:00")), "Deep": res}) is res)

# ---------------------------------------------------------------- timetable
print("-- quick scan timetable")
offs = scheduler.slot_offsets([f"d{i}" for i in range(30)])
check("30 devices get 30 different slots, one minute apart", sorted(offs.values()) == [i * 60.0 for i in range(30)])
check("next_slot finds the next time in the device's slot", scheduler.next_slot(120, 1800 * 10 + 500) == 1800 * 11 + 120)

started, clock = [], {"t": 1800 * 1000.0}
real_run = scanflow.run_scan
scanflow.run_scan = lambda n, ip, kind: (started.append((round(clock["t"]), n, kind)),
                                         {"name": n, "ip": ip, "scan_type": kind, "opened": []})[1]
sch = scheduler.ScanScheduler(on_result=lambda n, r: None, clock=lambda: clock["t"], workers=1)
devices = [(f"d{i}", f"10.0.0.{i}") for i in range(30)]
sch.set_devices(devices)


def step(seconds):
    for _ in range(int(seconds // 5)):
        clock["t"] += 5
        with sch.lock:
            for name, ip in list(sch.devices):
                if name not in sch.busy and sch.due.get(name, float("inf")) <= clock["t"]:
                    sch.busy[name] = "Quick"
                    sch._job(name, ip, "Quick")


step(1800)
times = sorted(t for t, _, _ in started)
check("in 30 minutes every device has exactly one Quick scan", sorted(n for _, n, _ in started) == sorted(n for n, _ in devices))
check("no two scans start at the same moment (staggered)", len(set(times)) == 30 and min(b - a for a, b in zip(times, times[1:])) >= 55)
started.clear()
sch.set_devices(devices + [("new", "10.0.0.99")], scan_now=["new"])
step(5)
check("a new device is scanned straight away", ("new", "Quick") in [(n, k) for _, n, k in started])
started.clear()
step(1800)
check("then it joins its own slot (once in the next 30 minutes)", sum(1 for _, n, _ in started if n == "new") == 1)
with sch.lock:
    sch.busy["d1"] = "Quick"
check("a Deep scan waits while a Quick scan of the same device runs", sch.deep(["d1"]) == 1 and sch.after_this.get("d1"))
scanflow.run_scan = real_run
sch.stop()

# ---------------------------------------------------------------- rules
print("-- rules")
check(f"rules.csv covers {rules.count()} ports (target 170 to 210)", 170 <= rules.count() <= 210)
all_rows, problems = rules.check_file(rules.RULES_FILE)
check("the shipped rules.csv passes the checks", all_rows and not problems)
bad = os.path.join(tmp, "bad.csv")
with open(bad, "w", encoding="utf-8") as f:
    f.write("port,service,title,meaning,risk,opens_incident,action\n"
            "80,HTTP,Web,ok,Low,no,Nothing\n"
            "99999,X,X,X,Low,no,X\n"
            "81,HTTP,Web,ok,Critical,maybe,Nothing\n"
            "82,HTTP,,ok,Low,no,=cmd()\n"
            "80,HTTP,Web,ok,Low,no,Nothing\n")
before = open(rules.RULES_FILE, encoding="utf-8").read()
res = rules.merge_file(bad)
msgs = "\n".join(res.get("problems", []))
check("a bad file is rejected as a whole", not res["ok"] and open(rules.RULES_FILE, encoding="utf-8").read() == before)
check("problems name the row and column", "Row 3 (port 99999), column port" in msgs and "Row 4 (port 81), column risk" in msgs
      and "Row 4 (port 81), column opens_incident" in msgs and "Row 5 (port 82), column title" in msgs
      and "Row 5 (port 82), column action" in msgs and "Row 6 (port 80), column port" in msgs)
check("no backup is made for a rejected file", not rules.list_backups())
with open(bad, "w", encoding="utf-8") as f:
    f.write("port,service,title,meaning,risk,opens_incident\n80,a,b,c,Low,no\n")
check("a missing column is reported on row 1", "Row 1 (header): missing column action" in rules.merge_file(bad)["problems"][0])
good = os.path.join(tmp, "good.csv")
with open(good, "w", encoding="utf-8") as f:
    f.write("Port,Service,Title,Meaning,Risk,Opens_incident,Action\n"
            "23,Telnet,Telnet,Changed text.,high,YES,Turn it off.\n"
            "7777,Game,Game server,A game server.,Low,no,Check it.\n"
            "7778,Game,Game server 2,A game server.,Low,no,Check it.\n")
n_before = rules.count()
res = rules.merge_file(good)
check("merge: 1 replaced, 2 added", res["ok"] and res["replaced"] == 1 and res["added"] == 2 and rules.count() == n_before + 2)
check("replaced row has the new text", rules.load_rules()[23]["meaning"] == "Changed text." and rules.load_rules()[23]["risk"] == "High")
check("a dated backup was made", len(rules.list_backups()) == 1)
for i in range(25):
    rules.backup()
check("only the newest 20 backups are kept", len(rules.list_backups()) == 20)
first = rules.list_backups()[-1]
res = rules.restore(first["path"])
check("restore puts a backup back", res["ok"] and rules.count() == n_before + 2)
orig = os.path.join(here, "rules.csv")
res = rules.restore(orig)
check("restore keeps a copy of the rules it replaced", res["ok"] and rules.count() == n_before and len(rules.list_backups()) == 20)

# ---------------------------------------------------------------- moved device
print("-- moved device")
seen = {"AA:BB:CC:DD:EE:FF": {"10.0.0.5", "10.0.0.77"}}
check("the same MAC at another address is found", discovery.moved_to("10.0.0.5", "aa-bb-cc-dd-ee-ff", seen) == ["10.0.0.77"])
check("the same MAC at the same address is not a move", discovery.moved_to("10.0.0.5", "AA:BB:CC:DD:EE:FF", {"AA:BB:CC:DD:EE:FF": {"10.0.0.5"}}) == [])
import worker as worker_mod                                         # noqa: E402
events = queue.Queue()
worker = worker_mod.MonitorWorker([("cam", "10.0.0.5")], events)
real = (scanflow.known_mac, discovery.on_local_network, discovery.sweep_subnet)
sweeps = []
scanflow.known_mac = lambda n: "AA:BB:CC:DD:EE:FF" if n == "cam" else "00:11:22:33:44:55"
discovery.on_local_network = lambda ip: True
discovery.sweep_subnet = lambda ip: (sweeps.append(ip), seen)[1]
worker._sweep([("cam", "10.0.0.5"), ("cam2", "10.0.0.6")])
moved = [e for e in list(events.queue) if e[0] == "moved"]
check("a moved device is reported, not changed", moved == [("moved", "cam", "10.0.0.5", "10.0.0.77", "AA:BB:CC:DD:EE:FF")]
      and worker.devices == [("cam", "10.0.0.5")])
check("devices on one network share one sweep", len(sweeps) == 1)
scanflow.known_mac, discovery.on_local_network, discovery.sweep_subnet = real
worker.states["cam"] = worker._fresh("cam")
worker._move("cam", "10.0.0.77")
check("after an admin confirms, the address changes and the state is kept", worker.devices == [("cam", "10.0.0.77")] and "cam" in worker.states)

# ---------------------------------------------------------------- web page
print("-- web page")
import web                                                          # noqa: E402
web.USERS_FILE = os.path.join(tmp, "users.json")
web.ACTION_LOG = os.path.join(tmp, "admin_actions.log")
web.save_user("admin", "correct horse", "admin")
web.app.config["LOGIN_CODE"] = False      # the admin's one-time sign-in code is checked in test_mailbox.py
c = web.app.test_client()


def token():
    with c.session_transaction() as s:
        s.setdefault("csrf", "t" * 32)
        return s["csrf"]


c.post("/login", data={"csrf": token(), "user": "admin", "pw": "correct horse"})
with shared.LOCK:
    shared.STATE["devices"] = [("old1", "192.168.1.10")]
    shared.STATE["scans"] = {"old1": {"Quick": qres, "Deep": res if False else scanflow.load_latest_all()["old1"]["Deep"]}}
    shared.STATE["moves"] = {"old1": {"old_ip": "192.168.1.10", "new_ip": "192.168.1.50", "mac": "AA", "found_at": monitor.now()}}
    shared.STATE["reports"] = monitor.get_incident_reports()
home = c.get("/").get_data(as_text=True)
check("web: home shows the scan type and the move question", "Quick, " in home and "192.168.1.50" in home)
scans = c.get("/admin/scans").get_data(as_text=True)
check("web: scan details show the type and the older Deep scan", "Quick scan finished" in scans and "older deep scan" in scans)
check("web: incidents page shows Problem and Found by", "Found by" in c.get("/admin/incidents").get_data(as_text=True))
check("web: CSV export works", c.get("/admin/incidents.csv").status_code == 200)
c.post("/admin/move", data={"csrf": token(), "name": "old1", "new_ip": "192.168.1.50", "answer": "yes"})
cmd = shared.WEB_COMMANDS.get_nowait() if not shared.WEB_COMMANDS.empty() else None
check("web: an admin can confirm a move (handed to the window)", cmd and cmd[:4] == ("move", "old1", "192.168.1.50", True))
with open(web.ACTION_LOG, encoding="utf-8") as f:
    check("web: the confirmation is in the admin action log", "confirmed that old1 moved" in f.read())
fav, logo = web.app.test_client().get("/favicon.ico"), web.app.test_client().get("/logo.png")    # no login
check("web: the browser tab icon and the header logo load without a login",
      fav.status_code == 200 and fav.data[:4] == b"\x00\x00\x01\x00"
      and logo.status_code == 200 and logo.data[:8] == b"\x89PNG\r\n\x1a\n" and 'src="/logo.png?v=2"' in home)

# ---- dashboards (this week and one page per device)
import dashboard
base = datetime(2026, 11, 16, 15, 0, 0)
fmt = lambda dt: dt.strftime(monitor.TIME_FORMAT)
mk = lambda i, dev, typ, sev, st, a, b="": {"incident_id": f"D{i}", "device_name": dev, "ip_address": "1.1.1.1", "incident_type": typ,
                                          "severity": sev, "status": st, "detected_at": fmt(a), "resolved_at": fmt(b) if b else "", "details": "", "found_by": "Ping"}
inc = [mk(1, "def3", "Risky service open (port 23)", "High", "Open", base - timedelta(hours=2)),
       mk(2, "def3", "Risky service open (port 21)", "High", "Open", base - timedelta(hours=2)),
       mk(3, "device-2", "No ping response", "Medium", "Resolved", base - timedelta(hours=5), base - timedelta(hours=5) + timedelta(minutes=2)),
       mk(4, "def3", "No ping response", "High", "Resolved", base - timedelta(days=3), base - timedelta(days=3) + timedelta(minutes=4)),
       mk(5, "def3", "No ping response", "High", "Resolved", base - timedelta(days=9), base - timedelta(days=9) + timedelta(minutes=1)),
       mk(6, "def3", "No ping response", "High", "Resolved", base - timedelta(days=40), base - timedelta(days=40) + timedelta(minutes=1))]
w = dashboard.build(inc, 7, now=base)
check("dashboard: week total, open and resolved", (w["total"], w["open"], w["resolved"]) == (4, 2, 2))
check("dashboard: compared with the 7 days before", w["before"] == 1 and w["compare"].startswith("3 more"))
check("dashboard: 7 bars, today and the day 3 days ago counted", len(w["chart"]) == 7 and w["chart"][-1]["count"] == 3 and w["chart"][3]["count"] == 1)
check("dashboard: ports are grouped into one type", dict(w["by_type"]) == {"Risky service open": 2, "No ping response": 2})
check("dashboard: by device and by severity", dict(w["by_device"]) == {"def3": 3, "device-2": 1} and dict(w["by_severity"]) == {"High": 3, "Medium": 1})
check("dashboard: average recovery is 3 min", w["average"] == "3 min")
dv = dashboard.build(inc, 7, device="def3", now=base)
check("dashboard: one device only, with ping downtime", dv["total"] == 3 and dv["downtime"]["text"] == "4 min" and dv["downtime"]["available"] < 100)
check("dashboard: 30 days reaches back further", dashboard.build(inc, 30, device="def3", now=base)["total"] == 4 and len(dashboard.build(inc, 30, now=base)["chart"]) == 30)
check("dashboard: no incidents gives zeros, not an error", dashboard.build([], 7, device="x", now=base)["average"] == "none yet")
with shared.LOCK:
    shared.STATE["devices"] = [("def3", "10.0.0.3"), ("device-2", "10.0.0.2")]
    shared.STATE["scans"] = {}
    shared.STATE["moves"] = {}
    shared.STATE["reports"] = [mk(7, "def3", "Risky service open (port 23)", "High", "Open", datetime.now())]
page_ = c.get("/admin/dashboard").get_data(as_text=True)
check("web: dashboard page shows the week and links each device", "Incidents in the last 7 days" in page_ and "/admin/device/def3" in page_)
dpage = c.get("/admin/device/def3?days=30").get_data(as_text=True)
check("web: device dashboard opens (30 days)", "Incidents of def3" in dpage and "ping available" in dpage)
check("web: unknown device gives 404", c.get("/admin/device/nope").status_code == 404)
check("web: Devices tab links to the device dashboard", "/admin/device/def3" in c.get("/").get_data(as_text=True))

print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
raise SystemExit(0 if ok else 1)
