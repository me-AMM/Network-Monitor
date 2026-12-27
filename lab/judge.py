"""Runs ONE version of the program against the lab: scan every device once, then write down what it found.

    python judge.py <program folder> <data folder> <Quick|Deep|UDP> <result file>     (started by measure.py)

Only one thing is replaced: run_nmap starts nmap inside the lab's scanner container instead of on this PC. The nmap
options, the reading of the result, the rules and the incidents are that version's own code. The data folder is kept
between rounds, so the second and third round show whether incidents come and go without a reason.
"""
import concurrent.futures, csv, ipaddress, json, os, subprocess, sys, time

program, data, kind, result_file = sys.argv[1:]
LAB = ipaddress.ip_network("172.30.76.0/24")
os.makedirs(data, exist_ok=True)
os.environ["NETMON_DATA_DIR"] = data
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
sys.path.insert(0, program)
import monitor, scan_incidents, scanflow, scanner, shared                      # noqa: E402

monitor.INCIDENT_FILE, monitor.ARCHIVE_FILE = os.path.join(data, "incident_reports.csv"), os.path.join(data, "incident_archive.csv")
monitor.CSV_FILE = os.path.join(data, "devices.csv")            # these three only matter for 4.2.0 and 4.3.0
scan_incidents.SCAN_DIR = scanflow.SCAN_DIR = scanner.SCAN_DIR = os.path.join(data, "scans")


def nmap_in_the_lab(cmd, timeout):
    if ipaddress.ip_address(cmd[-1]) not in LAB:
        raise SystemExit(f"{cmd[-1]} is not a lab address. Nothing was scanned.")
    where = cmd.index("-oX") + 1
    inside = ["docker", "exec", "netmon-lab-scanner-1", "timeout", str(timeout), "nmap"] + cmd[1:where] + ["-"] + cmd[where + 1:]
    done = subprocess.run(inside, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout + 15)
    if done.returncode == 124:
        raise subprocess.TimeoutExpired(cmd, timeout)
    if done.stdout.strip():
        with open(cmd[where], "w", encoding="utf-8") as f:
            f.write(done.stdout)
    return done


scanner.run_nmap = nmap_in_the_lab
scanner.is_admin = lambda: True                 # as the installed program, which always runs as administrator
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "expected.csv"), encoding="utf-8") as f:
    devices = list({r["device"]: r["ip"] for r in csv.DictReader(f)}.items())
try:
    import device_ids
    old_way = "folder" in device_ids.sync.__code__.co_varnames        # up to 4.3.0
    device_ids.sync(scanflow.SCAN_DIR, devices) if old_way else device_ids.sync(devices)
except ImportError:
    pass                                        # version 4.2.0
shared.STATE["scans"] = scanflow.load_latest_all()


def rows():
    return {r["incident_id"]: r for r in monitor.get_incident_reports()}


def scan(device):
    start = time.time()
    result = scanflow.run_scan(*device, kind)
    return {"device": device[0], "status": result["scan"]["status"], "seconds": round(time.time() - start, 1),
            "findings": result["findings"], "ports": result["scan"]["ports"]}


before, start = rows(), time.time()
with concurrent.futures.ThreadPoolExecutor(scanner.MAX_PARALLEL) as pool:      # as many at a time as the program does
    scans = list(pool.map(scan, devices))
total, after = round(time.time() - start, 1), rows()
with open(result_file, "w", encoding="utf-8") as f:
    json.dump({"kind": kind, "seconds": total, "scans": scans,
               "open": [r for r in after.values() if r["status"] == "Open"],
               "opened": [i for i in after if i not in before],
               "closed": [i for i, r in after.items() if r["status"] != "Open" and before.get(i, r)["status"] == "Open"]}, f, indent=1)
