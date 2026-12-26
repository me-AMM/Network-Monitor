"""One scan of a device: nmap -> parse -> rules -> summary -> incidents -> saved result.

Each device keeps its latest Quick result and its latest Deep result:
shared.STATE["scans"][name] = {"Quick": result or None, "Deep": result or None}
"""
import glob, json, os, re

import monitor, scanner, rules, explain, scan_incidents, shared

SCAN_DIR = os.path.join(monitor.BASE_DIR, "scans")
QUICK, DEEP = scanner.QUICK, scanner.DEEP


def _safe(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def _latest_path(name, kind):
    return os.path.join(SCAN_DIR, f"latest_{_safe(name)}_{kind.lower()}.json")


def _save(result):
    os.makedirs(SCAN_DIR, exist_ok=True)
    with open(_latest_path(result["name"], result["scan_type"]), "w", encoding="utf-8") as f:
        json.dump(result, f)


def build_result(name, ip, scan):
    kind = scan.get("scan_type") or DEEP
    scan["scan_type"] = kind
    findings = rules.evaluate(scan) if scan["status"] == "ok" else []
    result = {"name": name, "ip": ip, "scan": scan, "scan_type": kind, "findings": findings,
              "device_type": explain.device_type(scan), "summary": explain.summary(scan, findings),
              "risk": rules.highest_risk(findings) if scan["status"] == "ok" else "Scan failed",
              "incidents": [], "opened": [], "problem": ""}
    try:
        result["incidents"] = scan_incidents.process_scan(name, scan, findings, result["opened"])
    except OSError:
        result["problem"] = "Could not record the incidents. Check the free disk space. The next scan tries again."
    return result


def store(result):
    with shared.LOCK:
        shared.STATE["scans"].setdefault(result["name"], {QUICK: None, DEEP: None})[result["scan_type"]] = result


def run_scan(name, ip, kind=QUICK):
    result = build_result(name, ip, scanner.scan_device(ip, kind))
    try:
        _save(result)
    except OSError:
        result["problem"] = result["problem"] or "Could not save the scan result in the scans folder."
    store(result)
    return result


def shown(entry):
    """The result to show for a device: a Deep result replaces an older Quick one, a newer Quick replaces it."""
    if not entry:
        return None
    q, d = entry.get(QUICK), entry.get(DEEP)
    if q and d:
        return d if d["scan"]["scanned_at"] >= q["scan"]["scanned_at"] else q
    return d or q


def known_mac(name):
    """The MAC address the scans have seen for this device (newest first), or ''."""
    with shared.LOCK:
        entry = dict(shared.STATE["scans"].get(name) or {})
    results = sorted((r for r in entry.values() if r), key=lambda r: r["scan"]["scanned_at"], reverse=True)
    for r in results:
        if r["scan"].get("mac"):
            return r["scan"]["mac"]
    for kind in (DEEP, QUICK):
        base = scan_incidents.load_baseline(name, kind)
        if base and base.get("mac"):
            return base["mac"]
    return ""


def accept_baseline(name, kind):
    """Use this device's latest scan of this type as the new normal and close the change incidents it explains."""
    with shared.LOCK:
        res = (shared.STATE["scans"].get(name) or {}).get(kind)
    if not res or res["scan"]["status"] != "ok":
        return False
    scan_incidents.accept_baseline(name, res["scan"])
    res["incidents"] = scan_incidents.process_scan(name, res["scan"], res["findings"])
    try:
        _save(res)
    except OSError:
        pass
    return True


def load_latest_all():
    out = {}
    for path in glob.glob(os.path.join(SCAN_DIR, "latest_*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                r = json.load(f)
            if "scan_type" not in r:                  # version 1 result = thorough scan = Deep
                r["scan_type"] = r["scan"]["scan_type"] = DEEP
            r["scan"].setdefault("scan_type", r["scan_type"])
            slot = out.setdefault(r["name"], {QUICK: None, DEEP: None})
            old = slot.get(r["scan_type"])
            if old is None or old["scan"]["scanned_at"] <= r["scan"]["scanned_at"]:
                slot[r["scan_type"]] = r
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out
