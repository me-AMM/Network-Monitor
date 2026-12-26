"""One scan of a device: nmap -> parse -> rules -> summary -> incidents -> saved result.

Each device keeps the latest result of each scan type:
shared.STATE["scans"][name] = {"Quick": result or None, "Deep": result or None, "UDP": result or None}
"""
import json, os
from datetime import datetime, timedelta

import device_ids, matching, monitor, scanner, rules, explain, parser, scan_incidents, shared

SCAN_DIR = os.path.join(monitor.DATA_DIR, "scans")
QUICK, DEEP, UDP = KINDS = (scanner.QUICK, scanner.DEEP, scanner.UDP)
REMEMBER = timedelta(hours=24)         # how long a recognised service is remembered when a later scan cannot recognise it


def _latest_path(name, kind):
    return device_ids.file_path(SCAN_DIR, "latest", name, kind)


def _save(result):
    os.makedirs(SCAN_DIR, exist_ok=True)
    with open(_latest_path(result["name"], result["scan_type"]), "w", encoding="utf-8") as f:
        json.dump(result, f)


def _remember_services(name, scan):
    """nmap does not recognise the same service in every scan. Without this, a web page on port 23 would open a
    "Telnet, not confirmed" incident in one scan and close it in the next. Needs the port open in the scan before."""
    with shared.LOCK:
        entry = dict(shared.STATE["scans"].get(name) or {})
    before, udp = {}, scan["scan_type"] == UDP
    for r in sorted((r for kind, r in entry.items() if r and (kind == UDP) == udp), key=lambda r: r["scan"]["scanned_at"]):
        for n in parser.port_set(r["scan"].get("scanned_ports", "")) or ():
            before.pop(n, None)                            # the newest scan that looked at a port decides
        before.update({p["port"]: p for p in r["scan"]["ports"] if p.get("seen_at")})
    now = datetime.strptime(scan["scanned_at"], monitor.TIME_FORMAT)
    for p in scan["ports"]:
        old = before.get(p["port"])
        if matching.confidence(p) != "Not confirmed":
            p["seen_at"] = scan["scanned_at"]
        elif old and now - datetime.strptime(old["seen_at"], monitor.TIME_FORMAT) <= REMEMBER:
            p.update({k: old.get(k, "") for k in ("service", "product", "version", "method", "tunnel", "extra", "seen_at")}, earlier=True)


def build_result(name, ip, scan):
    kind = scan.get("scan_type") or DEEP
    scan["scan_type"] = kind
    findings, problem = [], ""
    if scan["status"] == "ok":
        _remember_services(name, scan)
        try:
            findings = rules.evaluate(scan)
        except rules.RulesError as e:
            problem = f"This scan was not judged and no incident was changed: {e}"
    result = {"name": name, "ip": ip, "scan": scan, "scan_type": kind, "findings": findings,
              "device_type": explain.device_type(scan), "summary": explain.summary(scan, findings) if not problem else "The open ports could not be checked for risks.",
              "risk": rules.highest_risk(findings) if scan["status"] == "ok" and not problem else "Scan failed",
              "incidents": [], "opened": [], "problem": problem}
    if problem:
        return result
    try:
        result["incidents"] = scan_incidents.process_scan(name, scan, findings, result["opened"])
    except OSError:
        result["problem"] = "Could not record the incidents. Check the free disk space. The next scan tries again."
    return result


def store(result):
    with shared.LOCK:
        shared.STATE["scans"].setdefault(result["name"], dict.fromkeys(KINDS))[result["scan_type"]] = result


def run_scan(name, ip, kind=QUICK):
    scan = scanner.scan_device(ip, kind)
    with device_ids.LOCK:                      # the device list cannot change between this check and the saving
        if not device_ids.is_current(SCAN_DIR, name, ip):
            return {"name": name, "ip": ip, "scan_type": kind, "discarded": True}     # removed or new IP meanwhile
        result = build_result(name, ip, scan)
        try:
            _save(result)
        except OSError:
            result["problem"] = result["problem"] or "Could not save the scan result in the scans folder."
        store(result)
    return result


def device_risk(entry):
    """The risk shown next to a device: the highest of its TCP result and its UDP result, '' when never scanned."""
    main, udp = shown(entry), (entry or {}).get(UDP)
    risks = [r["risk"] for r in (main, udp) if r and (r is main or r["risk"] in rules.ORDER)]
    return min(risks, key=lambda r: rules.ORDER.get(r, 2.5 if r == "Scan failed" else 9), default="")


def shown(entry):
    """The TCP result to show for a device: a Deep result replaces an older Quick one, a newer Quick replaces it."""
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
    try:
        findings = rules.evaluate(res["scan"])
    except rules.RulesError:
        return False
    with device_ids.LOCK:
        scan_incidents.accept_baseline(name, res["scan"])
        res["incidents"] = scan_incidents.process_scan(name, res["scan"], findings)
        try:
            _save(res)
        except OSError:
            pass
    return True


def load_latest_all():
    """The saved results of every device in the list: {name: {"Quick": result or None, "Deep": result or None}}"""
    out = {}
    try:
        entries = device_ids.load(SCAN_DIR)
    except OSError:
        entries = {}
    for name, entry in entries.items():
        for kind in KINDS:
            try:
                with open(_latest_path(name, kind), encoding="utf-8") as f:
                    r = json.load(f)
                r["scan_type"] = r["scan"]["scan_type"] = kind        # version 1 results have no scan type
                r["scan"]["scanned_at"]                               # a result without a time cannot be used
                r["ip"] = entry["ip"] or r["ip"]                      # after a confirmed move: the new address
                out.setdefault(name, dict.fromkeys(KINDS))[kind] = r
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return out
